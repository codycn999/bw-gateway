# bw-gateway

A small HTTPS gateway in front of Bitwarden Secrets Manager (cloud). An agent
sends its own gateway key in a header and gets back the secrets that key is
allowed to read. The Bitwarden machine-account token stays on the VM.

```
agent --HTTPS, Authorization: Bearer <agent key>--> Cloudflare --tunnel--> cloudflared on the VM
      --> 127.0.0.1:8080 bw-gateway --machine-account token--> vault.bitwarden.com
```

Owner's VM command cheat sheet (Chinese): [docs/admin-cheatsheet.md](docs/admin-cheatsheet.md).

## For agents

Send the key in a header, never in the URL (URLs land in logs; the gateway
answers `400` if it sees `?key=`). `X-Gateway-Key: <key>` also works.

```bash
GW=https://<gateway-host>
H="Authorization: Bearer $BW_GATEWAY_KEY"

curl -fsS -H "$H" $GW/v1/secrets                    # names you may read (no values)
curl -fsS -H "$H" $GW/v1/secrets/<secret-uuid>      # one secret by uuid (or by name)
curl -fsS -H "$H" $GW/v1/projects/<project-uuid>/secrets   # every secret in a project
curl -fsS -H "$H" $GW/v1/secrets/OPENAI_API_KEY     # {"id","name","value","note"}
export OPENAI_API_KEY=$(curl -fsS -H "$H" $GW/v1/value/OPENAI_API_KEY)   # bare value
curl -fsS -H "$H" -H 'Content-Type: application/json' \
     -d '{"names":["OPENAI_API_KEY","GITHUB_TOKEN"]}' $GW/v1/secrets/batch
```

| Method | Path | Returns |
| ------ | ---- | ------- |
| GET | `/health` | No auth. Service status. |
| GET | `/v1/help` | No auth. Usage guide for agents (Markdown, Chinese). Also at `/v1/`. |
| GET | `/v1/whoami` | Agent name and what it may read. |
| GET | `/v1/secrets` | Names and ids this key may read. Never values. |
| GET | `/v1/secrets/{name}` | One secret as JSON. `{name}` may also be the secret id. |
| GET | `/v1/value/{name}` | One secret's value as `text/plain`. `{name}` may also be the secret id. |
| GET | `/v1/projects/{project-uuid}/secrets` | `{"project", "secrets":[{id,name,value,note}]}`: every secret in that project this key may read. |
| POST | `/v1/secrets/batch` | `{"names":[...]}` names or ids (max 50) → `{"secrets":{name:value}, "missing":[...]}` |
| GET | `/secrets/by-key/{key}` | Old route, same scoping. SSH only; the tunnel does not route it. |

Errors are JSON `{"error": "..."}`:

- `401` wrong or missing key.
- `404` the secret does not exist **or** this key may not read it (the two look the same on purpose).
- `409` several secrets share that name; ask by id (listed in the error).
- `429` rate limited; see `Retry-After`.

The old `GET /secrets` (every secret at once) and `GET /projects` are gone.

## Agent keys

Each agent has its own key, limited to the secrets it needs. The easiest way
to manage them is the [admin panel](#admin-panel-grant-and-revoke-uuids); keys can also
live in `/etc/bw-gateway/env`, where revoking one agent means deleting its line.

```bash
python3 scripts/new-agent-key.py cody 'OPENAI_*,GITHUB_TOKEN'
python3 scripts/new-agent-key.py ci 'project:<bitwarden-project-uuid>'
python3 scripts/new-agent-key.py deployer '<secret-uuid>,<secret-uuid>'
python3 scripts/new-agent-key.py helper by-uuid
```

`by-uuid` fits handing out uuids ad hoc (e.g. in chat): the key can read any
secret or project whose exact uuid the agent is given, and nothing else. It
cannot list secrets or look them up by name, so the uuid itself is the
permission. Uuids are 122-bit random and failed guesses are rate limited.
Anything the Bitwarden machine account can read is reachable this way, so
keep secrets that no agent should ever get out of the machine account's
projects.

The script prints a `GATEWAY_KEY_<NAME>=<sha256>:<allowed>` line for
`/etc/bw-gateway/env` and the key itself, once, to hand to the agent. Only the
hash is stored. Allowed entries are exact names, globs (`OPENAI_*`), secret
uuids, `project:<uuid>`, or `by-uuid`. Then `sudo systemctl restart bw-gateway`; the log line
`loaded N agent key(s): ...` confirms the names.

The old shared `GATEWAY_API_KEY` still works as a full-access key named
`legacy`, so existing callers keep working during the move. Remove it once
every agent has its own key.

## Admin panel (grant and revoke uuids)

`admin.py` is a small web panel for the owner: create agent keys, bind secret
or project uuids to them, unbind, move a binding to another agent, disable a
key. It runs as its own service, `bw-gateway-admin`, on `127.0.0.1:8081`.
The Cloudflare tunnel does not route it, it refuses any request that did not
come straight from loopback (proxy headers, a foreign `Host`), and it needs
the admin password. It never shows a secret value.

Bindings and panel-created keys live in `/var/lib/bw-gateway/grants.json`
(owner-only, mode `0600`). New and rotated panel keys retain both the hash
used for authentication and the original credential so a logged-in owner
can use **复制 key** in the overview or detail page at any time. Details also
offer **显示 key / 隐藏 key**. Keys are fetched only on demand through a
session- and CSRF-protected POST with `Cache-Control: no-store`; ordinary
overview/detail pages and audit logs do not include the credential.
Older hash-only keys keep working; rotate one in the panel to make it
copyable while keeping its UUID bindings. Config-file keys remain hash-only
and cannot be recovered in the panel. Bitwarden secret values are never saved
in this file. The gateway re-reads that file whenever it
changes, so every change applies to the next request without a restart. A
panel binding is added to the key's own rules: `GET /v1/secrets` and
`/v1/whoami` show the agent what it can read right now. Keys from
`/etc/bw-gateway/env` show up in the panel too; you can bind uuids to them and
disable them there, but rotating or deleting them still means editing the
file. A `by-uuid` key reads any uuid it is given, so bindings do not limit it;
to tighten one, create a new panel key, bind its uuids, hand it over and
disable the old key.

One-time setup on the VM:

```bash
python3 /opt/bw-gateway/scripts/admin-password.py | sudo tee -a /etc/bw-gateway/env >/dev/null
sudo cp /opt/bw-gateway/bw-gateway-admin.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now bw-gateway-admin
# and add `systemctl restart bw-gateway-admin` to /usr/local/bin/bw-gateway-deploy
```

Open it from your own computer through SSH:

```bash
gcloud compute ssh <vm> -- -N -L 8081:127.0.0.1:8081    # or: ssh -N -L 8081:127.0.0.1:8081 <you>@<vm>
# then browse to http://127.0.0.1:8081
```

Agents' SSH keys that are limited to `permitopen="127.0.0.1:8080"` cannot
reach the panel.

### Optional: open the panel from a browser with Google login

Put the panel on its own hostname in the Cloudflare tunnel
(`bw-admin.<domain>` → `http://localhost:8081`) and protect that hostname with
a Cloudflare Access application that uses Google as its login method and
allows only your email. Then set on the VM:

```bash
GATEWAY_ADMIN_ACCESS_TEAM_DOMAIN=<team>.cloudflareaccess.com
GATEWAY_ADMIN_ACCESS_AUD=<Application Audience (AUD) tag>
GATEWAY_ADMIN_ALLOWED_EMAILS=you@gmail.com
```

With these set, the panel accepts a request that came through the tunnel only
if its `Cf-Access-Jwt-Assertion` is signed by your team (keys from
`https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`), is for this
application's AUD, is unexpired and names an allowed email. So a tunnel route
without Access, or someone else's Access app, still gets 403. The admin
password is still required, and a session only works for the identity
(or the local connection) it was opened from. Without these settings, every
proxied request gets 403 and the SSH port-forward is the only way in.

The panel's Settings page (or the default `GATEWAY_ADMIN_ACCESS_SKIP_PASSWORD=1`) drops the password for Access logins:
the verified Google account alone opens the panel. Panel access then rests on
that Google account (keep 2-step verification on) and on the Access policy.
Loopback / SSH access still asks for the password.

Panel-created keys can be renamed from **Key 名称 → 修改名称** on their detail
page. Renaming preserves the credential, all UUID grants and their metadata,
the key note, and disabled status. Clients keep using the same credential;
`/v1/whoami` reports the new name. Names follow the creation rules and must
not collide with another panel key or a configured key. The change is atomic
and recorded with both names in the audit log; earlier log entries retain
their original names. Keys defined in the environment file must be renamed
in the server configuration.

### Group secrets by name prefix

The **按机密查看** page defaults to a collapsible hierarchy using each `/`
in a secret name. For example, `A/B/S` belongs to both `A/` and its child
`A/B/`: either level can be bound independently. A parent group includes
all descendants; selecting a child only affects that subtree. Each secret
is listed once, in its deepest group. Matching is case-sensitive and uses
complete path segments: `A/B2/` is separate from `A/B/`, and `GitHub/`
is separate from `github/`. Names without a prefix
(including names beginning with `/`) appear under **未分组**. Groups span
Bitwarden projects; the original project view remains available under
**按 Bitwarden 项目**.

Empty path segments are not normalized: `A//S` remains in `A/` without
creating an empty child group, and its original name is preserved.

Choose a gateway key beside a group and select **整组绑定** or **整组解绑**.
The key detail page offers the same actions under **按名称分组授权**.
Group operations atomically add or remove direct UUID bindings for the
currently visible members. Existing bindings and their notes are preserved
when binding again; newly added secrets require another group bind.
Unbinding a group removes its direct secret bindings, including those
originally added individually or through an ancestor group. For example,
after binding `A/`, unbinding `A/B/` removes that subtree while keeping
the other members of `A/` bound. Project bindings and environment rules remain
in effect; the panel reports when these still allow access. Disabled keys
can have their group bindings removed but cannot receive new group bindings.
Both individual UUID changes and the group operation are recorded in the
audit log. The gateway's permission model and deployment process are unchanged.

### Panel appearance

The admin panel uses a compact dark gray theme with reduced sidebar, header,
card and table spacing. On **设置 → 外观与强调色**, choose
an accent with the color picker or enter a six-digit HEX value (for example,
`#7c9cff`), then save. The accent applies to navigation, primary actions and
binding indicators on every page, including login. Button and link text
automatically adjust for contrast. **恢复默认强调色** restores the default green.
The preference is shared by all administrators, persists in `grants.json`
under `settings.accent_color`, and takes effect without restarting the service.

## Several secret stores (tenants)

One gateway can serve several independent Bitwarden Secrets Manager stores.
A tenant is one organization + machine-account token, the Google account
that manages it, and its own gateway keys and uuid bindings. A key belongs to
exactly one tenant and reads only that tenant's store: `/v1/secrets` lists only
its own names, and a `by-uuid` key given another tenant's uuid gets `404`.
Agents call the gateway exactly as before; the key decides the tenant.

An install without `/var/lib/bw-gateway/tenants.json` is a single tenant,
`default`, built from the env file and the existing `grants.json`. Nothing
is moved: the default tenant keeps `GATEWAY_GRANTS_FILE` and its token in
`/etc/bw-gateway/env`. Other tenants live in
`/var/lib/bw-gateway/tenants/<id>/grants.json`; their machine-account tokens
are stored in `tenants.json`, encrypted (AES-256-GCM) with
`GATEWAY_MASTER_KEY`, which lives only in the env file.

```bash
python3 /opt/bw-gateway/scripts/tenant.py master-key | sudo tee -a /etc/bw-gateway/env >/dev/null
sudo systemctl restart bw-gateway                 # once, to load the master key
sudo python3 /opt/bw-gateway/scripts/tenant.py add acme boss@example.com 'Acme'
sudo python3 /opt/bw-gateway/scripts/tenant.py set-bitwarden acme <organization-uuid>   # token asked without echo
sudo python3 /opt/bw-gateway/scripts/tenant.py list
sudo python3 /opt/bw-gateway/scripts/tenant.py disable acme      # its keys get 401 at once
```

Changes apply on the next request. A Google account can belong to one tenant
only. Audit lines carry `tenant=`. Losing the master key means entering each
tenant's token again; keys and bindings are unaffected. Isolation is inside
the app: root on the VM can read the master key.

### Admin panel per tenant

The panel is the same for every tenant, and each login sees only its own
store: keys, bindings, secret names, settings and the action log. A
Cloudflare Access login opens the tenant its Google account is bound to; an
account bound to no active tenant gets `403`. Tenants other than the default
one log in with Google alone (the admin password belongs to the server
owner). An SSH port-forward login is the default tenant.

Owners of the default tenant (and SSH logins) also get **租户管理**: create a
tenant with its Google account, change the account, set a tenant's token,
disable a tenant (its keys get `401`, its panel `403`). That page shows
counts, never another tenant's keys or secrets. Each tenant can set its own
organization id and machine-account token under **设置 → Bitwarden 连接**;
the panel logs in with the new token and lists secrets before saving, and
never shows the token again. Saving tokens needs `GATEWAY_MASTER_KEY`.

To let someone in: create the tenant, then add their Google account to the
Cloudflare Access application's allow policy. The default tenant's accounts
start as `GATEWAY_ADMIN_ALLOWED_EMAILS`; once `tenants.json` exists, change
them on the tenant page.

## Limits and logging

- 60 requests per key per minute (`GATEWAY_RATE_PER_MIN`).
- 10 failed authentications from one IP in 10 minutes block that IP for 15
  minutes. The real client IP comes from Cloudflare's `Cf-Connecting-IP`,
  trusted only on connections from `127.0.0.1` (cloudflared).
- Each read is logged to journald as
  `audit agent=<name> ip=<ip> action=get secrets=<names>`. Keys and values are
  never logged. `sudo journalctl -u bw-gateway | grep audit`.
- Responses carry `Cache-Control: no-store`. `/docs` is off unless
  `GATEWAY_ENABLE_DOCS=1`.

All tunables are listed in `.env.example`.

## HTTPS entry: Cloudflare Tunnel (one time)

The gateway keeps listening on `127.0.0.1:8080` and the VM opens no inbound
port. cloudflared dials out to Cloudflare, which serves HTTPS on your domain.

1. Cloudflare dashboard → **Zero Trust → Networks → Tunnels → Create a
   tunnel** → Cloudflared → name it `bw-gateway`.
2. Pick Debian, copy the install command it shows, and run it on the VM
   (`sudo cloudflared service install <token>`). The token is a secret: keep
   it out of chat. The tunnel turns **Healthy** in the dashboard.
3. **Public hostname**: subdomain `gateway` (or any), your domain,
   path `^/(health|v1/.*)$`, service `HTTP` → `localhost:8080`. Save.
4. Requests to any other path get 404 from Cloudflare; nothing else is routed.
5. Check from anywhere: `curl https://gateway.<your-domain>/health`, then
   `curl -H "Authorization: Bearer <agent key>" https://gateway.<your-domain>/v1/whoami`.

Optional extra layer: a Cloudflare WAF rate-limiting rule on the hostname.

Prefer config files over the dashboard? `deploy/cloudflared.yml` has the same
routing for a locally managed tunnel.

## Setup (on the VM)

```bash
sudo useradd -r -s /usr/sbin/nologin bw-gateway
sudo git clone <repo> /opt/bw-gateway
cd /opt/bw-gateway && sudo python3 -m venv venv && sudo ./venv/bin/pip install -r requirements.txt

sudo mkdir -p /etc/bw-gateway
sudo cp .env.example /etc/bw-gateway/env
sudo nano /etc/bw-gateway/env        # token, org id, one GATEWAY_KEY_<NAME> per agent
sudo chown root:root /etc/bw-gateway/env && sudo chmod 600 /etc/bw-gateway/env

sudo cp bw-gateway.service /etc/systemd/system/
sudo mkdir -p /etc/systemd/system/bw-gateway.service.d
printf '[Service]\nEnvironmentFile=/etc/bw-gateway/env\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nMemoryMax=300M\n' \
  | sudo tee /etc/systemd/system/bw-gateway.service.d/override.conf
sudo systemctl daemon-reload && sudo systemctl enable --now bw-gateway
```

## Deploying updates

Code on `main` is the source of truth. `sudo /usr/local/bin/bw-gateway-deploy`
fetches `main`, installs requirements, restarts and prints `/health`. Config
lives in `/etc/bw-gateway/env`, which deploys never touch. Any change to that
file needs `sudo systemctl restart bw-gateway`.

## Tests

```bash
pip install -r requirements.txt pytest httpx
pytest -q
```

The Bitwarden SDK is replaced by a fake, so no token is needed.

## Security notes

- Keep the machine-account token and agent keys out of chat, memory and git.
- Give each agent the narrowest allowed list that works; avoid `*`.
- Rotate an agent key by generating a new line and deleting the old one.
