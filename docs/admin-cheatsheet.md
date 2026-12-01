# bw-gateway 管理员速查（给网关所有者）

以下命令都用你自己的账号在 VM 上执行，不要交给 muse。配置文件是 `/etc/bw-gateway/env`（root:root，600）。

## 管理面板（推荐）

绑定、解绑、调换 UUID，新建、停用、更换 key，都可以在面板里点完，**立即生效，不用重启**。

打开面板（在自己电脑上执行，窗口保持开着）：
```
gcloud compute ssh <VM名> -- -N -L 8081:127.0.0.1:8081
```
然后浏览器打开 http://127.0.0.1:8081 ，输入管理员密码。

配置了 Cloudflare Access（Google 登录）之后，也可以直接打开 `https://bw-admin.<你的域名>`：先用 Google 账号登录，再输入管理员密码。SSH 方式照样能用。

Google 登录后是否还要输管理员密码，在面板的 **设置** 页切换，立即生效（env 里的 `GATEWAY_ADMIN_ACCESS_SKIP_PASSWORD` 只是默认值）。关闭密码后只靠 Google 账号把关（务必开启两步验证）；SSH 方式始终要密码。退出时会同时退出 Cloudflare Access 登录。

- **网关 key 与授权**：所有网关 key；直接点 **复制 key**，或点名字进去管理授权、显示 / 隐藏密钥
- **按机密查看**：每个机密现在能被哪些网关 key 读取
- **操作记录**：谁在什么时候被绑了 / 解了什么

面板创建的 key 可在详情页的 **Key 名称** 输入框改名，点击 **修改名称** 保存。
改名后密钥原值、绑定、备注和停用状态保持不变，使用方无需更新凭证；页面会跳转到新名称。
名称规则与新建时相同，不能与现有 key 重名。配置文件中的 key 仍需在 VM 上修改名称。

机密默认按名称中的 `/` 逐层分组（区分大小写），点击组名可展开或收起。
例如 `A/B/S` 会显示在 `A/` 大组下的 `A/B/` 子组里：可选 `A/` 绑定其下全部机密，
也可只选 `A/B/` 绑定该子组及其下级；`A/B2/` 属于另一个子组。无前缀的归入“未分组”。
每个层级选择网关 key 后，可点 **整组绑定 / 整组解绑**；key 详情页也有相同的 **按名称分组授权**。
整组绑定只包含当前可见的机密 UUID，新增同前缀机密需再次绑定，重复绑定会跳过已有项。
整组解绑会移除组内机密的直接绑定（包括此前单独绑定的项），项目绑定和配置规则仍然有效。
例如先绑定 `A/`，再解绑 `A/B/`，只会移除 `A/B/` 子树的直接绑定，`A/` 下其他机密保持绑定。
原来的项目分组可通过 **按 Bitwarden 项目** 切换查看。

第一次使用（只做一次）：
```
python3 /opt/bw-gateway/scripts/admin-password.py | sudo tee -a /etc/bw-gateway/env >/dev/null
sudo cp /opt/bw-gateway/bw-gateway-admin.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now bw-gateway-admin
sudo nano /usr/local/bin/bw-gateway-deploy    # 在 systemctl restart bw-gateway 下一行加：systemctl restart bw-gateway-admin
```
改密码：先删掉旧行 `sudo sed -i '/^GATEWAY_ADMIN_PASSWORD_HASH=/d' /etc/bw-gateway/env`，再执行上面第一条，然后 `sudo systemctl restart bw-gateway-admin`。

面板绑定存在 `/var/lib/bw-gateway/grants.json`（权限 `0600`）。新建或更换后的面板 key 会保存原值和认证哈希，之后登录面板可随时复制，不必在系统外另行保存；文件不保存 Bitwarden 机密值。旧面板 key 只有哈希，不能恢复原值；更换一次后即可复制，原有授权会保留。更换会立即使旧 key 失效，需要更新使用方的凭证。

配置文件里的 key 仍然只有哈希，可以在面板绑定 UUID、停用，但无法复制原值，更换或删除仍需改配置文件。带 `by-uuid` 的 key 拿到任何 UUID 都能读，绑定对它不起限制作用：在面板里新建一把 key、绑定好 UUID 交给使用方，再把旧 key 停用。

下面是不用面板时的命令行做法。

## 查看配置

只看每行的名字，值全部隐藏（可以放心截图）：
```
sudo sed -E 's/=.*/=****/' /etc/bw-gateway/env
```

列出所有网关 key 及其权限（隐藏哈希）：
```
sudo grep '^GATEWAY_KEY_' /etc/bw-gateway/env | sed -E 's/=[0-9a-f]{64}:/  ->  /'
```
输出示例：`GATEWAY_KEY_MUSE_CODYCN999  ->  by-uuid`

查看完整内容（含 Bitwarden token 等明文，只在自己终端看，不要截图或粘贴）：
```
sudo cat /etc/bw-gateway/env
```

网关当前实际加载了哪些 key（以日志为准，日志里写作 agent key）：
```
sudo journalctl -u bw-gateway --no-pager | grep 'agent key' | tail -1
```

> `/etc/bw-gateway/env` 里只存 key 的哈希，**无法从中还原 key**。命令行创建的 key 丢了就生成一把新的，删掉旧行；面板新建的 key 可以随时回到面板复制。

## 新增网关 key

一条命令生成 key 并写入配置（屏幕上的 `bwg_...` 就是 key，只显示这一次）：
```
python3 /opt/bw-gateway/scripts/new-agent-key.py <名字> by-uuid | tee /dev/tty | grep '^GATEWAY_KEY_' | sudo tee -a /etc/bw-gateway/env >/dev/null
sudo systemctl restart bw-gateway
```
权限部分可换成：`by-uuid`（给了 UUID 才能读）、`project:<项目UUID>`、`<机密UUID>,<机密UUID>`、机密名或通配符 `OPENAI_*`，多个用逗号分隔。

## 吊销 / 更换网关 key

吊销（把 `<名字>` 换成大写名字，例如 `MUSE_CODYCN999`）：
```
sudo sed -i '/^GATEWAY_KEY_<名字>=/d' /etc/bw-gateway/env
sudo systemctl restart bw-gateway
```
更换：先吊销，再用同一个名字新增。

修改某把 key 的权限：
```
sudo nano /etc/bw-gateway/env     # 只改冒号后面的部分，Ctrl+O 回车保存，Ctrl+X 退出
sudo systemctl restart bw-gateway
```

删除旧的共享 key（确认没人再用后）：
```
sudo sed -i '/^GATEWAY_API_KEY=/d' /etc/bw-gateway/env
sudo systemctl restart bw-gateway
```

## 检查与测试

```
sleep 5; curl -s http://127.0.0.1:8080/health; echo        # agents 数应等于 key 数
```

用某把 key 测试（`read -s` 单独执行，粘贴 key 后回车，不回显）：
```
read -s K
curl -s -H "Authorization: Bearer $K" http://127.0.0.1:8080/v1/whoami; echo
curl -s -H "Authorization: Bearer $K" http://127.0.0.1:8080/v1/value/<机密UUID>; echo
unset K
```

外网（在自己电脑上）：
```
curl -s https://bw-gateway.hoot.dpdns.org/health
```

## 日志与审计

谁在什么时候读了哪些机密（不含值）：
```
sudo journalctl -u bw-gateway --no-pager | grep audit | tail -50
```
认证失败和封禁：
```
sudo journalctl -u bw-gateway --no-pager | grep -E 'auth failed|lockout' | tail -50
```
面板的登录和授权变更：
```
sudo journalctl -u bw-gateway-admin --no-pager | grep -E 'admin (action|login)' | tail -50
```

## 服务

```
sudo systemctl restart bw-gateway                     # 改配置后必须重启
systemctl status bw-gateway --no-pager | head -5
systemctl status bw-gateway-admin --no-pager | head -5  # 管理面板
systemctl status cloudflared --no-pager | head -5     # Cloudflare Tunnel
```

## 部署新代码

让 muse 连一次 VM 即可（会自动执行 `bw-gateway-deploy`），或你自己执行：
```
sudo /usr/local/bin/bw-gateway-deploy
```
部署不会改动 `/etc/bw-gateway/env`。

## 更换 Bitwarden 机器账户 token

```
sudo nano /etc/bw-gateway/env      # 替换 BWS_ACCESS_TOKEN 的值
sudo systemctl restart bw-gateway
```
然后在 Bitwarden 里吊销旧 token。

## 用完清理

```
history -c      # 退出终端前清掉本次会话的命令历史
```
