"use strict";

// Read the latest key on each action, including after rotation in another tab.
async function readKey(form) {
  const response = await fetch(form.action, {
    method: "POST",
    body: new URLSearchParams(new FormData(form)),
    headers: { Accept: "application/json" },
    credentials: "same-origin",
    redirect: "error",
    cache: "no-store",
  });
  if (!response.ok) {
    throw new Error(response.status === 409
      ? "密钥不可复制，请刷新页面或更换 key"
      : "读取失败，请刷新页面并确认已登录");
  }
  return (await response.json()).key;
}

function reveal(form, key) {
  const input = form.querySelector(".key-value");
  input.value = key;
  input.hidden = false;
  input.type = "text";
  const button = form.querySelector("[data-reveal]");
  if (button) {
    button.textContent = "隐藏 key";
    button.setAttribute("aria-pressed", "true");
  }
  return input;
}

async function copyKey(form) {
  const status = form.querySelector(".copy-status");
  const button = form.querySelector("[data-copy]");
  button.disabled = true;
  status.textContent = "";
  try {
    const key = await readKey(form);
    try {
      await navigator.clipboard.writeText(key);
    } catch {
      // HTTP previews and browsers that deny clipboard access still allow selection.
      const input = reveal(form, key);
      input.focus();
      input.select();
      if (!document.execCommand("copy")) {
        status.textContent = "请复制已选中的密钥";
        return;
      }
    }
    status.textContent = "已复制";
  } catch (error) {
    status.textContent = error.message;
  } finally {
    button.disabled = false;
  }
}

document.addEventListener("submit", (event) => {
  if (!event.target.matches("[data-key-copy]")) return;
  event.preventDefault();
  copyKey(event.target);
});

document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-reveal]");
  if (!button) return;
  const form = button.closest("form");
  const input = form.querySelector(".key-value");
  if (!input.hidden && input.type === "text") {
    input.type = "password";
    button.textContent = "显示 key";
    button.setAttribute("aria-pressed", "false");
    return;
  }
  button.disabled = true;
  form.querySelector(".copy-status").textContent = "";
  try {
    reveal(form, await readKey(form));
  } catch (error) {
    form.querySelector(".copy-status").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

// Toolbar filter for tables (keys, log): hides rows that do not match.
document.addEventListener("input", (event) => {
  const input = event.target.closest("[data-filter]");
  if (!input) return;
  const table = document.getElementById(input.dataset.filter);
  if (!table) return;
  const query = input.value.trim().toLowerCase();
  let shown = 0;
  let total = 0;
  for (const row of table.querySelectorAll("tr[data-row]")) {
    const match = !query || row.textContent.toLowerCase().includes(query);
    row.hidden = !match;
    total += 1;
    if (match) shown += 1;
  }
  const status = input.parentElement.querySelector(".filter-empty");
  if (status) status.textContent = query ? `${shown} / ${total}` : "";
});

// Info hints: tap to toggle on touch screens; Escape or a tap elsewhere closes.
document.addEventListener("click", (event) => {
  const hint = event.target.closest(".hint");
  for (const open of document.querySelectorAll(".hint.open")) {
    if (open !== hint) open.classList.remove("open");
  }
  if (hint && !event.target.closest(".hint-tip")) hint.classList.toggle("open");
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    for (const open of document.querySelectorAll(".hint.open")) open.classList.remove("open");
    if (document.activeElement && document.activeElement.matches(".hint")) document.activeElement.blur();
  }
});

// Keep an open hint's bubble inside the viewport (narrow screens).
function placeHint(hint) {
  const tip = hint.querySelector(".hint-tip");
  if (!tip) return;
  tip.style.left = "";
  const rect = tip.getBoundingClientRect();
  if (!rect.width) return;
  const margin = 12;
  let shift = 0;
  if (rect.right > window.innerWidth - margin) shift = window.innerWidth - margin - rect.right;
  if (rect.left + shift < margin) shift = margin - rect.left;
  if (shift) tip.style.left = `${parseFloat(getComputedStyle(tip).left) + shift}px`;
}
for (const type of ["pointerover", "focusin", "click"]) {
  document.addEventListener(type, (event) => {
    const hint = event.target.closest && event.target.closest(".hint");
    if (hint) requestAnimationFrame(() => placeHint(hint));
  });
}
