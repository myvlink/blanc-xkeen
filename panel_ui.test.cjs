// Run with node --test panel_ui.test.cjs. Keep this simulator outside web/*.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");
const html = fs.readFileSync(__dirname + "/web/index.html", "utf8");
const script = fs.readFileSync(__dirname + "/web/app.js", "utf8");
const settle = () => new Promise(resolve => setImmediate(resolve));

class Element {
  constructor(tag = "div") {
    this.tagName = tag.toUpperCase();
    this.value = "";
    this.dataset = {};
    const classes = new Set();
    this.classList = {
      toggle(name, active) { if (active) classes.add(name); else classes.delete(name); },
      add(name) { classes.add(name); },
      contains(name) { return classes.has(name); },
    };
  }
  set innerHTML(_) { throw new Error("untrusted HTML"); }
  getAttribute(key) { return this[key] ?? null; }
  setAttribute(key, value) { this[key] = value; }
  querySelector(name) { return this[name] ??= new Element(); }
  replaceChildren(child) { this.child = child; }
  append(child) { this.child = child; }
  addEventListener() {}
  focus() { this.focused = true; }
  showModal() { this.open = true; }
  close() { this.open = false; this.onclose?.(); }
}

const on = { enabled: true, active: true };
const off = { enabled: false, active: false };
const installed = { installed: "1.6.0-1", installing: false, checked: false };
const offered = { ...installed, checked: true, id: "opaque", available: "1.6.1-1" };
const installing = { ...installed, installing: true, target: offered.available };
const updated = { ...installed, installed: offered.available, target: offered.available, result: "updated" };
const withUpdate = update => ({ guard: on, update, revision: "r1" });

const detected = {
  arch: "mipsel-3.4", address: "10.13.6.9", prefix: 23, bridge: "br5", url: "https://10.13.6.9:9443",
  policyName: "Office", policy: "Policy7", mark: "1a2b", table4: 4103, table6: 7103, wan: "GigabitEthernet0/Vlan2",
};

async function panel(...replies) {
  const el = {};
  for (const [, tag, attrs, id, content] of html.matchAll(/<(\w+)\s+([^>]*?\bid="([^"]+)"[^>]*)>([^<]*)/g)) {
    el[id] = new Element(tag);
    el[id].hidden = /\shidden\b/.test(attrs);
    el[id].type = attrs.match(/\btype="([^"]+)"/)?.[1];
    el[id]["aria-label"] = attrs.match(/\baria-label="([^"]+)"/)?.[1];
    el[id].textContent = content;
  }
  el.row.content = { firstElementChild: { cloneNode: () => new Element("button") } };
  const document = {
    getElementById: id => el[id], createDocumentFragment: () => new Element(),
    addEventListener(name, handler) { this[name] = handler; }, querySelectorAll: () => [],
  };
  const requests = [], posts = [], pages = [], notices = [];
  const channel = { postMessage(value) { notices.push(value); } };
  const timers = new Map();
  let now = Date.now();
  class Clock extends Date { static now() { return now; } }
  const setTimeout = (fn, delay) => {
    const token = {};
    timers.set(token, { fn, due: now + delay });
    return token;
  };
  const clearTimeout = token => timers.delete(token);
  const tick = async (elapsed = 5000) => {
    now += elapsed;
    for (const [token, timer] of [...timers]) {
      if (timers.has(token) && timer.due <= now) {
        timers.delete(token);
        timer.fn();
      }
    }
    await settle();
  };
  function BroadcastChannel() { return channel; }
  async function fetch(url, options) {
    requests.push(options.method + " " + url);
    if (options.body) posts.push(JSON.parse(options.body));
    const reply = await replies.shift();
    if (!reply) throw new TypeError("offline");
    if (reply === 204) return { ok: true, status: 204 };
    if (typeof reply === "number") return { ok: false, status: reply, json: () => ({ error: "Ошибка" }) };
    if (reply.failure) return { ok: false, status: reply.failure, json: () => ({ error: reply.error, setupRequired: reply.setupRequired }) };
    if (url === "/api/update") return { ok: true, status: 200, json: () => reply };
    return { ok: true, status: url === "/api/update/install" ? 202 : 200, json: () => ({
      profile: detected, guard: reply, update: installed, bootMismatch: false, revision: String(requests.length), configured: true, backup: true,
      active: [], probe: { results: [] }, locations: [{ id: "1", name: "Berlin" }],
      ...(reply.guard ? reply : {}),
    }) };
  }
  const window = { addEventListener(name, handler) { this[name] = handler; }, scrollTo() {}, BroadcastChannel,
    location: { search: "", replace(url) { pages.push(url); }, reload() { pages.push("reload"); } } };
  const navigator = {};
  vm.runInNewContext(script, { window, document, navigator, BroadcastChannel, fetch, AbortController, setTimeout, clearTimeout, Date: Clock });
  await settle();
  return { el, requests, posts, channel, notices, navigator, window, document, pages, tick, timers };
}

const fresh = { failure: 401, setupRequired: true, error: "Создайте пароль панели." };
const code = "test-owner-only-0123456789";
const chosen = "  Тест🗻пароля e\u0301  ";
const submit = form => form.onsubmit({ preventDefault() {} });

function fillSetup(el, next = chosen, confirm = next, proof = code) {
  el["setup-code"].value = proof;
  el["setup-password"].value = next;
  el["setup-confirm"].value = confirm;
}

test("owner login preserves exact Unicode, outer spaces and legacy credentials", async () => {
  for (const password of [chosen, "Ab".repeat(16), "🗻".repeat(128)]) {
    const { el, requests, posts } = await panel(401, { ...withUpdate(installed), refreshable: true });
    el.password.value = password;
    el["show-password"].onclick();
    assert.equal(el.password.type, "text");
    submit(el["login-form"]);
    await settle();
    assert.deepEqual(posts, [{ password }]);
    assert.equal(el.password.value, "");
    assert.equal(el.password.type, "password");
    assert.ok(!el.dashboard.hidden && el.login.hidden && !el.refresh.hidden && !el["update-check"].disabled);
    assert.deepEqual(requests, ["GET /api/state", "POST /api/login"]);
  }
});

test("owner setup is exclusive to a 401 with an explicit setup flag", async () => {
  for (const reply of [fresh, 401, { ...fresh, setupRequired: "false" }, { ...fresh, failure: 503 }]) {
    const { el, requests } = await panel(reply);
    assert.ok(el.dashboard.hidden && !el.login.hidden);
    assert.equal(el["login-form"].hidden, reply === fresh);
    assert.equal(el["setup-form"]?.hidden, reply !== fresh);
    assert.ok((reply === fresh ? el["setup-code"] : el.password).focused);
    assert.deepEqual(requests, ["GET /api/state"]);
  }
});

test("owner setup copies only the public command and keeps it readable without clipboard access", async () => {
  const { el, navigator, requests } = await panel(fresh);
  assert.ok(el["login-form"].hidden);
  fillSetup(el);
  const command = "cat /opt/etc/blanc-xkeen/setup-code";
  const copied = [];
  navigator.clipboard = { writeText(text) { copied.push(text); } };
  await el["copy-command"].onclick();
  assert.deepEqual(copied, [command]);
  assert.match(el["copy-status"].textContent, /скопирована/i);
  delete navigator.clipboard;
  await el["copy-command"].onclick();
  assert.equal(el["setup-command"].textContent, command);
  assert.match(el["copy-status"].textContent, /вручную/i);
  assert.deepEqual(requests, ["GET /api/state"]);
});

test("owner setup rejects invalid Unicode, missing proof, reused code and mismatches before posting", async () => {
  const { el, requests } = await panel(fresh);
  assert.ok(el["login-form"].hidden);
  for (const [proof, next, confirm, field] of [
    ["", chosen, chosen, "setup-code"], ["\u3000 ", chosen, chosen, "setup-code"],
    [code, "🗻".repeat(14)], [code, "a".repeat(129)], [code, "\u3000".repeat(15)],
    [code, chosen + "\x00"], [code, chosen + "\x7f"], [code, chosen + "\x9f"],
    [code, chosen + "\ud800"], [code, code], [code, chosen, chosen.trim(), "setup-confirm"],
  ]) {
    fillSetup(el, next, confirm, proof);
    submit(el["setup-form"]);
    assert.ok(!el["setup-error"].hidden && el["setup-error"].textContent);
    assert.equal(el[field || "setup-password"]["aria-invalid"], "true");
    assert.deepEqual(requests, ["GET /api/state"]);
  }
});

test("owner setup submits once, hides secrets and offers explicit sign-in after a bodyless 204", async () => {
  for (const next of [chosen, "🗻".repeat(15), "🗻".repeat(128)]) {
    const { el, requests, posts, notices } = await panel(fresh, 204, on);
    assert.ok(el["login-form"].hidden);
    fillSetup(el, next);
    el["show-setup-code"].onclick();
    assert.equal(el["setup-code"].type, "text");
    submit(el["setup-form"]);
    submit(el["setup-form"]);
    assert.ok(el["setup-submit"].disabled);
    await settle();
    assert.deepEqual(posts, [{ code, newPassword: next, confirmPassword: next }]);
    assert.deepEqual(requests, ["GET /api/state", "POST /api/setup"]);
    assert.equal(notices.length, 1);
    assert.ok(el.dashboard.hidden && el["setup-form"].hidden && !el["login-form"].hidden);
    assert.ok(el.password.focused && el["login-error"].hidden && !el["login-success"].hidden);
    assert.match(el["login-success"].textContent, /войдите/i);
    for (const id of ["password", "setup-code", "setup-password", "setup-confirm"]) {
      assert.equal(el[id].type, "password");
      assert.equal(el[id].value, "");
    }
    el.password.value = next;
    submit(el["login-form"]);
    await settle();
    assert.ok(!el.dashboard.hidden);
    assert.deepEqual(posts[1], { password: next });
  }
});

function fillChange(el, next = chosen, confirm = next, current = code) {
  el["current-password"].value = current;
  el["new-password"].value = next;
  el["confirm-password"].value = confirm;
}

function openChange(el) {
  assert.ok(el["change-password"] && !el["change-password"].disabled, "change action unavailable");
  el["change-password"].onclick();
  assert.ok(el["password-dialog"].open && el["current-password"].focused);
  fillChange(el);
}

function assertChangeClosed(el) {
  assert.ok(!el["password-dialog"].open);
  for (const id of ["current-password", "new-password", "confirm-password"]) {
    assert.equal(el[id].value, "");
    assert.equal(el[id].type, "password");
  }
}

test("owner change cancellation, Escape and logout clear every field and never save", async () => {
  const { el, requests } = await panel(on, 204);
  for (const close of [() => el["password-cancel"].onclick(), () => el["password-dialog"].close(), () => el.logout.onclick()]) {
    openChange(el);
    for (const id of ["current-password", "new-password", "confirm-password"]) {
      el["show-" + id].onclick();
      assert.equal(el[id].type, "text");
      assert.match(el["show-" + id]["aria-label"], /скрыть/i);
    }
    close();
    await settle();
    assertChangeClosed(el);
    submit(el["password-form"]);
  }
  assert.deepEqual(requests, ["GET /api/state", "POST /api/logout"]);
});

test("owner background refresh pauses only Save and never replays an attempted change", async () => {
  for (const cancel of [false, true]) {
    let finish;
    const pending = new Promise(resolve => { finish = resolve; });
    const { el, channel, document, requests, posts } = await panel(on, pending, 204);
    openChange(el);
    if (cancel) document.visibilitychange();
    else channel.onmessage({ data: "changed" });
    await settle();
    const save = el["password-submit"];
    assert.equal(save.disabled, true);
    assert.ok(save.classList.contains("busy"));
    assert.ok(!el["password-cancel"].disabled && !el["new-password"].readOnly);
    assert.equal(el["new-password"].value, chosen);
    submit(el["password-form"]);
    if (cancel) {
      el["password-cancel"].onclick();
      assertChangeClosed(el);
    }
    finish(on);
    await settle();
    assert.equal(save.disabled, false);
    assert.ok(!save.classList.contains("busy"));
    assert.deepEqual(requests, ["GET /api/state", "GET /api/state"]);
    if (cancel) openChange(el);
    submit(el["password-form"]);
    assert.ok(save.disabled && el["password-cancel"].disabled);
    await settle();
    assertChangeClosed(el);
    assert.deepEqual(posts, [{ currentPassword: code, newPassword: chosen, confirmPassword: chosen }]);
    assert.equal(requests[2], "POST /api/password");
  }
});

test("owner change checks confirmation and previous password, works without a WAN", async () => {
  const { el, requests, posts } = await panel({ guard: on, profile: { arch: "mips-3.4", error: "Нет RCI" } }, 204);
  openChange(el);
  for (const [next, confirm, current] of [[code, code, code], ["short", "short", code],
    [chosen, chosen.trim(), code], [chosen, chosen, ""]]) {
    fillChange(el, next, confirm, current);
    submit(el["password-form"]);
    assert.ok(!el["password-error"].hidden);
    assert.deepEqual(requests, ["GET /api/state"]);
  }
  const next = "🗻".repeat(128);
  fillChange(el, next, next, chosen);
  submit(el["password-form"]);
  submit(el["password-form"]);
  assert.ok(el["password-submit"].disabled && el["password-cancel"].disabled);
  let blocked = false;
  el["password-dialog"].oncancel({ preventDefault() { blocked = true; } });
  assert.ok(blocked);
  await settle();
  assertChangeClosed(el);
  assert.ok(el.dashboard.hidden && !el.login.hidden && !el["login-form"].hidden);
  assert.match(el["login-success"].textContent, /пароль изменён/i);
  assert.deepEqual(posts, [{ currentPassword: chosen, newPassword: next, confirmPassword: next }]);
  assert.deepEqual(requests, ["GET /api/state", "POST /api/password"]);
});

test("owner failures retain the correct form, permit manual retry and never replay a write", async () => {
  for (const change of [true, false]) {
    const form = change ? "password" : "setup";
    for (const [status, error] of [[403, "Неверные данные."], [422, "Пароли не совпадают."],
      [423, "Панель занята."], [429, "Повторите через минуту."], [503, "Не удалось сохранить пароль."]]) {
      const { el, tick, requests, notices } = await panel(change ? on : fresh, { failure: status, error }, 204);
      if (change) openChange(el);
      else fillSetup(el);
      submit(el[form + "-form"]);
      await settle();
      assert.ok(change ? el["password-dialog"].open : !el["setup-form"].hidden);
      assert.ok(!el[form + "-error"].hidden && el[form + "-error"].textContent.includes(error));
      assert.ok(el["login-success"].hidden);
      await tick(130000);
      assert.deepEqual(requests, ["GET /api/state", "POST /api/" + form]);
      assert.deepEqual(notices, []);
      if (change) fillChange(el);
      else fillSetup(el);
      submit(el[form + "-form"]);
      await settle();
      assert.ok(!el["login-success"].hidden);
      assert.deepEqual(requests, ["GET /api/state", "POST /api/" + form, "POST /api/" + form]);
    }
  }
});

test("owner stale setup or restarted service redirects to login without claiming a change", async () => {
  for (const change of [true, false]) {
    const { el, requests, notices } = await panel(change ? on : fresh, change ? 401 : 409);
    if (change) openChange(el);
    else fillSetup(el);
    submit(el[change ? "password-form" : "setup-form"]);
    await settle();
    assertChangeClosed(el);
    assert.ok(el["setup-form"].hidden && !el["login-form"].hidden && el.dashboard.hidden);
    assert.ok(el["login-success"].hidden && !el["login-error"].hidden);
    assert.equal(el["setup-password"].value, "");
    assert.equal(requests.length, 2);
    assert.deepEqual(notices, []);
  }
});

test("owner interrupted response or unexpected 200 never implies success or another POST", async () => {
  for (const change of [true, false]) {
    for (const reply of [null, on]) {
      const { el, requests, tick } = await panel(change ? on : fresh, reply);
      if (change) openChange(el);
      else fillSetup(el);
      const action = change ? "password" : "setup";
      submit(el[action + "-form"]);
      await settle();
      await tick(180000);
      assert.ok(el["login-success"].hidden);
      assert.match(el[action + "-error"].textContent, /не удалось подтвердить/i);
      assert.equal(el[action + "-submit"].disabled, false);
      assert.deepEqual(requests.filter(r => r.startsWith("POST")), ["POST /api/" + action]);
    }
  }
});

test("owner change is locked by a probe or update, including after another tab starts one", async () => {
  for (const next of [withUpdate(installing), { guard: on, probe: { running: true, results: [] } }]) {
    const { el, channel, requests } = await panel(on, next);
    openChange(el);
    channel.onmessage();
    await settle();
    assertChangeClosed(el);
    assert.ok(el["change-password"].disabled);
    el["change-password"].onclick();
    submit(el["password-form"]);
    assert.ok(!el["password-dialog"].open);
    assert.deepEqual(requests, ["GET /api/state", "GET /api/state"]);
  }
});

test("owner success in another tab clears credentials immediately and stale reads cannot restore access", async () => {
  for (const setup of [false, true]) {
    const first = await panel(setup ? fresh : on, 204);
    if (setup) fillSetup(first.el);
    else openChange(first.el);
    submit(first.el[setup ? "setup-form" : "password-form"]);
    await settle();
    assert.equal(first.notices.length, 1);
    const data = first.notices[0];
    assert.ok(!JSON.stringify(data).includes(chosen) && !JSON.stringify(data).includes(code));
    let finish;
    const pending = new Promise(resolve => { finish = resolve; });
    const { el, channel, requests } = await panel(setup ? fresh : on, pending);
    if (setup) fillSetup(el);
    else {
      openChange(el);
      channel.onmessage();
    }
    channel.onmessage({ data });
    assertChangeClosed(el);
    assert.ok(el.dashboard.hidden && !el.login.hidden && el["setup-form"].hidden);
    assert.equal(el["setup-code"].value, "");
    assert.equal(el["setup-password"].value, "");
    assert.equal(el["setup-confirm"].value, "");
    finish(on);
    await settle();
    assert.ok(el.dashboard.hidden && !el["login-form"].hidden && !el["login-success"].hidden);
    assert.ok(requests.every(r => r === "GET /api/state"));
  }
});

test("owner navigation clears revealed fields and rechecks stale setup after a cached page returns", async () => {
  for (const first of [fresh, on, 401]) {
    const { el, requests, window } = await panel(first, 401);
    const id = first === fresh ? "setup-password" : first === on ? "new-password" : "password";
    if (first === on) openChange(el);
    if (first === fresh) fillSetup(el);
    el[id].value = chosen;
    el["show-" + id].onclick();
    window.pagehide?.({ persisted: true });
    assert.equal(el[id].value, "");
    assert.equal(el[id].type, "password");
    assertChangeClosed(el);
    assert.equal(el["setup-code"].value, "");
    window.pageshow({ persisted: true });
    await settle();
    assert.ok(el.dashboard.hidden && el["setup-form"].hidden && !el["login-form"].hidden);
    assert.ok(requests.every(r => r === "GET /api/state"));
  }
});

test("owner and update submissions stay mutually exclusive while awaiting a reply", async () => {
  for (const ownerFirst of [true, false]) {
    let finish;
    const pending = new Promise(resolve => { finish = resolve; });
    const { el, requests } = await panel(withUpdate(offered), pending);
    if (ownerFirst) {
      openChange(el);
      submit(el["password-form"]);
      assert.ok(el["update-check"].disabled && el["update-install"].disabled);
      el["update-check"].onclick();
      el["update-install"].onclick();
      assert.ok(!el["update-confirm"].open);
    } else {
      el["update-check"].onclick();
      assert.ok(el["change-password"].disabled);
      el["change-password"].onclick();
      assert.ok(!el["password-dialog"].open);
    }
    finish(ownerFirst ? 423 : on);
    await settle();
    assert.deepEqual(requests, ["GET /api/state", ownerFirst ? "POST /api/password" : "POST /api/update/check"]);
    assert.ok(!el["change-password"].disabled && !el["update-check"].disabled);
  }
});

function assertUnconfirmed(el) {
  el.dismiss.onclick();
  assert.notEqual(el["guard-panel"].dataset.state, "on", "stale green status after a failed read");
  assert.ok(!el["guard-problem"].hidden && !el["guard-retry"].hidden && !el["guard-retry"].disabled);
  assert.ok(el["guard-toggle"].hidden && el["guard-repair"].hidden && el["guard-disable"].hidden);
  assert.ok(el.restore.disabled && el.list.child.child.disabled, "unsafe location changes still available");
  assert.ok(!el["guard-confirm"].open);
}

for (const [reason, failure] of [["lost response", null], ["partial change", 422]]) {
  test("guard disable with " + reason + " and unavailable state retries only reads", async () => {
    const { el, requests } = await panel(on, failure, null, null, off);
    el["guard-toggle"].onclick();
    el["guard-accept"].onclick();
    await settle();
    assertUnconfirmed(el);
    el["guard-retry"].onclick();
    await settle();
    assertUnconfirmed(el);
    el["guard-retry"].onclick();
    await settle();
    assert.equal(el["guard-panel"].dataset.state, "off");
    assert.ok(el["guard-retry"].hidden && !el.restore.disabled && !el.list.child.child.disabled);
    assert.deepEqual(requests, ["GET /api/state", "POST /api/guard", "GET /api/state", "GET /api/state", "GET /api/state"]);
  });
}

test("failed cross-tab synchronization cancels a pending confirmation", async () => {
  const { el, requests, channel } = await panel(on, null, { ...off, enabled: true, error: "Ошибка правил" });
  el["guard-toggle"].onclick();
  assert.ok(el["guard-confirm"].open);
  channel.onmessage();
  await settle();
  assertUnconfirmed(el);
  el["guard-retry"].onclick();
  await settle();
  assert.ok(el["guard-retry"].hidden && !el["guard-repair"].hidden && !el["guard-disable"].hidden);
  assert.ok(el.restore.disabled && el.list.child.child.disabled);
  assert.deepEqual(requests, ["GET /api/state", "GET /api/state", "GET /api/state"]);
});

test("boot protection cannot silently turn off the ordinary switch",async()=>{
  const both={...on,bootEnabled:true,bootActive:true};
  const {el,requests}=await panel(on,both,on);
  assert.equal(el["boot-toggle"]["aria-checked"],"false");
  el["boot-toggle"].onclick();
  assert.ok(el["guard-confirm"].open);
  assert.equal(el["boot-enable-info"].hidden,false);
  el["guard-accept"].onclick();
  await settle();
  assert.equal(el["boot-toggle"]["aria-checked"],"true");
  assert.equal(el["guard-toggle"].disabled,true);
  el["boot-toggle"].onclick();
  assert.equal(el["boot-disable-info"].hidden,false);
  el["guard-accept"].onclick();
  await settle();
  assert.equal(el["guard-toggle"].disabled,false);
  assert.equal(el["guard-toggle"]["aria-checked"],"true");
  assert.deepEqual(requests,["GET /api/state","POST /api/boot","POST /api/boot"]);
});

test("detected values and both boot confirmations refer to the displayed WAN", async () => {
  const both = { ...on, bootEnabled: true, bootActive: true };
  const { el, posts } = await panel(on, both);
  assert.equal(el["guard-panel"].dataset.state, "on");
  for (const [id, text] of [
    ["profile-url", "https://10.13.6.9:9443"], ["profile-arch", "mipsel-3.4"],
    ["profile-home", "10.13.6.9/23 · br5"], ["profile-policy", "Office · Policy7"],
    ["profile-mark", "0x1a2b"], ["profile-tables", "4103 / 7103"], ["profile-wan", "GigabitEthernet0/Vlan2"],
  ]) assert.equal(el[id]?.textContent, text);
  el["boot-toggle"].onclick();
  for (const value of ["Office", "Policy7", "br5", "0x1a2b", "4103", "7103", "GigabitEthernet0/Vlan2"]) {
    assert.ok(el["guard-target"].textContent.includes(value), value);
  }
  el["guard-accept"].onclick();
  await settle();
  assert.deepEqual(posts, [{ revision: "1", enabled: true, confirm: true }]);
  el["boot-toggle"].onclick();
  assert.ok(el["guard-target"].textContent.includes("GigabitEthernet0/Vlan2"));
  assert.equal(el["boot-disable-info"].hidden, false);
});

test("profile sync closes old boot and location dialogs without resubmitting", async () => {
  const next = { guard: on, profile: { ...detected, wan: "Ethernet1.35" } };
  const { el, channel, requests } = await panel(on, next, on);
  el["boot-toggle"].onclick();
  channel.onmessage();
  await settle();
  assert.ok(!el["guard-confirm"].open);
  el["guard-accept"].onclick();
  assert.equal(el["profile-wan"]?.textContent, "Ethernet1.35");
  el.restore.onclick();
  assert.ok(el.confirm.open);
  channel.onmessage();
  await settle();
  assert.ok(!el.confirm.open);
  el.accept.onclick();
  assert.deepEqual(requests, ["GET /api/state", "GET /api/state", "GET /api/state"]);
});

test("an uncertain provider disables boot changes only and explains why", async () => {
  const profile = { ...detected, wan: "", wanError: "Найдено два провайдера" };
  const { el, requests } = await panel({ guard: on, profile }, on);
  assert.equal(el["boot-toggle"].disabled, true);
  assert.ok(el["profile-error"]?.textContent.includes("два провайдера"));
  assert.ok(!el["guard-toggle"].disabled && !el.restore.disabled && !el.refresh.disabled && !el.list.child.child.disabled);
  el["boot-toggle"].onclick();
  assert.ok(!el["guard-confirm"].open);
  el["profile-refresh"].onclick();
  await settle();
  assert.ok(!el["boot-toggle"].disabled);
  assert.deepEqual(requests, ["GET /api/state", "GET /api/state"]);
});

test("a missing policy preserves the unprotected catalog but never permits activation", async () => {
  const profile = { ...detected, policy: "", policyError: "Не найдена политика" };
  const { el } = await panel({ guard: off, profile });
  assert.ok(el["guard-toggle"].disabled && el["boot-toggle"].disabled);
  assert.ok(!el.refresh.disabled && !el.probe.disabled && !el.restore.disabled && !el.list.child.child.disabled);
  el["guard-toggle"].onclick();
  assert.ok(!el["guard-confirm"].open);
  assert.ok(el["profile-error"].textContent.includes("Не найдена политика"));
});

test("changed Home blocks writes, renewal and new probes even after synchronization", async () => {
  const stale = { guard: off, profile: { ...detected, bridge: "br9" }, homeError: "Мост изменился",
    parametersChanged: true, current: "1" };
  const { el, channel, requests } = await panel(stale, stale);
  channel.onmessage();
  await settle();
  assert.ok(el["profile-error"]?.textContent.includes("Мост изменился"));
  for (const name of ["change", "refresh", "probe", "renew", "restore", "guard-toggle", "boot-toggle"]) {
    assert.ok(el[name].disabled, name);
  }
  assert.ok(el["import-form"].querySelector(".primary").disabled && el.list.child.child.disabled);
  el["guard-toggle"].onclick();
  el.restore.onclick();
  el.renew.onclick();
  assert.ok(!el.confirm.open && !el["guard-confirm"].open);
  assert.deepEqual(requests, ["GET /api/state", "GET /api/state"]);
});

test("active boot protection with no provider cannot be expanded, disabled or presented as verified", async () => {
  const profile = { ...detected, wan: "", wanError: "Неизвестный канал" };
  const { el } = await panel({ guard: { ...on, bootEnabled: true, bootError: "Проверка не пройдена" }, profile });
  assert.ok(el["guard-repair"].disabled && el["guard-disable"].disabled && el.restore.disabled);
  assert.equal(el["boot-row"].dataset.state, "error");
  el["guard-repair"].onclick();
  el["guard-disable"].onclick();
  assert.ok(!el["guard-confirm"].open);
});

test("ordinary emergency removal stays explicit when RCI is unavailable", async () => {
  const { el } = await panel({ guard: { enabled: true, active: false, error: "Нет RCI" },
    profile: { arch: "mips-3.4", error: "Нет RCI" }, homeError: "Нет RCI", emergencyOff: true });
  assert.ok(el["guard-repair"].disabled && !el["guard-disable"].disabled && el.restore.disabled);
  el["guard-disable"].onclick();
  assert.ok(el["guard-confirm"].open && !el["guard-disable-info"].hidden);
  assert.ok(!el["guard-target"].textContent.includes("undefined"));
});

test("plain text diagnostics are cleared on logout", async () => {
  const label = "<img src=x onerror=alert(1)>";
  const { el } = await panel({ guard: on, profile: { ...detected, policyName: label } }, off);
  assert.ok(el["profile-policy"]?.textContent.includes(label));
  el["guard-toggle"].onclick();
  assert.ok(el["guard-target"].textContent.includes(label));
  el["guard-cancel"].onclick();
  el.logout.onclick();
  await settle();
  for (const key of ["profile-url", "profile-home", "profile-wan", "profile-policy", "guard-target"]) {
    assert.equal(el[key].textContent, "");
  }
});

test("a different detected WAN cannot be confirmed as a repair or removal of the saved boot restriction", async () => {
  const { el, requests } = await panel({
    guard: { ...on, bootEnabled: true, bootError: "Изменился провайдер" }, bootMismatch: true,
  });
  assert.ok(el["guard-repair"].disabled && el["guard-disable"].disabled && el.restore.disabled);
  el["guard-repair"].onclick();
  el["guard-disable"].onclick();
  assert.ok(!el["guard-confirm"].open);
  assert.deepEqual(requests, ["GET /api/state"]);
});

test("removing old ordinary filters never labels an unconfirmed target as their owner", async () => {
  const { el } = await panel({ guard: { enabled: true, active: false, error: "Изменилась политика" } });
  el["guard-disable"].onclick();
  assert.ok(el["guard-confirm"].open);
  assert.ok(!el["guard-target"].textContent.includes("Office"));
});

test("unverified network suppresses any stale active-filter claim", async () => {
  const { el } = await panel({ guard: on, homeError: "Сменился мост" });
  assert.ok(!el["guard-state"].textContent.includes("действуют"));
  assert.ok(el["guard-toggle"].disabled && el["boot-toggle"].disabled);
});

test("running probe locks both layers and catalog changes, stop remains available on Home drift", async t => {
  const { el } = await panel({ guard: on, homeError: "Сменился мост", probe: {
    id: "job", startedAt: "2026-01-01T00:00:00Z", running: true, total: 1, done: 0, results: [],
  } }, off);
  t.after(async () => { el.logout.onclick(); await settle(); });
  for (const id of ["guard-toggle", "boot-toggle", "guard-repair", "guard-disable", "change", "refresh", "restore"]) {
    assert.ok(el[id].disabled, id);
  }
  assert.ok(!el["probe-stop"].hidden && !el["probe-stop"].disabled);
});

test("boot repair requires explicit ownership even when an inactive filter masks drift", async () => {
  const profile = { ...detected, policy: "Policy8", wan: "Ethernet1.35" };
  const guard = { enabled: true, active: false, error: "Ошибка правил", bootEnabled: true, bootError: "Проверьте правила" };
  for (const bootMismatch of [true, undefined]) {
    const { el, requests } = await panel({ guard, profile, bootMismatch });
    for (const key of ["guard-disable", "guard-repair"]) {
      el[key].onclick();
      el["guard-accept"].onclick();
      assert.ok(el[key].disabled && !el["guard-confirm"].open, key);
    }
    assert.deepEqual(requests, ["GET /api/state"]);
  }
  const { el, posts } = await panel({ guard, profile, bootMismatch: false }, on);
  el["guard-repair"].onclick();
  assert.ok(el["guard-confirm"].open);
  assert.ok(el["guard-target"].textContent.includes("Ethernet1.35"));
  el["guard-accept"].onclick();
  await settle();
  assert.deepEqual(posts, [{ revision: "1", enabled: true, confirm: true }]);
});

test("an unowned WAN denial is explained separately from the regular guard", async () => {
  const { el } = await panel({ guard: on, bootMismatch: true });
  assert.ok(el["boot-toggle"].disabled && !el["guard-toggle"].disabled);
  assert.ok(el["boot-note"].textContent.includes("уже запрещён"));
});

test("panel version is visible with no locations and checks only on explicit request", async () => {
  const empty = { ...withUpdate(installed), locations: [] };
  const { el, requests, posts, tick } = await panel(empty, empty, { ...empty, update: { ...installed, checked: true } });
  assert.equal(el["panel-version"]?.textContent, installed.installed);
  assert.ok(!el["panel-update"].hidden && !el["update-check"].disabled && el["update-install"].hidden);
  assert.ok(el["update-status"].hidden);
  el["profile-refresh"].onclick();
  await settle();
  await tick(600000);
  assert.deepEqual(requests, ["GET /api/state", "GET /api/state"]);
  el["update-check"].onclick();
  assert.ok(el["update-check"].disabled);
  await settle();
  assert.deepEqual(requests.slice(2), ["POST /api/update/check"]);
  assert.deepEqual(posts, [{ revision: "r1" }]);
  assert.ok(el["update-install"].hidden && !el["update-check"].disabled);
  assert.match(el["update-status"].textContent, /последняя|актуальн|нет обновлений/i);
});

test("panel update has a distinct confirmation, cancellation never changes VPN or installs", async () => {
  const { el, requests } = await panel(withUpdate(installed), withUpdate(offered));
  assert.ok(el["update-check"], "missing version control");
  el["update-check"].onclick();
  await settle();
  assert.ok(!el["update-install"].hidden);
  assert.match(el["update-install"].textContent, /Установить 1\.6\.1-1/);
  el["update-install"].onclick();
  assert.ok(el["update-confirm"].open && !el.confirm.open && !el["guard-confirm"].open);
  assert.match(el["update-target"].textContent, /1\.6\.0-1.*1\.6\.1-1/);
  el["update-cancel"].onclick();
  el["update-accept"].onclick();
  assert.ok(!el["update-confirm"].open);
  assert.deepEqual(requests, ["GET /api/state", "POST /api/update/check"]);
});

test("panel update confirmation closes when another tab replaces the offer at the same revision", async () => {
  const { el, channel, requests } = await panel(withUpdate(offered), withUpdate({ ...offered, id: "other" }));
  assert.ok(el["update-install"], "missing install action");
  el["update-install"].onclick();
  assert.ok(el["update-confirm"].open);
  channel.onmessage();
  await settle();
  assert.ok(!el["update-confirm"].open);
  el["update-accept"].onclick();
  assert.deepEqual(requests, ["GET /api/state", "GET /api/state"]);
});

test("panel update conflicts invalidate expired offers and never replay an install", async () => {
  const { el, posts, requests } = await panel(withUpdate(offered), { failure: 409, error: "Предложение устарело" }, on);
  assert.ok(el["update-install"]);
  el["update-install"].onclick();
  el["update-accept"].onclick();
  el["update-accept"].onclick();
  await settle();
  assert.ok(el["update-install"].hidden && !el["update-confirm"].open);
  assert.match(el["update-status"].textContent, /устарело/);
  assert.deepEqual(requests, ["GET /api/state", "POST /api/update/install", "GET /api/state"]);
  assert.deepEqual(posts, [{ revision: "r1", id: "opaque", confirm: true }]);
});

test("panel update outages and bad signatures are distinct, retry is manual", async () => {
  for (const [failure, error] of [[502, "Нет ответа от GitHub"], [429, "GitHub ограничил запросы"], [422, "Не удалось проверить подпись"]]) {
    const { el, requests, tick } = await panel(on, { failure, error }, on);
    assert.ok(el["update-check"]);
    el["update-check"].onclick();
    await settle();
    await tick(600000);
    assert.ok(el["update-status"].textContent.includes(error));
    assert.ok(!el["update-check"].disabled && el["update-install"].hidden && !el["guard-toggle"].disabled);
    assert.equal(requests.filter(x => x.startsWith("POST")).length, 1);
  }
});

test("panel update storage failures and invalid outcomes are never reported as success", async () => {
  for (const update of [
    { ...installed, unavailable: true, error: "Проверьте накопитель /opt" },
    { ...installed, target: offered.available, result: "updated" },
    { ...installed, result: "unknown" },
    { ...offered, id: "" },
  ]) {
    const { el, timers } = await panel(withUpdate(update));
    assert.ok(el["update-status"] && !el["update-status"].hidden);
    assert.match(el["update-status"].textContent, /проверьте|не удалось/i);
    assert.doesNotMatch(el["update-status"].textContent, /панель обновлена|последняя версия/i);
    assert.ok(el["update-install"].hidden && !el["guard-toggle"].disabled && !el.probe.disabled);
    assert.equal(timers.size, 0);
  }
});

test("panel update cannot start during a probe or with a changed Home", async () => {
  for (const extra of [{ probe: { results: [], running: true } }, { homeError: "Изменился мост" }]) {
    const { el, requests } = await panel({ ...withUpdate(offered), ...extra });
    assert.ok(el["update-check"]?.disabled && el["update-install"]?.disabled);
    el["update-check"].onclick();
    el["update-install"].onclick();
    el["update-accept"].onclick();
    assert.ok(!el["update-confirm"].open);
    assert.deepEqual(requests, ["GET /api/state"]);
  }
});

test("panel update locks conflicting controls, closes stale dialogs and leaves logout available", async () => {
  const { el, requests, channel, timers, tick } = await panel(withUpdate(installed), withUpdate(installing), off);
  el.restore.onclick();
  assert.ok(el.confirm.open);
  channel.onmessage();
  await settle();
  assert.ok(!el.confirm.open);
  for (const id of ["guard-toggle", "boot-toggle", "change", "refresh", "probe", "renew", "restore", "update-check"]) {
    assert.ok(el[id]?.disabled, id);
  }
  assert.ok(el.list.child.child.disabled && el["import-form"].querySelector(".primary").disabled && !el.logout.disabled);
  assert.match(el["update-status"].textContent, /1\.6\.1-1/);
  el.logout.onclick();
  await settle();
  await tick();
  assert.equal(el["panel-version"].textContent, "");
  assert.equal(timers.size, 0);
  assert.deepEqual(requests, ["GET /api/state", "GET /api/state", "POST /api/logout"]);
});

for (const [kind, reply] of [["an accepted", withUpdate(installing)], ["a lost", null]]) {
  test("panel update follows " + kind + " install with bounded local reads and reopens login on 401", async () => {
    const { el, posts, requests, tick, pages, timers } = await panel(withUpdate(offered), reply, 423, null, installing, 401);
    assert.ok(el["update-install"]);
    el["update-install"].onclick();
    el["update-accept"].onclick();
    await settle();
    assert.ok(!el["update-confirm"].open && el.probe.disabled);
    assert.equal(timers.size, 1);
    for (let n = 0; n < 4; n++) await tick();
    assert.deepEqual(posts, [{ revision: "r1", id: "opaque", confirm: true }]);
    assert.deepEqual(requests, ["GET /api/state", "POST /api/update/install", ...Array(4).fill("GET /api/update")]);
    assert.equal(pages.length, 1);
    assert.ok(!el.login.hidden && el.dashboard.hidden);
    assert.doesNotMatch(el["login-error"].textContent, /обновлена|успешно/i);
    assert.equal(timers.size, 0);
  });
}

test("panel update reports worker failure, unlocks controls and stops polling", async () => {
  const failure = { ...installed, target: offered.available, result: "failed", error: "Ошибка opkg. Проверьте SSH." };
  const { el, requests, tick, timers, pages } = await panel(withUpdate(installing), failure);
  await tick();
  assert.deepEqual(requests, ["GET /api/state", "GET /api/update"]);
  assert.match(el["update-status"].textContent, /Ошибка opkg/);
  assert.ok(!el.probe.disabled && !el["update-check"].disabled);
  assert.deepEqual(pages, []);
  assert.equal(timers.size, 0);
});

test("panel update after sign-in shows verified outcome without another reload or check", async () => {
  const { el, pages, timers, requests, tick } = await panel(401, withUpdate({ ...installing, installed: offered.available }), updated);
  el.password.value = "dummy";
  el["login-form"].onsubmit({ preventDefault() {} });
  await settle();
  await tick();
  assert.equal(el.password.value, "");
  assert.equal(el["panel-version"]?.textContent, updated.installed);
  assert.match(el["update-status"].textContent, /обновлена/i);
  assert.deepEqual(pages, []);
  assert.deepEqual(requests, ["GET /api/state", "POST /api/login", "GET /api/update"]);
  assert.equal(timers.size, 0);
});

test("panel update times out without claiming success and resumes only after a manual read", async () => {
  const { el, requests, tick, timers } = await panel(withUpdate(installing), null, { ...installed, result: "failed", error: "Прервано" });
  await tick();
  await tick(600000);
  assert.equal(timers.size, 0);
  assert.ok(el["update-retry"] && !el["update-retry"].hidden);
  assert.match(el["update-status"].textContent, /SSH/);
  el["update-retry"].onclick();
  await settle();
  assert.ok(el["update-retry"].hidden);
  assert.match(el["update-status"].textContent, /Прервано/);
  assert.deepEqual(requests, ["GET /api/state", "GET /api/update", "GET /api/update"]);
});

test("panel update ignores a progress response that arrives after logout", async () => {
  let finish;
  const pending = new Promise(resolve => { finish = resolve; });
  const { el, requests, pages, tick, timers } = await panel(withUpdate(installing), pending, off);
  await tick();
  assert.deepEqual(requests, ["GET /api/state", "GET /api/update"]);
  el.logout.onclick();
  await settle();
  finish(updated);
  await settle();
  assert.ok(el.dashboard.hidden && !el.login.hidden);
  assert.equal(timers.size, 0);
  assert.deepEqual(pages, []);
});

test("panel update expires an open confirmation without a scheduled check", async () => {
  const { el, requests, tick } = await panel(withUpdate(offered));
  el["update-install"].onclick();
  await tick(600000);
  assert.ok(!el["update-confirm"].open && el["update-install"].hidden);
  assert.ok(!el["update-check"].disabled);
  assert.match(el["update-status"].textContent, /устарело/);
  el["update-accept"].onclick();
  assert.deepEqual(requests, ["GET /api/state"]);
});

test("panel update never overlaps status reads after a notification from another tab", async () => {
  let finish;
  const pending = new Promise(resolve => { finish = resolve; });
  const { requests, tick, timers, channel } = await panel(withUpdate(installing), pending);
  await tick();
  channel.onmessage();
  await tick(2500);
  assert.deepEqual(requests, ["GET /api/state", "GET /api/update"]);
  finish({ ...installed, result: "failed", error: "Прервано" });
  await settle();
  assert.equal(timers.size, 0);
});

test("panel update reconciles an ambiguous acceptance and rejects historical success", async () => {
  const previous = { ...installed, target: installed.installed, result: "updated" };
  const { el, requests, tick, timers } = await panel(withUpdate(offered), withUpdate(installed), previous);
  el["update-install"].onclick();
  el["update-accept"].onclick();
  await settle();
  await tick();
  assert.deepEqual(requests, ["GET /api/state", "POST /api/update/install", "GET /api/update"]);
  assert.doesNotMatch(el["update-status"].textContent, /панель обновлена/i);
  assert.match(el["update-status"].textContent, /не удалось подтвердить/i);
  assert.equal(timers.size, 0);
});

test("panel update reloads returned client code even if another tab already restored the session", async () => {
  const { requests, tick, timers, pages } = await panel(withUpdate(installing), updated);
  await tick();
  assert.deepEqual(requests, ["GET /api/state", "GET /api/update"]);
  assert.equal(pages.length, 1);
  assert.equal(timers.size, 0);
});

test("dashboard version change reloads the client on profile refresh during an install", async () => {
  const { el, requests, pages, timers, tick } = await panel(withUpdate(installing), withUpdate(updated));
  el["profile-refresh"].onclick();
  await settle();
  await tick();
  assert.deepEqual(requests, ["GET /api/state", "GET /api/state"]);
  assert.deepEqual(pages, ["reload"]);
  assert.ok(el.dashboard.hidden);
  assert.doesNotMatch(el["update-status"].textContent, /панель обновлена/i);
  assert.equal(timers.size, 0);
});

test("dashboard version change reloads a resynchronized tab even if it missed the install", async () => {
  const { channel, requests, pages, timers } = await panel(withUpdate(installed), withUpdate(updated));
  channel.onmessage();
  await settle();
  assert.deepEqual(requests, ["GET /api/state", "GET /api/state"]);
  assert.deepEqual(pages, ["reload"]);
  assert.equal(timers.size, 0);
});

test("dashboard version change during conflict recovery stops before touching the cleared session", async () => {
  const { el, requests, pages, timers } = await panel(withUpdate(offered), 409, withUpdate(updated));
  el["update-install"].onclick();
  el["update-accept"].onclick();
  await settle();
  assert.deepEqual(requests, ["GET /api/state", "POST /api/update/install", "GET /api/state"]);
  assert.deepEqual(pages, ["reload"]);
  assert.ok(el.dashboard.hidden && el["update-status"].hidden && el.notice.hidden);
  assert.equal(timers.size, 0);
});

test("dashboard version already loaded at sign-in tolerates repeated full reads", async () => {
  const { el, channel, requests, pages, timers } = await panel(401, withUpdate(updated), withUpdate(updated), withUpdate(updated));
  el.password.value = "dummy";
  el["login-form"].onsubmit({ preventDefault() {} });
  await settle();
  el["profile-refresh"].onclick();
  await settle();
  channel.onmessage();
  await settle();
  assert.deepEqual(requests, ["GET /api/state", "POST /api/login", "GET /api/state", "GET /api/state"]);
  assert.deepEqual(pages, []);
  assert.match(el["update-status"].textContent, /обновлена/i);
  assert.equal(timers.size, 0);
});

test("install target rejects historical success in a 202 and reconciles with local reads only", async () => {
  const historical = { ...installed, result: "updated", target: installed.installed };
  const { el, requests, timers, tick, pages } = await panel(withUpdate(offered), withUpdate(historical),
    installing, { ...installed, result: "failed", error: "Установка прервана", target: offered.available });
  el["update-install"].onclick();
  el["update-accept"].onclick();
  await settle();
  assert.doesNotMatch(el["update-status"].textContent, /панель обновлена/i);
  assert.ok(el.probe.disabled);
  await tick();
  await tick();
  assert.deepEqual(requests, ["GET /api/state", "POST /api/update/install", "GET /api/update", "GET /api/update"]);
  assert.match(el["update-status"].textContent, /Установка прервана/);
  assert.deepEqual(pages, []);
  assert.equal(timers.size, 0);
});

test("install target rejects historical success from a full dashboard while awaiting a result", async () => {
  const historical = { ...installed, result: "updated", target: installed.installed };
  const { el, requests, pages, timers } = await panel(withUpdate(installing), withUpdate({ ...historical }), withUpdate({ ...historical }));
  for (let i = 0; i < 2; i++) {
    el["profile-refresh"].onclick();
    await settle();
    assert.doesNotMatch(el["update-status"].textContent, /панель обновлена/i);
  }
  assert.deepEqual(requests, ["GET /api/state", "GET /api/state", "GET /api/state"]);
  assert.match(el["update-status"].textContent, /не удалось подтвердить/i);
  assert.deepEqual(pages, []);
  assert.equal(timers.size, 0);
});
