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
    this.classList = { toggle() {}, add() {} };
  }
  set innerHTML(_) { throw new Error("untrusted HTML"); }
  setAttribute(key, value) { this[key] = value; }
  querySelector(name) { return this[name] ??= new Element(); }
  replaceChildren(child) { this.child = child; }
  append(child) { this.child = child; }
  addEventListener() {}
  showModal() { this.open = true; }
  close() { this.open = false; this.onclose?.(); }
}

const on = { enabled: true, active: true };
const off = { enabled: false, active: false };

const detected = {
  arch: "mipsel-3.4", address: "10.13.6.9", prefix: 23, bridge: "br5", url: "https://10.13.6.9:9443",
  policyName: "Office", policy: "Policy7", mark: "1a2b", table4: 4103, table6: 7103, wan: "GigabitEthernet0/Vlan2",
};

async function panel(...replies) {
  const el = {};
  for (const [, tag, id] of html.matchAll(/<(\w+)\s+[^>]*?\bid="([^"]+)"/g)) el[id] = new Element(tag);
  el.row.content = { firstElementChild: { cloneNode: () => new Element("button") } };
  const document = {
    getElementById: id => el[id], createDocumentFragment: () => new Element(),
    addEventListener() {}, querySelectorAll: () => [],
  };
  const requests = [], posts = [], channel = { postMessage() {} };
  function BroadcastChannel() { return channel; }
  async function fetch(url, options) {
    requests.push(options.method + " " + url);
    if (options.body) posts.push(JSON.parse(options.body));
    const reply = replies.shift();
    if (!reply) throw new TypeError("offline");
    if (typeof reply === "number") return { ok: false, status: reply, json: () => ({ error: "Ошибка" }) };
    return { ok: true, status: 200, json: () => ({
      profile: detected, guard: reply, bootMismatch: false, revision: String(requests.length), configured: true, backup: true,
      active: [], probe: { results: [] }, locations: [{ id: "1", name: "Berlin" }],
      ...(reply.guard ? reply : {}),
    }) };
  }
  const window = { addEventListener() {}, scrollTo() {}, BroadcastChannel };
  vm.runInNewContext(script, { window, document, BroadcastChannel, fetch, AbortController, setTimeout, clearTimeout });
  await settle();
  return { el, requests, posts, channel };
}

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
