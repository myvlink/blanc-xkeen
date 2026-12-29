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

async function panel(...replies) {
  const el = {};
  for (const [, tag, id] of html.matchAll(/<(\w+)\s+[^>]*?\bid="([^"]+)"/g)) el[id] = new Element(tag);
  el.row.content = { firstElementChild: { cloneNode: () => new Element("button") } };
  const document = {
    getElementById: id => el[id], createDocumentFragment: () => new Element(),
    addEventListener() {}, querySelectorAll: () => [],
  };
  const requests = [], channel = { postMessage() {} };
  function BroadcastChannel() { return channel; }
  async function fetch(url, options) {
    requests.push(options.method + " " + url);
    const reply = replies.shift();
    if (!reply) throw new TypeError("offline");
    if (typeof reply === "number") return { ok: false, status: reply, json: () => ({ error: "Ошибка" }) };
    return { ok: true, status: 200, json: () => ({
      guard: reply, revision: String(requests.length), configured: true, backup: true,
      active: [], probe: { results: [] }, locations: [{ id: "1", name: "Berlin" }],
    }) };
  }
  const window = { addEventListener() {}, scrollTo() {}, BroadcastChannel };
  vm.runInNewContext(script, { window, document, BroadcastChannel, fetch, AbortController, setTimeout, clearTimeout });
  await settle();
  assert.equal(el["guard-panel"].dataset.state, "on");
  return { el, requests, channel };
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
