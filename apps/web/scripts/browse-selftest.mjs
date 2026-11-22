// node --experimental-strip-types scripts/browse-selftest.mjs
import assert from "node:assert/strict";
import { Encrypter, generateX25519Identity, identityToRecipient } from "age-encryption";
import * as c from "../lib/browse-crypto.ts";

let n = 0;
const t = async (name, fn) => { await fn(); n++; console.log("ok -", name); };

const tab = (browser, profile, window, index, title, url, pinned = false) => ({ browser, profile, window, index, title, url, pinned, lastActiveTs: null });
const doc = {
  version: 1, host: "h", capturedTs: 1,
  tabs: [
    tab("firefox", "p1", 0, 1, "B page", "https://b.example.org/x"),
    tab("chrome", "Default", 1, 0, "Other window", "https://c.example.com/", true),
    tab("chrome", "Default", 0, 1, "Second", "https://a.example.com/two"),
    tab("chrome", "Default", 0, 0, "First", "https://a.example.com/one"),
    tab("chrome", "Default", 0, 2, "Bad", "javascript:alert(1)"),
  ],
};

await t("encrypt/decrypt round trip", async () => {
  const id = await generateX25519Identity();
  const enc = new Encrypter();
  enc.addRecipient(await identityToRecipient(id));
  const ct = await enc.encrypt(JSON.stringify(doc));
  assert.deepEqual(await c.decryptTabsDoc(id, ct), doc);
  const other = await generateX25519Identity();
  await assert.rejects(c.decryptTabsDoc(other, ct));
  assert.equal(c.normalizeIdentity(` ${id.toLowerCase()} \n`), id);
});

await t("identity validation", () => {
  assert.equal(c.normalizeIdentity("nope"), null);
  assert.equal(c.normalizeIdentity("AGE-SECRET-KEY-1"), null);
  assert.equal(c.normalizeIdentity("age1abc"), null);
});

await t("key validation", () => {
  for (const k of ["tabs/h/2026-01-01/09.json.age", "a", "a.b-c_d/e"]) assert.ok(c.isValidKey(k), k);
  for (const k of ["", "/a", "a//b", "a/../b", "a..b", "a b", "a?x", "a\\b", "x".repeat(201), 5, null]) assert.ok(!c.isValidKey(k), String(k));
  assert.ok(c.isValidTabsPrefix("tabs/"));
  assert.ok(c.isValidTabsPrefix("tabs/h/"));
  assert.ok(!c.isValidTabsPrefix("other/"));
  assert.ok(!c.isValidTabsPrefix("tabs/../x"));
});

await t("key indexing and days", () => {
  const idx = c.indexKeys(["tabs/h1/2026-03-02/09.json.age", "tabs/h1/2026-03-02/14.json.age", "tabs/h2/2026-03-01/00.json.age", "tabs/h1/2026-03-02/99.json.age", "junk"]);
  assert.deepEqual(idx.hosts, ["h1", "h2"]);
  assert.deepEqual(Object.keys(idx.byHost.h1["2026-03-02"]), ["9", "14"]);
  assert.deepEqual(c.lastDays(3, new Date("2026-03-02T10:00:00Z")), ["2026-03-02", "2026-03-01", "2026-02-28"]);
  // local mode: a UTC key near midnight lands on the next local day in Asia/Dhaka (UTC+6)
  const tzWas = process.env.TZ; process.env.TZ = "Asia/Dhaka";
  const li = c.indexKeys(["tabs/h1/2026-03-01/20.json.age", "tabs/h1/2026-03-01/05.json.age"], true);
  assert.equal(li.byHost.h1["2026-03-02"][2], "tabs/h1/2026-03-01/20.json.age");
  assert.equal(li.byHost.h1["2026-03-01"][11], "tabs/h1/2026-03-01/05.json.age");
  assert.deepEqual(c.lastDays(2, new Date("2026-03-01T20:00:00Z"), true), ["2026-03-02", "2026-03-01"]);
  if (tzWas === undefined) delete process.env.TZ; else process.env.TZ = tzWas;
});

await t("grouping", () => {
  const g = c.groupTabs(doc.tabs);
  assert.deepEqual(g.map((b) => b.browser), ["chrome", "firefox"]);
  assert.deepEqual(g[0].profiles[0].windows.map((w) => w.window), [0, 1]);
  assert.deepEqual(g[0].profiles[0].windows[0].tabs.map((x) => x.title), ["First", "Second", "Bad"]);
});

await t("search/filter", () => {
  assert.equal(c.filterTabs(doc.tabs, "").length, 5);
  assert.deepEqual(c.filterTabs(doc.tabs, "A.EXAMPLE one").map((x) => x.title), ["First"]);
  assert.deepEqual(c.filterTabs(doc.tabs, "page").map((x) => x.title), ["B page"]);
  assert.equal(c.filterTabs(doc.tabs, "zzz").length, 0);
});

await t("url helpers", () => {
  assert.equal(c.urlHost("https://a.example.com:8080/x"), "a.example.com:8080");
  assert.ok(!c.isSafeHref("javascript:alert(1)"));
  assert.ok(c.isSafeHref("https://x.y"));
  assert.equal(c.urlsText(doc.tabs).split("\n").length, 4);
  assert.throws(() => c.parseTabsDoc('{"version":2}'));
});

console.log(`${n} groups passed`);
