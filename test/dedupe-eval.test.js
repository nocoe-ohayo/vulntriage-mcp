import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { reportSimilarity, reportConcepts, findDuplicates } from "../src/lib/triage.js";

const { pairs } = JSON.parse(
  readFileSync(new URL("../eval/dedupe-pairs.json", import.meta.url), "utf8"));
const scored = pairs.map(p => ({ ...p, ...reportSimilarity(p.a, p.b) }));

function confusion(rows, threshold) {
  const c = { tp: 0, fp: 0, fn: 0, tn: 0 };
  for (const r of rows) {
    const pred = r.similarity >= threshold, gold = r.label === "duplicate";
    if (pred && gold) c.tp++; else if (pred) c.fp++;
    else if (gold) c.fn++; else c.tn++;
  }
  return c;
}

// ------------------------------------------------- cross-language dedupe
test("cross-language: Chinese and English reports of the same bug are duplicates", () => {
  const zh = { title: "导出组件未加权限保护可读取联系人数据库", component: "ContactsProvider",
    summary: "任意应用无需权限即可查询导出的内容提供者并读取全部联系人" };
  const en = { title: "Unguarded exported provider leaks contacts DB",
    component: "com.example.contacts.ContactsProvider",
    summary: "Any app can query the exported provider without permission and read contacts." };
  const sim = reportSimilarity(zh, en);
  assert.equal(sim.verdict, "duplicate", JSON.stringify(sim));
  assert.ok(sim.sharedTerms.some(t => t.startsWith("concept:")));
  assert.ok(sim.signals.some(s => s.includes("concept Jaccard")));
  // find-duplicates surface sees it too, not just the pairwise helper
  const r = findDuplicates({ report: zh, candidates: [en] });
  assert.equal(r.matches[0].verdict, "duplicate");
});

test("cross-language: concept map bridges zh/en keywords deterministically", () => {
  const zh = reportConcepts({ title: "蓝牙配对未验证身份可被中间人窃听", component: "BluetoothGattService" });
  const en = reportConcepts({ title: "Bluetooth pairing MITM eavesdropping", component: "BluetoothGattService" });
  for (const c of ["bluetooth", "pairing", "mitm"]) {
    assert.ok(zh.has(c), `zh missing ${c}`);
    assert.ok(en.has(c), `en missing ${c}`);
  }
  assert.deepEqual(reportConcepts({ title: "蓝牙配对中间人" }),
    reportConcepts({ title: "蓝牙配对中间人" }));
});

test("cross-language: different data type caps at likely-duplicate", () => {
  // Same template, different data: contacts vs SMS provider must not be
  // auto-judged duplicate even though wording is near-identical.
  const contacts = { title: "Unguarded exported provider leaks contacts DB",
    component: "com.example.contacts.ContactsProvider",
    summary: "Any app can query the exported provider without permission and read contacts." };
  const sms = { title: "导出组件未加权限保护可读取短信数据库", component: "SmsProvider",
    summary: "任意应用无需权限即可查询导出的内容提供者并读取全部短信" };
  const sim = reportSimilarity(contacts, sms);
  assert.equal(sim.verdict, "likely-duplicate", JSON.stringify(sim));
  assert.ok(sim.signals.some(s => s.includes("different data type")));
});

test("concept path needs at least 3 concepts per side", () => {
  // Short titles with a tiny concept set must not saturate to duplicate
  // on concept overlap alone.
  const a = { title: "Bluetooth pairing issue", component: "BluetoothService" };
  const b = { title: "蓝牙配对问题", component: "BluetoothService" };
  const sim = reportSimilarity(a, b);
  assert.ok(!sim.signals.some(s => s.includes("concept Jaccard")), JSON.stringify(sim));
});

// ------------------------------------------------------- eval set (pinned)
test("dedupe eval set: 40 labelled pairs, balanced, mixed languages", () => {
  assert.equal(pairs.length, 40);
  assert.equal(pairs.filter(p => p.label === "duplicate").length, 20);
  assert.equal(pairs.filter(p => p.label === "distinct").length, 20);
  for (const lang of ["en-en", "zh-zh", "zh-en"])
    assert.ok(pairs.filter(p => p.lang === lang).length >= 8, lang);
  assert.equal(new Set(pairs.map(p => p.id)).size, pairs.length);
});

// These counts are the numbers published in README.md and
// docs/dedupe-eval.md (precision/recall @0.40 and @0.60). If an
// algorithm change moves them, this test fails on purpose: rerun
// `npm run eval:dedupe` and update the docs with the real new numbers.
test("dedupe eval: published precision/recall still hold", () => {
  assert.deepEqual(confusion(scored, 0.4), { tp: 20, fp: 5, fn: 0, tn: 15 });
  assert.deepEqual(confusion(scored, 0.6), { tp: 20, fp: 0, fn: 0, tn: 20 });
  const crossDup = scored.filter(r => r.lang === "zh-en" && r.label === "duplicate");
  assert.equal(crossDup.length, 8);
  assert.ok(crossDup.every(r => r.verdict === "duplicate"),
    crossDup.map(r => `${r.id}:${r.similarity}`).join(" "));
});
