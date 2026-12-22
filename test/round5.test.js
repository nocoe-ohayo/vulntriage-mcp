// round5: CWE/MASVS 映射、SLA 到期日、重复聚类
import { test } from "node:test";
import assert from "node:assert/strict";
import { scoreVuln, mapCwe, generateJiraIssue, triageBatch, findDuplicates } from "../src/lib/triage.js";
import { mapCweAction } from "../src/handlers.js";

const ids = (r) => r.candidates.map(c => c.id);

test("cwe: exported unguarded provider -> CWE-926 + MASVS-PLATFORM-1", () => {
  const r = mapCwe({ title: "exported ContactsProvider, no permission guard, any app reads contacts",
    component: "com.example.ContactsProvider", flags: "exported" });
  assert.ok(ids(r).includes("CWE-926"));
  assert.ok(r.masvs.includes("MASVS-PLATFORM-1"));
  assert.equal(r.candidates[0].confidence, "high");
});

test("cwe: chinese zip-slip -> CWE-22", () => {
  const r = mapCwe({ title: "压缩包解压路径穿越，任意文件覆盖",
    component: "com.example.UnzipService" });
  assert.ok(ids(r).includes("CWE-22"));
});

test("cwe: webview js bridge + tls + plaintext log token", () => {
  assert.ok(ids(mapCwe({ title: "WebView javascript bridge exposed to untrusted origin" })).includes("CWE-749"));
  assert.ok(ids(mapCwe({ title: "certificate validation skipped, tls mitm" })).includes("CWE-295"));
  assert.ok(ids(mapCwe({ title: "bearer token in logcat plaintext" })).includes("CWE-532"));
  assert.ok(ids(mapCwe({ title: "password stored with md5" })).includes("CWE-327"));
});

test("cwe: silent install -> CWE-494, privesc -> CWE-269", () => {
  const r = mapCwe({ title: "silent install, no signature check",
    component: "com.example.InstallService", flags: "exported,privesc" });
  assert.ok(ids(r).includes("CWE-494"));
  assert.ok(ids(r).includes("CWE-269"));
});

test("cwe: vague report gets no invented candidates", () => {
  const r = mapCwe({ title: "something feels off in settings screen" });
  assert.deepEqual(r.candidates, []);
  assert.match(r.note, /not a root-cause verdict/);
});

test("cwe: handler requires title, score embeds cwe", async () => {
  assert.match((await mapCweAction({})).error, /missing required field: title/);
  const s = scoreVuln({ title: "exported provider leaks sms", component: "com.example.SmsProvider",
    impact: "high", exploitability: "functional", flags: "exported,no-ui" });
  assert.ok(ids(s.cwe).includes("CWE-926"));
});

test("sla: reportedAt + slaDays = dueDate, critical is 7d", () => {
  const s = scoreVuln({ title: "silent install", component: "com.example.InstallService",
    impact: "critical", exploitability: "functional", flags: "exported,no-ui,privesc",
    reportedAt: "2026-12-23" });
  assert.equal(s.severity, "Critical");
  assert.deepEqual(s.sla, { reportedAt: "2026-12-23", dueDate: "2026-12-30" });
});

test("sla: no reportedAt, no sla block; bad date throws", () => {
  assert.equal(scoreVuln({ title: "x" }).sla, undefined);
  assert.throws(() => scoreVuln({ title: "x", reportedAt: "23/12/2026" }), /invalid reportedAt/);
  assert.throws(() => scoreVuln({ title: "x", reportedAt: "2026-13-40" }), /invalid reportedAt/);
});

test("jira draft carries CWE labels and SLA due line", () => {
  const j = generateJiraIssue({ title: "exported ContactsProvider leaks contacts",
    component: "com.example.ContactsProvider", impact: "high", exploitability: "functional",
    flags: "exported,no-ui", reportedAt: "2026-12-23" });
  assert.ok(j.labels.includes("cwe-926"));
  assert.match(j.description, /CWE candidates: CWE-926/);
  assert.match(j.description, /SLA due: 2027-01-22/);
});

const dup = (title, impact = "high") => ({ title, component: "com.example.ContactsProvider",
  impact, exploitability: "functional", flags: "exported,no-ui" });

test("clusters: three filings of same bug = one cluster, uniqueCount drops", () => {
  const r = triageBatch({ reports: [
    dup("exported ContactsProvider no permission guard any app reads contacts database"),
    dup("unguarded exported provider leaks contacts database to any app"),
    dup("通讯录 provider 导出没权限，任意应用可读联系人数据库"),
    { title: "bluetooth pairing crash in gatt parser", component: "com.example.BluetoothGattService",
      impact: "medium", exploitability: "poc" },
  ] });
  assert.equal(r.count, 4);
  assert.equal(r.clusters.length, 1);
  assert.deepEqual(r.clusters[0].members, [0, 1, 2]);
  assert.equal(r.uniqueCount, 2);
  // 代表是簇里分最高的
  const rep = r.queue.find(q => q.index === r.clusters[0].representative);
  assert.equal(rep.score, Math.max(...r.queue.filter(q => q.index < 3).map(q => q.score)));
});

test("clusters: pair mode reports clusters too, distinct batch has none", () => {
  const p = findDuplicates({ reports: [dup("exported provider leaks contacts database"),
    dup("exported provider leaks contacts database")] });
  assert.equal(p.clusters.length, 1);
  const none = triageBatch({ reports: [
    { title: "tls certificate validation bypass", impact: "high" },
    { title: "zip slip path traversal in unzip", impact: "high" },
  ] });
  assert.deepEqual(none.clusters, []);
  assert.equal(none.uniqueCount, 2);
});
