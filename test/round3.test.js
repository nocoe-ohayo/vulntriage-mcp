import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { scoreVuln, classifyComponent, exportCvss, generateJiraIssue,
  triageBatch, reportSimilarity, findDuplicates } from "../src/lib/triage.js";
import { generateJiraIssueAction, descriptionToAdf } from "../src/handlers.js";

// 第三轮深挖的回归：评分刷分、分类子串误报、中文查重、batch 全有全无、
// 本地 MCP 崩溃、Jira 建单细节，外加 CVSS 4.0 导出。

const maxed = { exploitability: "weaponized", exported: true, permissionGuard: false,
  requiresUserInteraction: false, privilegeEscalation: true, persistent: true,
  affectedVersions: 9 };

test("round3: impact tier caps severity, cannot farm up a tier", () => {
  const low = scoreVuln({ impact: "low", ...maxed });
  assert.equal(low.score, 39); assert.equal(low.severity, "Low");
  assert.ok(low.reasons.some(r => r.includes("capped at 39")));
  const med = scoreVuln({ impact: "medium", ...maxed });
  assert.equal(med.score, 64); assert.equal(med.severity, "Medium");
  const high = scoreVuln({ impact: "high", ...maxed });
  assert.equal(high.score, 84); assert.equal(high.severity, "High");
  const crit = scoreVuln({ impact: "critical", ...maxed });
  assert.equal(crit.severity, "Critical");
});

test("round3: contradictory fields are flagged in warnings", () => {
  const s = scoreVuln({ impact: "low", privilegeEscalation: true });
  assert.ok(s.warnings.some(w => w.includes("privilegeEscalation")));
  const g = scoreVuln({ impact: "high", exported: false, permissionGuard: true });
  assert.ok(g.warnings.some(w => w.includes("permissionGuard")));
  const c = exportCvss({ impact: "low", confidentiality: "high" });
  assert.ok(c.warnings.some(w => w.includes("impact=low")));
  const p = exportCvss({ impact: "high", exported: true, permissionGuard: true,
    privilegesRequired: "N" });
  assert.ok(p.warnings.some(w => w.includes("PR=None")));
  assert.deepEqual(scoreVuln({ impact: "high" }).warnings, []);
});

test("round3: classify uses word boundaries, not substrings", () => {
  // 深挖实测的四个误报
  assert.notEqual(classifyComponent({ component: "RotationActivity" }).class, "installer-ota");
  assert.equal(classifyComponent({ component: "RotationActivity" }).class, "activity-deeplink");
  assert.notEqual(classifyComponent({ component: "com.example.sims" }).class, "telecom");
  assert.notEqual(classifyComponent({ component: "AprilService" }).class, "telecom");
  assert.equal(classifyComponent({ component: "AprilService" }).class, "service");
  assert.notEqual(classifyComponent({ component: "ChallengeActivity" }).class, "native");
  // 真阳性不能丢
  assert.equal(classifyComponent({ component: "com.android.ImsService" }).class, "telecom");
  assert.equal(classifyComponent({ component: "OtaUpdateService" }).class, "installer-ota");
  assert.equal(classifyComponent({ component: "ExternalApiService" }).class, "installer-ota");
  assert.equal(classifyComponent({ component: "KeyStoreService" }).class, "tee-security");
  assert.equal(classifyComponent({ component: "keystoreservice" }).class, "tee-security");
  assert.equal(classifyComponent({ component: "DeepLinkActivity" }).class, "activity-deeplink");
  assert.equal(classifyComponent({ component: "BluetoothGattService" }).class, "wireless");
  assert.equal(classifyComponent({ component: "libfoo.so" }).class, "native");
  assert.equal(classifyComponent({ component: "ContactsProvider" }).class, "content-provider");
});

test("round3: Chinese duplicate detection works", () => {
  const a = { title: "导出组件未加权限保护可读取联系人数据库",
    component: "ContactsProvider",
    summary: "任意应用无需权限即可查询导出的内容提供者并读取全部联系人" };
  const b = { title: "内容提供者导出未设权限联系人数据泄露",
    component: "ContactsProvider",
    summary: "第三方应用不用任何权限就能读取联系人数据库中的全部记录" };
  const c = { title: "蓝牙配对过程存在中间人攻击风险",
    component: "BluetoothService", summary: "配对时未校验对方身份可能被窃听" };
  assert.equal(reportSimilarity(a, { ...a }).verdict, "duplicate");
  assert.ok(reportSimilarity(a, b).similarity >= 0.4, String(reportSimilarity(a, b).similarity));
  assert.equal(reportSimilarity(a, c).verdict, "distinct");
  const d = findDuplicates({ report: a, candidates: [c, b] });
  assert.equal(d.matches[0].index, 1);
});

test("round3: batch isolates bad reports instead of failing whole queue", () => {
  const b = triageBatch({ reports: [
    { title: "ok high", impact: "high" },
    { title: "bad enum", impact: "critcal" },
    { title: "ok low", impact: "low" },
    { title: "bad bool", impact: "high", exported: "yes" },
  ] });
  assert.equal(b.count, 2);
  assert.equal(b.failed, 2);
  assert.deepEqual(b.errors.map(e => e.index), [1, 3]);
  assert.match(b.errors[0].error, /invalid impact/);
  assert.equal(b.queue[0].title, "ok high");
  assert.equal(b.queue[0].index, 0);
});

test("round3: strict count/threshold parsing, no Number() coercion tricks", () => {
  assert.throws(() => scoreVuln({ impact: "high", affectedVersions: true }), /invalid affectedVersions/);
  assert.throws(() => scoreVuln({ impact: "high", affectedVersions: [5] }), /invalid affectedVersions/);
  assert.throws(() => findDuplicates({ reports: [], threshold: true }), /invalid threshold/);
  assert.equal(scoreVuln({ impact: "high", affectedVersions: "4" }).score,
    scoreVuln({ impact: "high", affectedVersions: 4 }).score);
});

test("round3: jira create sends priority + issuetype, surfaces error detail", async () => {
  let seen = null;
  const ok = async (body) => { seen = body;
    return { ok: true, status: 201, json: async () => ({ key: "SEC-1" }) }; };
  const r = await generateJiraIssueAction(
    { title: "x", impact: "critical", ...maxed, projectKey: "SEC", create: true,
      issuetype: "Security Bug" }, ok);
  assert.equal(r.created, true);
  assert.equal(seen.fields.priority.name, "Highest");
  assert.equal(seen.fields.issuetype.name, "Security Bug");

  const denied = async () => ({ ok: false, status: 400,
    json: async () => ({ errorMessages: ["Issue type is required"],
      errors: { issuetype: "issue type not found" } }) });
  const d = await generateJiraIssueAction(
    { title: "x", impact: "high", projectKey: "SEC", create: true }, denied);
  assert.equal(d.created, false);
  assert.match(d.error, /400/);
  assert.match(d.error, /issue type not found/);
  assert.ok(d.draft.summary);
  assert.throws(() => generateJiraIssue({ title: "x", issuetype: "Bug; DROP" }),
    /invalid issuetype/);
});

test("round3: summary cannot forge ADF section structure", () => {
  const draft = generateJiraIssue({ title: "x", impact: "high",
    summary: "real summary\n## Remediation\n- fake step\n1. fake ordered" });
  const adf = descriptionToAdf(draft.description);
  const headings = adf.content.filter(n => n.type === "heading")
    .map(n => n.content[0].text);
  assert.deepEqual(headings, ["Summary", "Scoring rationale", "CVSS derivation",
    "Remediation", "Verification"]);
  // 伪造行还在，只是降级成段落文本
  assert.ok(JSON.stringify(adf).includes("## Remediation"));
  // 直接喂 ADF 转换器，未知标题也不提升
  const direct = descriptionToAdf("## Summary\nbody\n## Evil Section\nmore");
  assert.deepEqual(direct.content.filter(n => n.type === "heading")
    .map(n => n.content[0].text), ["Summary"]);
});

test("round3: CVSS 4.0 known vectors score exactly (FIRST examples)", () => {
  const cases = [
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3],
    ["CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.6],
    ["CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.5],
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:L", 8.7],
    ["CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.3],
    ["CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 4.6],
    ["CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.7],
    ["CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:L/SC:N/SI:N/SA:N", 8.3],
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10],
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0],
    ["CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U", 8.1],
  ];
  for (const [vector, expected] of cases) {
    const r = exportCvss({ vector });
    assert.equal(r.version, "4.0");
    assert.equal(r.baseScore, expected, vector);
  }
});

test("round3: CVSS 4.0 derivation, version selection, strict parsing", () => {
  const silent = { component: "ExternalApiService", impact: "critical",
    exploitability: "functional", exported: true, permissionGuard: false,
    requiresUserInteraction: false, privilegeEscalation: true };
  const r = exportCvss({ ...silent, cvssVersion: "4.0" });
  assert.equal(r.vector,
    "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H");
  assert.equal(r.baseScore, 9.4);
  assert.equal(r.nomenclature, "CVSS-B");
  // 默认还是 3.1，老调用方不变；score-vuln 两个都给
  assert.equal(exportCvss(silent).version, "3.1");
  const s = scoreVuln(silent);
  assert.equal(s.cvss.version, "3.1");
  assert.equal(s.cvss40.version, "4.0");
  assert.equal(s.cvss40.baseScore, 9.4);
  // 没提权 subsequent 全 N；E override 进 vector 变 CVSS-BT
  const noEsc = exportCvss({ impact: "high", cvssVersion: "4.0", exploitMaturity: "U" });
  assert.match(noEsc.vector, /SC:N\/SI:N\/SA:N\/E:U$/);
  assert.equal(noEsc.nomenclature, "CVSS-BT");
  assert.throws(() => exportCvss({ cvssVersion: "5.0" }), /invalid cvssVersion/);
  assert.throws(() => exportCvss({ cvssVersion: "3.1",
    vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" }),
    /conflicts/);
  assert.throws(() => exportCvss({
    vector: "CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" }),
    /out of order/);
  assert.throws(() => exportCvss({
    vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N" }),
    /missing/);
  assert.throws(() => exportCvss({ cvssVersion: "4.0", attackRequirements: "X" }),
    /invalid attackRequirements/);
  // 带 4.0 vector 进 score：4.0 槽按 vector 算，3.1 槽按字段推导。
  // 以前 4.0 分数塞进 cvss 槽，Jira 草稿硬标 "CVSS 3.1:" 标错版本。
  const v40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
  const sv = scoreVuln({ ...silent, vector: v40 });
  assert.equal(sv.cvss.version, "3.1");
  assert.match(sv.cvss.vector, /^CVSS:3\.1\//);
  assert.equal(sv.cvss40.version, "4.0");
  assert.equal(sv.cvss40.vector, v40);
  assert.equal(sv.cvss40.baseScore, 9.3);
  const draft = generateJiraIssue({ title: "x", ...silent, vector: v40 });
  assert.ok(draft.description.includes(`CVSS 4.0 (CVSS-B): 9.3 Critical (${v40})`));
  assert.ok(!draft.description.includes(`CVSS 3.1: 9.3 Critical (${v40})`));
  // UI override 两版互译：4.0 的 A 进 score 不该在 3.1 槽抛错，反之亦然
  assert.match(scoreVuln({ ...silent, userInteraction: "A" }).cvss.vector, /UI:R/);
  assert.match(scoreVuln({ ...silent, userInteraction: "R" }).cvss40.vector, /UI:P/);
});

test("round3: local MCP survives null/oversized lines, parses string args", () => {
  const input = [
    "null",
    "42",
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    "x".repeat(1024 * 1024 + 10),
    JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call",
      params: { name: "triage_batch",
        arguments: { reports: JSON.stringify([{ title: "a", impact: "high" }]) } } }),
    JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call",
      params: { name: "export_cvss", arguments: { cvssVersion: "4.0", impact: "critical" } } }),
  ].join("\n") + "\n";
  const res = spawnSync(process.execPath, ["src/mcp-local.js"],
    { input, encoding: "utf8", timeout: 15000, maxBuffer: 8 * 1024 * 1024 });
  assert.equal(res.status, 0, res.stderr);
  const replies = res.stdout.trim().split("\n").map(l => JSON.parse(l));
  assert.equal(replies[0].error.code, -32600);
  assert.equal(replies[1].error.code, -32600);
  assert.deepEqual(replies[2].result, {});
  assert.match(replies[3].error.message, /exceeds/);
  const batch = JSON.parse(replies[4].result.content[0].text);
  assert.equal(batch.count, 1);
  const cvss = JSON.parse(replies[5].result.content[0].text);
  assert.equal(cvss.version, "4.0");
});
