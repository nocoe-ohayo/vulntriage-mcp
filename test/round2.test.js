import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { scoreVuln, exportCvss, parseCvssVector, generateJiraIssue,
  triageBatch, findDuplicates } from "../src/lib/triage.js";
import { scoreVulnAction, triageBatchAction, findDuplicatesAction,
  generateJiraIssueAction, descriptionToAdf } from "../src/handlers.js";

// 第二轮对抗审查的回归：每条对应一个实测打穿的点。

test("round2: batch over 100 rejected, 100 ok and fast", () => {
  const mk = (n) => Array.from({ length: n }, (_, i) =>
    ({ title: `report ${i} provider leak`, component: "ContactsProvider", impact: "high" }));
  assert.throws(() => triageBatch({ reports: mk(101) }), /max is 100/);
  assert.throws(() => findDuplicates({ reports: mk(101) }), /max is 100/);
  assert.throws(() => findDuplicates({ report: mk(1)[0], candidates: mk(101) }), /max is 100/);
  const t0 = Date.now();
  assert.equal(triageBatch({ reports: mk(100) }).count, 100);
  assert.ok(Date.now() - t0 < 2000, "100-batch should be well under Forge limits");
});

test("round2: long title/summary truncated for Jira", () => {
  const issue = generateJiraIssue({ title: "x".repeat(100000),
    summary: "y".repeat(100000), component: "ContactsProvider", impact: "high" });
  assert.ok(issue.summary.length <= 255, String(issue.summary.length));
  assert.ok(issue.description.length < 7000, String(issue.description.length));
  const b = triageBatch({ reports: [{ title: "z".repeat(10000), impact: "low" }] });
  assert.ok(b.queue[0].title.length <= 255);
});

test("round2: prototype keys and bogus enums error, not crash/silent", () => {
  for (const bad of ["constructor", "__proto__", "toString", "critcal", "catastrophic!!"])
    assert.throws(() => scoreVuln({ impact: bad }), /invalid impact/, bad);
  assert.throws(() => scoreVuln({ exploitability: "easy" }), /invalid exploitability/);
  assert.throws(() => exportCvss({ impact: "constructor" }), /invalid impact/);
});

test("round2: null/non-object entries filtered, indexes preserved", () => {
  const report = { title: "provider leaks contacts", component: "ContactsProvider",
    summary: "exported provider reads contacts" };
  const b = triageBatch({ reports: [null, report, "junk", 42, { ...report }] });
  assert.equal(b.count, 2); assert.equal(b.dropped, 3);
  const d = findDuplicates({ report, candidates: [null, { ...report }] });
  assert.equal(d.checked, 1); assert.equal(d.dropped, 1);
  assert.equal(d.matches[0].index, 1);
  assert.equal(scoreVuln(null).severity, scoreVuln({}).severity);
});

test("round2: handler catches and returns friendly error", async () => {
  assert.match((await scoreVulnAction({ title: "x", impact: "constructor" })).error, /invalid impact/);
  assert.match((await triageBatchAction({ reports: JSON.stringify(
    Array.from({ length: 101 }, () => ({ title: "a" }))) })).error, /max is 100/);
  // report 传 "null" 这种 JSON 现在报错，不再装空报告查一遍
  assert.match((await findDuplicatesAction({ report: "null", candidates: "[null,null]" })).error,
    /report must be a JSON object/);
});

test("round2: impact none capped, cannot farm High", () => {
  const s = scoreVuln({ impact: "none", exploitability: "weaponized", exported: true,
    permissionGuard: false, requiresUserInteraction: false,
    privilegeEscalation: true, persistent: true, affectedVersions: 9 });
  assert.ok(s.score <= 19, String(s.score));
  assert.equal(s.severity, "Informational");
  assert.equal(s.bountyBandUSD, "0");
  assert.equal(s.cvss.baseScore, 0);
  assert.ok(s.reasons.some(r => r.includes("capped")));
});

test("round2: string booleans parsed correctly", () => {
  const guarded = scoreVuln({ impact: "high", exported: "true", permissionGuard: "true" });
  const unguarded = scoreVuln({ impact: "high", exported: "true", permissionGuard: "false" });
  assert.ok(unguarded.score > guarded.score);
  const notExported = scoreVuln({ impact: "high", exported: "false", permissionGuard: "false" });
  assert.ok(!notExported.reasons.some(r => r.includes("exported")));
  const noUi = scoreVuln({ impact: "high", requiresUserInteraction: "false" });
  const ui = scoreVuln({ impact: "high", requiresUserInteraction: "true" });
  assert.ok(noUi.score > ui.score);
  assert.throws(() => scoreVuln({ exported: "yes" }), /invalid exported/);
});

test("round2: cvss overrides normalized, illegal rejected", () => {
  assert.match(exportCvss({ attackVector: "n" }).vector, /AV:N/);
  assert.match(exportCvss({ scope: "changed" }).vector, /S:C/);
  assert.match(exportCvss({ confidentiality: "H" }).vector, /C:H/);
  assert.throws(() => exportCvss({ confidentiality: "medium" }), /invalid confidentiality/);
  assert.throws(() => exportCvss({ attackVector: "network" }), /invalid attackVector/);
  const r = exportCvss({ confidentiality: "high" });
  assert.ok(r.rationale.some(x => x.startsWith("C caller override")));
});

test("round2: vector strict parsing", () => {
  const good = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
  assert.equal(parseCvssVector(good).AV, "N");
  for (const bad of [
    good.replace("AV:N", "AV:N:extra"),
    good + "/",
    good.toLowerCase().replace("cvss", "CVSS"),
    good.replace("/A:H", ""),
    good + "/A:H",
    "CVSS:3.1/AV:/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  ]) assert.throws(() => parseCvssVector(bad), undefined, bad);
});

test("round2: threshold clamped, garbage rejected", () => {
  const report = { title: "provider leaks contacts", component: "ContactsProvider" };
  assert.equal(findDuplicates({ report, candidates: [report], threshold: -5 }).threshold, 0);
  assert.equal(findDuplicates({ report, candidates: [report], threshold: 99 }).threshold, 1);
  assert.throws(() => findDuplicates({ report, candidates: [], threshold: "abc" }),
    /invalid threshold/);
});

test("round2: projectKey validated, create failure returns draft+error", async () => {
  let calls = 0;
  const createIssue = async () => { calls++; throw new Error("jira down"); };
  const bad = await generateJiraIssueAction(
    { title: "x", projectKey: "sec!", create: true }, createIssue);
  assert.equal(bad.created, false); assert.match(bad.error, /invalid projectKey/);
  assert.equal(calls, 0);
  const down = await generateJiraIssueAction(
    { title: "x", projectKey: "SEC", create: true }, createIssue);
  assert.equal(down.created, false); assert.match(down.error, /jira down/);
  assert.ok(down.draft.summary);
});

test("round2: ADF splits headings, lists, paragraphs", () => {
  const adf = descriptionToAdf("Intro line\n\n## Summary\nBody text\n\n- one\n- two\n\n1. first\n2. second");
  assert.deepEqual(adf.content.map(n => n.type),
    ["paragraph", "heading", "paragraph", "bulletList", "orderedList"]);
  assert.equal(adf.content[3].content.length, 2);
});

test("round2: local MCP schemas, unknown method, prototype tool", () => {
  const input = [
    { jsonrpc: "2.0", id: 1, method: "initialize" },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    { jsonrpc: "2.0", id: 3, method: "bogus/method" },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "constructor", arguments: {} } },
    { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "score_vuln", arguments: { title: "x", impact: "constructor" } } },
  ].map(x => JSON.stringify(x)).join("\n") + "\n";
  const res = spawnSync(process.execPath, ["src/mcp-local.js"], { input, encoding: "utf8", timeout: 10000 });
  assert.equal(res.status, 0, res.stderr);
  const replies = res.stdout.trim().split("\n").map(l => JSON.parse(l));
  assert.equal(replies.length, 5); // notification gets no reply
  assert.match(replies[0].result.serverInfo.version, /^\d+\.\d+\.\d+$/);
  const tools = replies[1].result.tools;
  assert.ok(tools.every(t => Object.keys(t.inputSchema.properties || {}).length > 0));
  assert.deepEqual(tools.find(t => t.name === "score_vuln").inputSchema.properties.impact.enum,
    ["none", "low", "medium", "high", "critical"]);
  assert.equal(replies[2].error.code, -32601);
  assert.equal(replies[3].result.isError, true);
  assert.equal(replies[4].result.isError, true);
  assert.match(replies[4].result.content[0].text, /invalid impact/);
});
