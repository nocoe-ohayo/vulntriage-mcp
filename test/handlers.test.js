import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  scoreVulnAction, classifyComponentAction, suggestRemediationAction,
  generateJiraIssueAction, triageBatchAction, exportCvssAction,
  findDuplicatesAction,
} from "../src/handlers.js";

// handler 层之前零测试，JSON 字符串兜底和建单路径全靠手感。
// @forge/api 不装也能跑：handlers.js 不 import 它，建单函数注入假的。

const silentInstall = {
  title: "Silent install via exported installer service",
  summary: "Third-party app triggers silent package install without user confirmation.",
  component: "com.example.market.ExternalApiService",
  impact: "critical", exploitability: "functional",
  exported: true, permissionGuard: false,
  requiresUserInteraction: false, privilegeEscalation: true,
  persistent: true, affectedVersions: 4,
};

test("handler: score/classify/remediation pass through with full fields", async () => {
  const s = await scoreVulnAction(silentInstall);
  assert.equal(s.severity, "Critical");
  assert.ok(s.reasons.some(r => r.includes("persistence")));
  assert.ok(s.reasons.some(r => r.includes("wide version range")));
  assert.equal((await classifyComponentAction({ component: "ContactsProvider" })).class,
    "content-provider");
  const r = await suggestRemediationAction(silentInstall);
  assert.ok(r.steps.length >= 3);
  // title 是 manifest 必填，空 payload 现在明确报错（以前静默出分）
  assert.match((await scoreVulnAction()).error, /missing required field: title/);
  assert.match((await scoreVulnAction(null)).error, /missing required field: title/);
});

test("handler: triage-batch accepts JSON-string reports, bad JSON errors", async () => {
  const reports = [{ title: "a", impact: "low" }, { title: "b", impact: "critical" }];
  const fromString = await triageBatchAction({ reports: JSON.stringify(reports) });
  assert.equal(fromString.count, 2);
  assert.equal(fromString.queue[0].title, "b");
  // 坏 JSON 以前静默空批，跟"没报告"分不清，现在报错
  assert.match((await triageBatchAction({ reports: "not json{" })).error, /invalid JSON in reports/);
  assert.match((await triageBatchAction()).error, /missing required field: reports/);
});

test("handler: export-cvss returns error object instead of throwing", async () => {
  const ok = await exportCvssAction({ vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" });
  assert.equal(ok.baseScore, 9.8);
  const bad = await exportCvssAction({ vector: "nonsense" });
  assert.match(bad.error, /CVSS:3\.1/);
});

test("handler: find-duplicates parses JSON strings and string threshold", async () => {
  const report = { title: "Unguarded exported provider leaks contacts DB",
    component: "com.example.contacts.ContactsProvider",
    summary: "Any app can query the exported provider without permission and read contacts." };
  const r = await findDuplicatesAction({
    report: JSON.stringify(report),
    candidates: JSON.stringify([{ ...report }]),
    threshold: "0.4",
  });
  assert.equal(r.threshold, 0.4);
  assert.equal(r.matches.length, 1);
  assert.equal(r.matches[0].verdict, "duplicate");
  // 坏 JSON 报错，别装查过
  assert.match((await findDuplicatesAction({ report: "{bad", candidates: "[]" })).error,
    /invalid JSON in report/);
});

test("handler: jira draft only by default, create fn never called", async () => {
  let calls = 0;
  const createIssue = async () => { calls++; throw new Error("must not be called"); };
  for (const payload of [
    { ...silentInstall },
    { ...silentInstall, projectKey: "SEC" },          // 没 create
    { ...silentInstall, create: true },                // 没 projectKey
    { ...silentInstall, projectKey: "SEC", create: "true" }, // 字符串不算
  ]) {
    const r = await generateJiraIssueAction(payload, createIssue);
    assert.equal(r.created, false);
    assert.match(r.draft.summary, /^\[Critical\]/);
    assert.ok(r.draft.description.includes("CVSS 3.1:"));
  }
  assert.equal(calls, 0);
});

test("handler: jira create=true files issue with draft fields", async () => {
  let seenBody = null;
  const createIssue = async (body) => {
    seenBody = body;
    return { ok: true, status: 201, json: async () => ({ key: "SEC-42" }) };
  };
  const r = await generateJiraIssueAction(
    { ...silentInstall, projectKey: "SEC", create: true }, createIssue);
  assert.equal(r.created, true);
  assert.equal(r.issueKey, "SEC-42");
  assert.equal(r.status, 201);
  assert.equal(seenBody.fields.project.key, "SEC");
  assert.equal(seenBody.fields.issuetype.name, "Bug");
  assert.equal(seenBody.fields.summary, r.draft.summary);
  assert.ok(seenBody.fields.labels.includes("android-security"));
  assert.equal(seenBody.fields.description.type, "doc");
  const adf = JSON.stringify(seenBody.fields.description);
  assert.ok(adf.includes("Scoring rationale"));
  assert.ok(seenBody.fields.description.content.some(n => n.type === "heading"));
  assert.ok(seenBody.fields.description.content.some(n => n.type === "bulletList"));
});

test("handler: jira create failure surfaces status, tolerates non-JSON body", async () => {
  const denied = async () => ({ ok: false, status: 403,
    json: async () => { throw new Error("not json"); } });
  const r = await generateJiraIssueAction(
    { ...silentInstall, projectKey: "SEC", create: true }, denied);
  assert.equal(r.created, false);
  assert.equal(r.issueKey, null);
  assert.equal(r.status, 403);
  assert.ok(r.draft.summary); // 草稿还在，能手动贴
});

test("handler: no Bug type in project falls back to Task without priority", async () => {
  const bodies = [];
  const createIssue = async (body) => {
    bodies.push(body);
    if (bodies.length === 1)
      return { ok: false, status: 400, json: async () => ({
        errors: { issuetype: "issue type not found" } }) };
    return { ok: true, status: 201, json: async () => ({ key: "SEC-43" }) };
  };
  const r = await generateJiraIssueAction(
    { ...silentInstall, projectKey: "SEC", create: true }, createIssue);
  assert.equal(r.created, true);
  assert.equal(r.issueKey, "SEC-43");
  assert.equal(r.fallback, "task-no-priority");
  assert.equal(bodies.length, 2);
  assert.equal(bodies[0].fields.issuetype.name, "Bug");
  assert.ok(bodies[0].fields.priority);
  assert.equal(bodies[1].fields.issuetype.name, "Task");
  assert.ok(!("priority" in bodies[1].fields));
  assert.equal(bodies[1].fields.summary, bodies[0].fields.summary);
});

test("handler: fallback also failing surfaces both errors, no third try", async () => {
  let calls = 0;
  const createIssue = async () => {
    calls++;
    return calls === 1
      ? { ok: false, status: 400, json: async () => ({
          errors: { priority: "Field 'priority' cannot be set" } }) }
      : { ok: false, status: 400, json: async () => ({
          errorMessages: ["Task type missing too"] }) };
  };
  const r = await generateJiraIssueAction(
    { ...silentInstall, projectKey: "SEC", create: true }, createIssue);
  assert.equal(r.created, false);
  assert.equal(r.issueKey, null);
  assert.equal(calls, 2);
  assert.match(r.error, /priority.*cannot be set/);
  assert.match(r.error, /Task type missing too/);
  assert.ok(r.draft.summary);
});

// manifest 改名/漏字段以前是静默断裂，拿测试盯着
test("manifest: handlers exist and scoring inputs are complete", () => {
  const manifest = readFileSync(new URL("../manifest.yml", import.meta.url), "utf8");
  const index = readFileSync(new URL("../src/index.js", import.meta.url), "utf8");
  for (const name of ["scoreVulnAction", "classifyComponentAction",
    "suggestRemediationAction", "generateJiraIssueAction", "triageBatchAction",
    "exportCvssAction", "findDuplicatesAction", "mapCweAction",
    "compareBatchesAction", "importSarifAction"]) {
    assert.ok(manifest.includes(`index.${name}`), `manifest missing ${name}`);
    assert.ok(index.includes(name), `index.js missing ${name}`);
  }
  // score-vuln 和 generate-jira-issue 两个 action 块里都得有这些字段，
  // 不然 Rovo 传不进来，评分只能吃默认值
  const blocks = manifest.split(/- key: /);
  for (const key of ["score-vuln", "generate-jira-issue"]) {
    const block = blocks.find(b => b.startsWith(key + "\n"));
    assert.ok(block, `no action block ${key}`);
    // Studio 每 action 最多 10 input，布尔合成 flags 腾位给
    // summary/componentType/persistent/affectedVersions
    for (const field of ["exploitability", "flags", "summary", "componentType"])
      assert.ok(block.includes(`${field}:`), `${key} missing input ${field}`);
  }
  // generate-jira-issue 第 10 个 input 是 issuetype，Rovo 能直接
  // 指定 Task，不用等建单失败再降级
  const jiraBlock = blocks.find(b => b.startsWith("generate-jira-issue\n"));
  assert.ok(jiraBlock.includes("issuetype:"), "generate-jira-issue missing issuetype");
  // 每个 input 都得有 description，少了 Studio 也会把工具吞掉
  assert.ok(!manifest.includes("actionType:"), "legacy actionType still in manifest");
});
