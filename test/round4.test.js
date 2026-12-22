import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { classifyComponent, exportCvss, findDuplicates, reportSimilarity,
  scoreVuln, suggestRemediation, triageBatch } from "../src/lib/triage.js";
import { classifyComponentAction, findDuplicatesAction, generateJiraIssueAction,
  scoreVulnAction, suggestRemediationAction, triageBatchAction } from "../src/handlers.js";

// 这轮全是"静默装没事"类的：NaN 标 Critical、坏 JSON 变空结果、
// 跨版本字段被吞……逐个盯住，别回潮。

test("round4: CVSS 4.0 lowest macro is not NaN/Critical", () => {
  const r = exportCvss({ vector:
    "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N/E:U" });
  assert.equal(r.macroVector, "212221");
  assert.ok(Number.isFinite(r.baseScore));
  assert.equal(r.baseScore, 0.1);
  assert.equal(r.baseSeverity, "Low");
});

test("round4: temporal 3.1 and supplemental 4.0 vectors accepted", () => {
  const t = exportCvss({ vector:
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C" });
  assert.equal(t.baseScore, 9.8);
  assert.equal(t.temporalScore, 8.8); // roundUp(9.8*.94*.95*1)
  assert.match(t.vector, /E:P\/RL:O\/RC:C$/);
  assert.throws(() => exportCvss({ vector:
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:Z" }), /invalid CVSS metric/);
  const s = exportCvss({ vector:
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/S:P/AU:Y/R:I/RE:L/U:Red" });
  assert.equal(s.baseScore, 9.3); // supplemental 不影响分
  assert.match(s.vector, /S:P\/AU:Y\/R:I\/RE:L\/U:Red$/);
  assert.equal(s.metrics.U, "Red");
});

test("round4: cross-version overrides and vector+override throw", () => {
  assert.throws(() => exportCvss({ attackRequirements: "P" }), /4\.0 only/);
  assert.throws(() => exportCvss({ exploitMaturity: "U" }), /4\.0 only/);
  assert.throws(() => exportCvss({ subsequentIntegrity: "high" }), /4\.0 only/);
  assert.throws(() => exportCvss({ cvssVersion: "4.0", scope: "C" }), /3\.1 only/);
  assert.throws(() => exportCvss({
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", attackVector: "P" }),
    /conflicts with supplied vector/);
  // score 并排算时 4.0 专属字段只进 4.0 槽，不该把整单打挂
  const s = scoreVuln({ title: "x", impact: "high", exploitMaturity: "U", scope: "C" });
  assert.match(s.cvss.vector, /S:C/);
  assert.match(s.cvss40.vector, /E:U$/);
});

test("round4: AV derivation sees deeplink in type/title, not plain activity", () => {
  assert.match(exportCvss({ component: "MainActivity", componentType: "deeplink" }).vector, /AV:N/);
  assert.match(exportCvss({ component: "MainActivity", title: "Deep link opens WebView" }).vector, /AV:N/);
  assert.match(exportCvss({ cvssVersion: "4.0", component: "Foo", summary: "reachable via deeplink" }).vector, /AV:N/);
  assert.match(exportCvss({ component: "RotationActivity" }).vector, /AV:L/);
});

test("round4: classify order — KeystoreProvider is TEE, zip-slip gets archive steps", () => {
  assert.equal(classifyComponent({ component: "com.x.KeystoreProvider" }).class, "tee-security");
  assert.equal(classifyComponent({ component: "ContactsProvider" }).class, "content-provider");
  assert.equal(classifyComponent({ component: "com.x.ZipSlipService" }).class, "archive-extraction");
  const r = suggestRemediation({ component: "FileManager", title: "Zip slip in archive extraction" });
  assert.equal(r.componentClass, "archive-extraction");
  assert.ok(r.steps.some(x => /zip-slip|escaping/.test(x)));
});

test("round4: same component name alone is not a duplicate", () => {
  const a = { component: "com.example.ContactsProvider" };
  const sim = reportSimilarity(a, { ...a });
  assert.notEqual(sim.verdict, "duplicate");
  assert.ok(sim.similarity <= 0.39, String(sim.similarity));
  const diff = reportSimilarity(
    { title: "alpha bravo charlie", component: "ContactsProvider" },
    { title: "delta echo foxtrot", component: "ContactsProvider" });
  assert.notEqual(diff.verdict, "duplicate");
  assert.notEqual(diff.verdict, "likely-duplicate");
});

test("round4: find-duplicates mode validation", () => {
  assert.throws(() => findDuplicates({}), /report\+candidates or reports/);
  assert.throws(() => findDuplicates({ report: { title: "x" } }), /needs candidates/);
  assert.throws(() => findDuplicates({ candidates: [] }), /needs a report/);
  assert.throws(() => findDuplicates({ report: { title: "x" }, candidates: [], reports: [] }), /not both/);
  assert.throws(() => findDuplicates({ report: "hi", candidates: [] }), /report must be an object/);
  assert.throws(() => findDuplicates({ report: {}, candidates: [] }), /at least a title/);
  assert.throws(() => findDuplicates({ reports: "nope" }), /reports must be an array/);
  assert.equal(findDuplicates({ reports: [] }).checked, 0);
});

test("round4: batch output capped with totals", () => {
  const same = { title: "exported provider leaks contacts database query",
    component: "com.x.ContactsProvider", impact: "high" };
  const many = Array.from({ length: 100 }, () => ({ ...same }));
  const pairs = findDuplicates({ reports: many });
  assert.equal(pairs.pairs.length, 50);
  assert.equal(pairs.totalPairs, 4950);
  assert.equal(pairs.truncated, true);
  const matches = findDuplicates({ report: same, candidates: many });
  assert.equal(matches.matches.length, 50);
  assert.equal(matches.totalMatches, 100);
  const batch = triageBatch({ reports: many });
  assert.equal(batch.duplicates.length, 50);
  assert.equal(batch.totalDuplicates, 4950);
  assert.equal(batch.duplicatesTruncated, true);
});

test("round4: required fields + bad JSON at handler boundary", async () => {
  assert.match((await scoreVulnAction({ impact: "high" })).error, /missing required field: title/);
  assert.match((await scoreVulnAction({ title: "  " })).error, /missing required field: title/);
  assert.match((await classifyComponentAction({})).error, /missing required field: component/);
  assert.match((await suggestRemediationAction({})).error, /missing required field: component/);
  assert.match((await generateJiraIssueAction({ impact: "high" })).error, /missing required field: title/);
  assert.match((await triageBatchAction({ reports: "[{bad" })).error, /invalid JSON in reports/);
  assert.match((await triageBatchAction({ reports: "{}" })).error, /reports must be a JSON array/);
  assert.match((await findDuplicatesAction({ reports: "[bad" })).error, /invalid JSON in reports/);
  assert.match((await findDuplicatesAction({})).error, /report\+candidates or reports/);
});

test("round4: manifest write-only scope, version consistent everywhere", () => {
  const manifest = readFileSync(new URL("../manifest.yml", import.meta.url), "utf8");
  assert.ok(!manifest.includes("read:jira-work"));
  assert.ok(manifest.includes("write:jira-work"));
  // 版本号只认 package.json 一处，mcp-local 跟它对齐就行。
  // 以前两边写死，bump 一次挂一次测试，纯属自找。
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.match(pkg.version, /^\d+\.\d+\.\d+$/);
  const mcp = readFileSync(new URL("../src/mcp-local.js", import.meta.url), "utf8");
  assert.ok(mcp.includes("version: VERSION"));
  const core = readFileSync(new URL("../src/lib/triage.js", import.meta.url), "utf8");
  assert.ok(core.includes(`VERSION = "${pkg.version}"`));
});
