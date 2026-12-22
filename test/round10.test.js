// round10: SARIF 导出。盯住：导出的 log 形状对（rule/result 对得上、
// level/security-severity 来源说得清）、重复默认折叠且计数、
// fingerprint 稳定（id 原样、没 id hash 且行号不影响）、位置不编、
// 导出去再 import 回来还是同一个洞。
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { exportSarif, importSarif, VERSION } from "../src/lib/triage.js";
import { exportSarifAction } from "../src/handlers.js";

const contacts = { title: "exported provider leaks contacts",
  summary: "any app can query contacts, no permission",
  component: "com.example.ContactsProvider", impact: "high",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false };
const runOf = (out) => out.sarif.runs[0];

test("sarif export: log shape, rule per top CWE, level + severity mapped", () => {
  const out = exportSarif({ reports: [contacts,
    { title: "logcat has bearer token", component: "com.example.SyncService",
      impact: "low", exploitability: "poc" }] });
  assert.equal(out.exported, 2);
  assert.equal(out.sarif.version, "2.1.0");
  const run = runOf(out);
  assert.equal(run.tool.driver.name, "vulntriage-mcp");
  assert.equal(run.tool.driver.version, VERSION);
  // 队列顺序：分高的在前
  assert.equal(run.results[0].properties.index, 0);
  const [first] = run.results;
  assert.equal(first.ruleId, "vulntriage/cwe-926");
  assert.equal(first.level, "error"); // High -> error
  assert.equal(first.kind, "fail");
  // ruleIndex 指得回 rule，tags 带 GitHub 认的 cwe 格式
  const rule = run.tool.driver.rules[first.ruleIndex];
  assert.equal(rule.id, first.ruleId);
  assert.ok(rule.properties.tags.includes("security/cwe/cwe-926"));
  assert.match(rule.fullDescription.text, /Not a root-cause verdict/);
  // security-severity 就是 CVSS 3.1 分，properties 里 score/SLA 都在
  assert.equal(first.properties["security-severity"],
    Number(first.properties["security-severity"]).toFixed(1));
  assert.ok(first.properties.score >= 65);
  assert.equal(first.properties.slaDays, 30);
  assert.match(first.properties.cvss31, /^CVSS:3\.1\//);
  assert.equal(first.properties.cwe[0], "CWE-926"); // 首选当 rule，其余候选也留着
  // 内部累积字段不许漏进 log
  assert.ok(!JSON.stringify(out.sarif).includes('"_'));
});

test("sarif export: no CWE candidate falls back to component class rule", () => {
  const out = exportSarif({ reports: [
    { title: "something odd in settings", component: "com.example.SettingsFragment",
      impact: "high", exploitability: "functional" }] });
  const run = runOf(out);
  assert.equal(run.results[0].ruleId, "vulntriage/app-logic");
  assert.equal(run.results[0].level, "warning"); // Medium -> warning
  assert.equal(run.tool.driver.rules[0].properties.precision, "low");
  assert.ok(!run.tool.driver.rules[0].properties.tags
    .some(t => t.includes("cwe")));
});

test("sarif export: duplicates collapse by default, counted, members kept", () => {
  const dup = { ...contacts, title: "unguarded exported provider leaks contacts db" };
  const out = exportSarif({ reports: [contacts, dup,
    { title: "zip slip in extractor", component: "com.example.PreviewActivity",
      impact: "medium", exploitability: "poc" }] });
  assert.equal(out.exported, 2);
  assert.equal(out.duplicatesCollapsed, 1);
  const rep = runOf(out).results
    .find(r => r.properties.duplicateMembers);
  assert.deepEqual(rep.properties.duplicateMembers, [0, 1]);
  assert.equal(rep.properties.duplicateCount, 1);
  assert.equal(runOf(out).properties.vulntriage.duplicatesCollapsed, 1);
  const all = exportSarif({ reports: [contacts, dup], uniqueOnly: false });
  assert.equal(all.exported, 2);
  assert.equal(all.duplicatesCollapsed, 0);
  assert.ok(runOf(all).results.every(r => !r.properties.duplicateMembers));
});

test("sarif export: fingerprint is id when given, stable hash otherwise", () => {
  const withId = exportSarif({ reports: [{ ...contacts, id: "SEC-42" }] });
  assert.equal(runOf(withId).results[0]
    .partialFingerprints["vulntriage/v1"], "SEC-42");
  // 没 id：同输入两次一模一样（确定性，不读时钟）
  const a = exportSarif({ reports: [{ ...contacts, file: "a/B.java", line: 10 }] });
  const b = exportSarif({ reports: [{ ...contacts, file: "a/B.java", line: 99 }] });
  const fp = (o) => runOf(o).results[0].partialFingerprints["vulntriage/v1"];
  assert.match(fp(a), /^[0-9a-f]{28}$/);
  assert.equal(fp(a), fp(b)); // 行号挪了还是同一个 alert
  const retitled = exportSarif({ reports: [
    { ...contacts, title: "totally different title", file: "a/B.java" }] });
  assert.notEqual(fp(a), fp(retitled)); // 没 id 时改标题就换身份，note 写明
  assert.match(a.note, /title rewrite/);
});

test("sarif export: locations only where the report had one", () => {
  const out = exportSarif({ reports: [
    { ...contacts, file: "app/src/main/java/com/example/ContactsProvider.java",
      line: 31 },
    { title: "no place at all", impact: "medium", exploitability: "poc" },
    { ...contacts, title: "bad line type", file: "a/B.java", line: "31" },
  ], uniqueOnly: false });
  const [placed, placeless, badLine] = [0, 1, 2].map(i =>
    runOf(out).results.find(r => r.properties.index === i));
  assert.equal(placed.locations[0].physicalLocation.artifactLocation.uri,
    "app/src/main/java/com/example/ContactsProvider.java");
  assert.equal(placed.locations[0].physicalLocation.region.startLine, 31);
  assert.equal(placed.locations[0].logicalLocations[0].fullyQualifiedName,
    "com.example.ContactsProvider");
  // 没位置就不编路径
  assert.equal(placeless.locations, undefined);
  // line 是字符串就不塞进 region，严格校验器不会整份拒
  assert.equal(badLine.locations[0].physicalLocation.region, undefined);
});

test("sarif export: scanner-tagged CWE wins on re-export, kept apart", () => {
  const demo = JSON.parse(readFileSync(
    new URL("../demo/results.sarif", import.meta.url), "utf8"));
  const imp = importSarif({ sarif: demo });
  const reports = imp.reports.map((r, i) =>
    ({ ...r, source: imp.sources[i] }));
  const out = exportSarif({ reports });
  const run = runOf(out);
  // 扫描器标的 CWE-926 当 rule，不是 map-cwe 猜的 CWE-89
  const provider = run.results.find(r =>
    r.locations?.[0]?.physicalLocation?.artifactLocation?.uri
      ?.includes("ContactsProvider"));
  assert.equal(provider.ruleId, "vulntriage/cwe-926");
  assert.deepEqual(provider.properties.scannerCwe, ["CWE-926"]);
  assert.deepEqual(provider.properties.cwe, ["CWE-89"]); // 猜的单独放
  // fingerprint 还是扫描器给的那个，位置原样保留
  assert.equal(provider.partialFingerprints["vulntriage/v1"],
    "demo-fp-contacts-1");
  assert.equal(provider.locations[0].physicalLocation.region.startLine, 31);
});

test("sarif export -> import roundtrip: same bug, impact from CVSS band", () => {
  const silent = { id: "inbox-7", title: "silent install, no signature check",
    component: "com.example.ExternalApiService", impact: "critical",
    exploitability: "functional", exported: true, permissionGuard: false,
    requiresUserInteraction: false, privilegeEscalation: true,
    reportedAt: "2026-12-20" };
  const out = exportSarif({ reports: [silent], asOf: "2026-12-23" });
  assert.equal(runOf(out).results[0].properties.slaStatus, "due-soon"); // Critical SLA 7 天，3 天后判就是 due-soon
  const back = importSarif({ sarif: out.sarif });
  assert.equal(back.imported, 1);
  assert.equal(back.reports[0].id, "inbox-7"); // fingerprint 当 id 回来了
  assert.equal(back.reports[0].impact, "critical"); // security-severity 9.x
  assert.equal(back.sources[0].ruleId, runOf(out).results[0].ruleId);
  assert.deepEqual(back.sources[0].cwe,
    [runOf(out).results[0].ruleId.replace("vulntriage/", "").toUpperCase()]);
});

test("sarif export: failed/dropped counted not exported, bad shapes error", () => {
  const out = exportSarif({ reports: [contacts,
    { title: "bad enum", impact: "critcal" }, null, "junk"] });
  assert.equal(out.exported, 1);
  assert.equal(out.failed, 1);
  assert.equal(out.dropped, 2);
  assert.equal(out.errors[0].index, 1);
  assert.equal(runOf(out).properties.vulntriage.failed, 1);
  const empty = exportSarif({ reports: [] });
  assert.equal(empty.exported, 0);
  assert.deepEqual(runOf(empty).results, []);
  assert.deepEqual(runOf(empty).tool.driver.rules, []);
  assert.throws(() => exportSarif({}), /missing required field: reports/);
  assert.throws(() => exportSarif({ reports: "[]" }), /reports must be an array/);
  assert.throws(() => exportSarif({ reports: [], asOf: "2026-02-31" }),
    /invalid asOf/);
  assert.throws(() => exportSarif({ reports: [], uniqueOnly: "yes" }),
    /invalid uniqueOnly/);
});

test("sarif export handler + manifest + local MCP wiring", async () => {
  const ok = await exportSarifAction(
    { reports: JSON.stringify([contacts]) });
  assert.equal(ok.exported, 1);
  assert.match((await exportSarifAction({})).error,
    /missing required field: reports/);
  assert.match((await exportSarifAction({ reports: "[bad" })).error,
    /invalid JSON in reports/);

  const manifest = readFileSync(new URL("../manifest.yml", import.meta.url), "utf8");
  assert.ok(manifest.includes("- export-sarif"));
  assert.ok(manifest.includes("handler: index.exportSarifAction"));
  const block = manifest.split(/- key: /)
    .find(b => b.startsWith("export-sarif\n"));
  const inputs = block.split("\n").filter(l => /^ {8}\w+: \{/.test(l));
  assert.ok(inputs.length >= 1 && inputs.length <= 10);
  assert.ok(inputs.every(l => l.includes("description:")));

  // VERSION 跟 package.json 对齐，别只 bump 一边
  const pkg = JSON.parse(readFileSync(
    new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(VERSION, pkg.version);

  const input = [
    { jsonrpc: "2.0", id: 1, method: "tools/list" },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: {
      name: "export_sarif", arguments: { reports: [contacts] } } },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: {
      name: "export_sarif", arguments: {} } },
  ].map(x => JSON.stringify(x)).join("\n") + "\n";
  const res = spawnSync(process.execPath, ["src/mcp-local.js"],
    { input, encoding: "utf8", timeout: 10000 });
  assert.equal(res.status, 0, res.stderr);
  const replies = res.stdout.trim().split("\n").map(l => JSON.parse(l));
  assert.ok(replies[0].result.tools.some(t => t.name === "export_sarif"));
  assert.equal(JSON.parse(replies[1].result.content[0].text).exported, 1);
  assert.equal(replies[2].result.isError, true);
});

const dir = mkdtempSync(join(tmpdir(), "vulntriage10-"));
const CLI = new URL("../src/cli.js", import.meta.url).pathname;
const write = (name, text) => {
  const p = join(dir, name); writeFileSync(p, text); return p;
};
const run = (args, input) => spawnSync("node", [CLI, ...args],
  { input, encoding: "utf8", timeout: 10000 });

test("cli: --format sarif exports a log, duplicates collapse, exit codes", () => {
  const dup = { ...contacts, title: "unguarded exported provider leaks contacts db" };
  const file = write("inbox.json", JSON.stringify([contacts, dup]));
  const r = run(["batch", file, "--format", "sarif"]);
  assert.equal(r.status, 0, r.stderr);
  const log = JSON.parse(r.stdout); // stdout 是纯 log，能直接存文件喂 GitHub
  assert.equal(log.version, "2.1.0");
  assert.equal(log.runs[0].results.length, 1);
  assert.match(r.stderr, /1 duplicate report\(s\) collapsed/);
  const kept = run(["batch", file, "--format", "sarif", "--keep-duplicates"]);
  assert.equal(JSON.parse(kept.stdout).runs[0].results.length, 2);
  // 导出的 log 能被自己的 import 吃回去
  const back = run(["batch", "-", "--format", "md"], r.stdout);
  assert.equal(back.status, 0, back.stderr);
  assert.match(back.stdout, /1 imported/);
  // --example 也能导
  const ex = run(["batch", "--example", "--format", "sarif"]);
  assert.equal(ex.status, 0, ex.stderr);
  assert.equal(JSON.parse(ex.stdout).runs[0].results.length, 5);
});

test("cli: sarif in -> sarif out keeps file:line; misuse is usage error", () => {
  const demo = new URL("../demo/results.sarif", import.meta.url).pathname;
  const r = run(["batch", demo, "--format", "sarif"]);
  assert.equal(r.status, 0, r.stderr);
  const log = JSON.parse(r.stdout);
  const provider = log.runs[0].results.find(x =>
    x.ruleId === "vulntriage/cwe-926");
  assert.equal(provider.locations[0].physicalLocation.region.startLine, 31);
  assert.equal(provider.properties.index, 0); // 指原 log 的 result 位置

  const plain = write("plain.json", "[]");
  const cmp = run(["batch", plain, "--compare", plain, "--format", "sarif"]);
  assert.equal(cmp.status, 2);
  assert.match(cmp.stderr, /--format sarif exports one batch/);
  const kd = run(["batch", plain, "--keep-duplicates"]);
  assert.equal(kd.status, 2);
  assert.match(kd.stderr, /only applies to --format sarif/);
  const score = run(["score", plain, "--format", "sarif"]);
  assert.equal(score.status, 2);
  // 坏报告不进 log，但 log 照常出、退出码 1
  const bad = write("bad.json", JSON.stringify([contacts,
    { title: "bad", impact: "critcal" }]));
  const br = run(["batch", bad, "--format", "sarif"]);
  assert.equal(br.status, 1);
  assert.equal(JSON.parse(br.stdout).runs[0].results.length, 1);
  assert.match(br.stderr, /1 report\(s\) failed/);
});
