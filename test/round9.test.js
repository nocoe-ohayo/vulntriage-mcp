// round9: SARIF 导入。盯住：suppressed/absent/pass 跳过且计数、
// impact 来源说得清（security-severity 优先、level 兜底）、
// SARIF 里没有的字段不编（exploitability 留空、completeness 标出）、
// fingerprint 当 id，compare 跨周还认得。
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { importSarif, compareBatches } from "../src/lib/triage.js";
import { importSarifAction } from "../src/handlers.js";

const log = (results, rules = [], extra = {}) => ({
  version: "2.1.0",
  runs: [{ tool: { driver: { name: "test-scanner", rules } },
    results, ...extra }],
});
const at = (uri, line = 10) => [{ physicalLocation: {
  artifactLocation: { uri }, region: { startLine: line } } }];

test("sarif: security-severity bands, result properties win over rule", () => {
  const rules = ["9.0", "7.0", "4.0", "0.1", "0"].map((sev, i) => ({
    id: `r${i}`, properties: { "security-severity": sev } }));
  const results = rules.map((r, i) => ({ ruleId: r.id,
    message: { text: `finding ${i}` } }));
  results.push({ ruleId: "r4", message: { text: "promoted" },
    properties: { "security-severity": "9.8" } });
  results.push({ ruleId: "r0", message: { text: "garbage severity" },
    properties: { "security-severity": "banana" } });
  const r = importSarif({ sarif: log(results, rules) });
  assert.deepEqual(r.reports.map(x => x.impact),
    ["critical", "high", "medium", "low", "none", "critical", "critical"]);
  assert.equal(r.sources[5].securitySeverity, 9.8);
  // 坏的 severity 当没有，退回 rule 的 9.0，不崩不编
  assert.equal(r.sources[6].securitySeverity, 9.0);
});

test("sarif: level fallback result > rule default > warning", () => {
  const rules = [{ id: "a", defaultConfiguration: { level: "error" } },
    { id: "b" }];
  const r = importSarif({ sarif: log([
    { ruleId: "a", message: { text: "rule error" } },
    { ruleId: "a", level: "note", message: { text: "result note wins" } },
    { ruleId: "b", message: { text: "no level anywhere" } },
    { ruleId: "b", level: "shouty", message: { text: "bad level" } },
  ], rules) });
  assert.deepEqual(r.reports.map(x => x.impact),
    ["high", "low", "medium", "medium"]);
  assert.deepEqual(r.sources.map(x => x.level),
    ["error", "note", "warning", "warning"]);
});

test("sarif: suppressed/absent/pass/malformed skipped and counted", () => {
  const r = importSarif({ sarif: log([
    { message: { text: "real one" } },
    { message: { text: "pressed" }, suppressions: [{ kind: "inSource" }] },
    { message: { text: "gone" }, baselineState: "absent" },
    { message: { text: "checked ok" }, kind: "pass" },
    { message: { text: "n/a" }, kind: "notApplicable" },
    null, "junk",
  ]) });
  assert.equal(r.totalResults, 7);
  assert.equal(r.imported, 1);
  assert.deepEqual(r.skipped, { suppressed: 1, absent: 1,
    notFailing: 2, malformed: 2, overLimit: 0 });
  const kept = importSarif({ includeSuppressed: true, sarif: log([
    { message: { text: "pressed" }, suppressions: [{ kind: "external" }] }]) });
  assert.equal(kept.imported, 1);
  assert.equal(kept.sources[0].suppressed, true);
});

test("sarif: ruleIndex, extension rules, messageStrings substitution", () => {
  const sarif = { version: "2.1.0", runs: [{
    tool: { driver: { name: "codeql-ish", rules: [] },
      extensions: [{ driver: { name: "ext", rules: [{
        id: "ext/rule", shortDescription: { text: "Ext finding" },
        messageStrings: { m1: { text: "{0} reaches {1} unescaped" } } }] } }] },
    results: [{ ruleIndex: 0, message: { id: "m1",
      arguments: ["user input", "WebView"] } }],
  }] };
  const r = importSarif({ sarif });
  assert.equal(r.reports[0].title, "Ext finding");
  assert.equal(r.reports[0].summary, "user input reaches WebView unescaped");
  assert.equal(r.sources[0].ruleId, "ext/rule");
});

test("sarif: component from java path, logical name, manifest, file uri", () => {
  const r = importSarif({ sarif: log([
    { message: { text: "a" },
      locations: at("app/src/main/java/com/example/ContactsProvider.java", 31) },
    { message: { text: "b" },
      locations: at("src/main/kotlin/com/example/web/WebActivity.kt") },
    { message: { text: "c" }, locations: at("app/src/main/AndroidManifest.xml") },
    { message: { text: "d" }, locations: [{ logicalLocations: [
        { fullyQualifiedName: "com.example.SyncService" }],
      physicalLocation: { artifactLocation: { uri: "whatever.java" } } }] },
    { message: { text: "e" },
      locations: at("file:///home/x/My%20Provider.java") },
    { message: { text: "no location at all" } },
  ]) });
  assert.deepEqual(r.reports.map(x => x.component || null), [
    "com.example.ContactsProvider", "com.example.web.WebActivity",
    "AndroidManifest", "com.example.SyncService", "My Provider", null]);
  assert.equal(r.queue.find(q => q.index === 0).componentClass,
    "content-provider");
});

test("sarif: CWE tags normalized, scanner tag kept apart from map-cwe", () => {
  const rules = [{ id: "x", shortDescription: { text: "Exported provider" },
    properties: { tags: ["security/cwe/cwe-926", "external/cwe/cwe-079",
      "security/cwe/cwe-79", "security"] } }];
  const r = importSarif({ sarif: log([
    { ruleId: "x", message: { text: "provider query leaks contacts" },
      locations: at("app/src/main/java/com/example/ContactsProvider.java") },
  ], rules) });
  assert.deepEqual(r.sources[0].cwe, ["CWE-79", "CWE-926"]);
  // queue 上的 cwe 是 map-cwe 猜的候选，source.cwe 是扫描器标的，
  // 两个字段不许互相覆盖
  assert.ok(Array.isArray(r.queue[0].cwe.candidates));
  assert.deepEqual(r.queue[0].source.cwe, ["CWE-79", "CWE-926"]);
});

test("sarif: fingerprint id survives compare even retitled and moved", () => {
  const mk = (title, line) => log([{
    message: { text: title }, locations: at("a/B.java", line),
    partialFingerprints: { primaryLocationLineHash: "fp-1" } }]);
  const before = importSarif({ sarif: mk("exported provider leaks contacts", 10) });
  const after = importSarif({ sarif: mk("totally rewritten title", 99) });
  assert.equal(before.reports[0].id, "fp-1");
  const diff = compareBatches({ before: before.reports, after: after.reports });
  assert.equal(diff.net.added, 0);
  assert.equal(diff.net.gone, 0);
  assert.equal(diff.unchanged[0].matchedBy, "id");
});

test("sarif: invocation time becomes reportedAt, SLA judged at asOf", () => {
  const r = importSarif({ asOf: "2026-12-23", sarif: log(
    [{ level: "error", message: { text: "bad thing" } }], [],
    { invocations: [{ endTimeUtc: "2026-12-20T09:30:00Z" }] }) });
  assert.equal(r.reports[0].reportedAt, "2026-12-20");
  assert.equal(r.queue[0].sla.reportedAt, "2026-12-20");
  assert.equal(r.queue[0].sla.status, "on-track");
  const bad = importSarif({ sarif: log(
    [{ message: { text: "x" } }], [],
    { invocations: [{ endTimeUtc: "not a date" }] }) });
  assert.equal(bad.reports[0].reportedAt, undefined);
});

test("sarif: over 100 keeps the severe ones, counts the rest", () => {
  const results = Array.from({ length: 150 }, (_, i) => ({
    level: i < 120 ? "note" : "error",
    message: { text: `finding ${i}` } }));
  const r = importSarif({ sarif: log(results) });
  assert.equal(r.imported, 100);
  assert.equal(r.skipped.overLimit, 50);
  // 30 个 error 全留下，note 只留文件顺序靠前的 70 个
  assert.equal(r.reports.filter(x => x.impact === "high").length, 30);
  assert.equal(r.sources[0].resultIndex, 0);
  assert.equal(r.sources[99].resultIndex, 149);
});

test("sarif: exploitability not invented, completeness shows the gap", () => {
  const r = importSarif({ sarif: log([
    { level: "error", message: { text: "exported provider" },
      locations: at("app/src/main/java/com/example/ContactsProvider.java") }]) });
  assert.equal(r.reports[0].exploitability, undefined);
  assert.ok(r.queue[0].completeness.missing.includes("exploitability"));
  assert.match(r.note, /not in SARIF/);
  // 确定性：同一份 log 进两次，结果一模一样
  const again = importSarif({ sarif: log([
    { level: "error", message: { text: "exported provider" },
      locations: at("app/src/main/java/com/example/ContactsProvider.java") }]) });
  assert.deepEqual(r, again);
});

test("sarif: bad shapes error clearly instead of importing garbage", () => {
  assert.throws(() => importSarif({}), /missing required field: sarif/);
  assert.throws(() => importSarif({ sarif: "{bad" }), /invalid JSON in sarif/);
  assert.throws(() => importSarif({ sarif: { version: "1.0.0", runs: [{}] } }),
    /unsupported SARIF version/);
  assert.throws(() => importSarif({ sarif: { version: "2.1.0", runs: [] } }),
    /runs is empty/);
  assert.throws(() => importSarif({ sarif: { runs: [{ results: {} }] } }),
    /results must be an array/);
  assert.throws(() => importSarif({ sarif: log([]), asOf: "2026-02-31" }),
    /invalid asOf/);
  assert.throws(() => importSarif({ sarif: log([]),
    includeSuppressed: "yes" }), /invalid includeSuppressed/);
  // 字符串和 log 本身两种传法都行
  assert.equal(importSarif({ sarif: JSON.stringify(log([
    { message: { text: "x" } }])) }).imported, 1);
  assert.equal(importSarif(log([{ message: { text: "x" } }])).imported, 1);
});

test("sarif handler: string, wrapped and bare log all work", async () => {
  const one = log([{ message: { text: "x" } }]);
  assert.equal((await importSarifAction(
    { sarif: JSON.stringify(one) })).imported, 1);
  assert.equal((await importSarifAction({ sarif: one })).imported, 1);
  assert.equal((await importSarifAction(one)).imported, 1);
  assert.match((await importSarifAction({})).error,
    /missing required field: sarif/);
  assert.match((await importSarifAction({ sarif: "[bad" })).error,
    /invalid JSON in sarif/);
});

test("manifest: import-sarif wired, inputs described and <= 10", () => {
  const manifest = readFileSync(new URL("../manifest.yml", import.meta.url), "utf8");
  assert.ok(manifest.includes("- import-sarif"));
  assert.ok(manifest.includes("handler: index.importSarifAction"));
  const block = manifest.split(/- key: /)
    .find(b => b.startsWith("import-sarif\n"));
  assert.ok(block);
  const inputs = block.split("\n").filter(l => /^ {8}\w+: \{/.test(l));
  assert.ok(inputs.length >= 1 && inputs.length <= 10, `${inputs.length} inputs`);
  assert.ok(inputs.every(l => l.includes("description:")));
});

test("local MCP: import_sarif listed and callable", () => {
  const input = [
    { jsonrpc: "2.0", id: 1, method: "tools/list" },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: {
      name: "import_sarif",
      arguments: { sarif: log([{ level: "error",
        message: { text: "exported provider" } }]) } } },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: {
      name: "import_sarif", arguments: {} } },
  ].map(x => JSON.stringify(x)).join("\n") + "\n";
  const res = spawnSync(process.execPath, ["src/mcp-local.js"],
    { input, encoding: "utf8", timeout: 10000 });
  assert.equal(res.status, 0, res.stderr);
  const replies = res.stdout.trim().split("\n").map(l => JSON.parse(l));
  assert.ok(replies[0].result.tools.some(t => t.name === "import_sarif"));
  assert.equal(JSON.parse(replies[1].result.content[0].text).imported, 1);
  assert.equal(replies[2].result.isError, true);
});

const dir = mkdtempSync(join(tmpdir(), "vulntriage9-"));
const CLI = new URL("../src/cli.js", import.meta.url).pathname;
const write = (name, text) => {
  const p = join(dir, name); writeFileSync(p, text); return p;
};
const run = (args, input) => spawnSync("node", [CLI, ...args],
  { input, encoding: "utf8", timeout: 10000 });

test("cli: batch eats .sarif, md/csv carry location and skipped counts", () => {
  const demo = new URL("../demo/results.sarif", import.meta.url).pathname;
  const md = run(["batch", demo, "--as-of", "2026-12-23", "--format", "md"]);
  assert.equal(md.status, 0, md.stderr);
  assert.match(md.stdout, /sarif: demo-scanner, 4 results, 2 imported, skipped suppressed 1, skipped absent 1/);
  assert.match(md.stdout, /ContactsProvider\.java:31/);
  const csv = run(["batch", demo, "--format", "csv"]);
  assert.match(csv.stdout, /ruleId,location,sarifCwe/);
  assert.match(csv.stdout, /android\/exported-provider/);
  assert.match(csv.stdout, /CWE-926/);
  const kept = run(["batch", demo, "--include-suppressed", "--format", "md"]);
  assert.match(kept.stdout, /3 reports/);
  // stdin 也认
  const viaStdin = run(["batch", "-", "--format", "md"],
    readFileSync(demo, "utf8"));
  assert.equal(viaStdin.status, 0, viaStdin.stderr);
  assert.match(viaStdin.stdout, /2 imported/);
});

test("cli: sarif vs sarif compare, and sarif misuse errors", () => {
  const mk = (results) => JSON.stringify(log(results));
  const before = write("before.sarif", mk([
    { message: { text: "exported provider leaks contacts" },
      locations: at("a/ContactsProvider.java", 10),
      partialFingerprints: { h: "fp-1" } },
    { message: { text: "log token" }, locations: at("a/Sync.java", 5),
      partialFingerprints: { h: "fp-2" } },
    { message: { text: "pressed" }, suppressions: [{ kind: "inSource" }] },
  ]));
  const after = write("after.sarif", mk([
    { message: { text: "provider still exported, rewritten" },
      locations: at("a/ContactsProvider.java", 40),
      partialFingerprints: { h: "fp-1" } },
    { message: { text: "new bluetooth thing" },
      locations: at("a/Bt.java", 1), partialFingerprints: { h: "fp-3" } },
  ]));
  const r = run(["batch", after, "--compare", before]);
  assert.equal(r.status, 0, r.stderr);
  const out = JSON.parse(r.stdout);
  assert.deepEqual(out.inputFormats, { before: "sarif", after: "sarif" });
  assert.equal(out.sarifSkipped.before.suppressed, 1);
  assert.equal(out.net.added, 1);
  assert.equal(out.net.gone, 1);
  assert.equal(out.unchanged[0].matchedBy, "id");
  // gone 的 index 指 before log 里的 result 位置
  assert.equal(out.gone[0].index, 1);

  const score = run(["score", before]);
  assert.equal(score.status, 1);
  assert.match(score.stderr, /SARIF log.*batch/);
  const plain = write("plain.json", "[]");
  const misuse = run(["batch", plain, "--include-suppressed"]);
  assert.equal(misuse.status, 2);
  assert.match(misuse.stderr, /only applies to SARIF/);
  const broken = write("broken.sarif", "{not json");
  const bad = run(["batch", broken]);
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /invalid SARIF JSON/);
});
