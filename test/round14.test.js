// 多批趋势 + 老化：一串快照看变好变坏，老单点名
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { trendReport } from "../src/lib/triage.js";
import { trendReportAction } from "../src/handlers.js";

const INSTALL = { id: "R-1", title: "silent install ExternalApiService no signature check",
  component: "com.example.InstallService", impact: "critical",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, privilegeEscalation: true,
  reportedAt: "2026-08-01" };
const CONTACTS = { id: "R-2", title: "ContactsProvider exported no permission, contacts readable",
  component: "com.example.ContactsProvider", impact: "high",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, reportedAt: "2026-11-20" };
const CONTACTS_DUP = { title: "unguarded exported provider leaks contacts db",
  component: "com.example.ContactsProvider", impact: "high",
  exploitability: "poc", exported: true, permissionGuard: false };
const LOGCAT = { id: "R-4", title: "logcat has bearer token in plaintext",
  impact: "low", reportedAt: "2026-11-24" };
const DEEPLINK = { id: "R-5", title: "deeplink opens webview with js bridge",
  component: "com.example.DeepLinkActivity", impact: "medium",
  exploitability: "poc", exported: true, permissionGuard: false,
  reportedAt: "2026-12-01" };

const SNAPSHOTS = [
  { label: "week-48", asOf: "2026-11-25", reports: [INSTALL, CONTACTS, LOGCAT] },
  { label: "week-49", asOf: "2026-12-02",
    reports: [INSTALL, CONTACTS, CONTACTS_DUP, DEEPLINK] },
  { label: "week-52", asOf: "2026-12-23", reports: [CONTACTS] },
];

test("trend: series counts unique, ageing buckets, duplicates collapsed", () => {
  const r = trendReport({ snapshots: SNAPSHOTS });
  assert.equal(r.snapshots, 3);
  assert.deepEqual(r.series.map(s => s.uniqueCount), [3, 3, 1]);
  assert.equal(r.series[1].duplicatesCollapsed, 1);
  assert.equal(r.series[0].severity.Critical, 1);
  // week-48: install 8-01 报的，到 11-25 已经 116 天
  assert.equal(r.series[0].aging["91-180"], 1);
  assert.equal(r.series[0].aging["0-7"], 2);
  assert.equal(r.series[0].staleOver90, 1);
  // week-52 只剩 contacts，11-20 到 12-23 是 33 天
  assert.equal(r.series[2].aging["31-90"], 1);
  assert.equal(r.oldest.length, 1);
  assert.equal(r.oldest[0].ageDays, 33);
  assert.equal(r.oldest[0].index, 0);
});

test("trend: steps added/gone, direction mixed when avg rises", () => {
  const r = trendReport({ snapshots: SNAPSHOTS });
  assert.equal(r.steps.length, 2);
  assert.equal(r.steps[0].added, 1); // deeplink 新来
  assert.equal(r.steps[0].gone, 1); // logcat 不见了
  assert.equal(r.steps[0].uniqueDelta, 0); // 重复报告不许假装进展
  assert.equal(r.overall.uniqueDelta, -2);
  assert.equal(r.overall.severityDelta.Critical, -1);
  // 队列小了，但低分单先消失，剩下的平均分反而涨：mixed，
  // 不许只报喜。unique 信号 improving、avgScore 信号 worsening
  assert.ok(r.overall.avgScoreDelta > 0);
  assert.equal(r.direction, "mixed");
  assert.ok(r.signals.some(s => s.name === "avgScore" &&
    s.direction === "worsening"));
  assert.ok(r.signals.some(s => s.name === "uniqueCount" &&
    s.direction === "improving"));
  assert.match(r.note, /not proof of a fix/);
});

test("trend: piling up reads worsening, flat reads flat", () => {
  const worse = trendReport({ snapshots: [
    { label: "a", asOf: "2026-11-25", reports: [CONTACTS] },
    { label: "b", asOf: "2026-12-23", reports: [CONTACTS, INSTALL, DEEPLINK] },
  ] });
  assert.equal(worse.direction, "worsening");
  assert.ok(worse.series[1].critHighOver30 >= 1); // install 老了还 Critical
  const flat = trendReport({ snapshots: [
    { label: "a", asOf: "2026-12-10", reports: [CONTACTS] },
    { label: "b", asOf: "2026-12-11", reports: [CONTACTS] },
  ] });
  assert.equal(flat.direction, "flat");
  assert.equal(flat.signals.length, 0);
});

test("trend: validation, unknown age, out-of-order warns", () => {
  assert.throws(() => trendReport({}), /snapshots/);
  assert.throws(() => trendReport({ snapshots: [SNAPSHOTS[0]] }),
    /at least 2/);
  assert.throws(() => trendReport({ snapshots: [
    { label: "a", reports: [] }, SNAPSHOTS[1]] }), /asOf/);
  assert.throws(() => trendReport({ snapshots: [
    { label: "a", asOf: "2026-12-01" }, SNAPSHOTS[1]] }), /reports/);
  const r = trendReport({ snapshots: [
    { label: "later", asOf: "2026-12-23",
      reports: [{ title: "no date on this one", impact: "low" }] },
    { label: "earlier", asOf: "2026-12-01",
      reports: [{ title: "future dated", impact: "low",
        reportedAt: "2026-12-20" }] },
  ] });
  assert.equal(r.series[0].aging.unknown, 1);
  assert.equal(r.series[1].aging.unknown, 1); // reportedAt 在 asOf 之后
  assert.ok(r.warnings.some(w => w.includes("not after")));
  assert.ok(r.warnings.some(w => w.includes("unknown age")));
});

test("handler: JSON string snapshots parsed", async () => {
  assert.match((await trendReportAction({})).error, /snapshots/);
  const ok = await trendReportAction({
    snapshots: JSON.stringify(SNAPSHOTS) });
  assert.equal(ok.direction, "mixed");
});

test("manifest: trend-report wired, inputs <=10 with descriptions", () => {
  const yml = readFileSync(new URL("../manifest.yml", import.meta.url), "utf8");
  assert.ok(yml.includes("- trend-report"));
  assert.ok(yml.includes("handler: index.trendReportAction"));
  const block = yml.split("- key: trend-report")[1]
    .split("\n  function:")[0];
  const inputs = block.split("inputs:")[1]
    .split("\n").filter(l => /^ {8}\w+:/.test(l));
  assert.ok(inputs.length <= 10, `${inputs.length} inputs`);
  for (const l of inputs) assert.ok(l.includes("description:"), l);
});

test("cli: trend subcommand json/md, usage errors", () => {
  const dir = mkdtempSync(join(tmpdir(), "vt-"));
  const file = join(dir, "snapshots.json");
  writeFileSync(file, JSON.stringify({ snapshots: SNAPSHOTS }));
  const run = (args) => spawnSync(process.execPath,
    ["src/cli.js", ...args], { encoding: "utf8", timeout: 10000 });
  const ok = run(["trend", file]);
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout).direction, "mixed");
  const md = run(["trend", file, "--format", "md"]);
  assert.equal(md.status, 0, md.stderr);
  assert.match(md.stdout, /# trend: mixed/);
  assert.match(md.stdout, /oldest in latest/);
  assert.equal(run(["trend", file, "--as-of", "2026-12-23"]).status, 2);
  assert.equal(run(["trend", file, "--format", "csv"]).status, 2);
});

test("local MCP: trend_report listed and callable", () => {
  const input = [
    { jsonrpc: "2.0", id: 1, method: "tools/list" },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: {
      name: "trend_report", arguments: { snapshots: SNAPSHOTS } } },
  ].map(x => JSON.stringify(x)).join("\n") + "\n";
  const res = spawnSync(process.execPath, ["src/mcp-local.js"],
    { input, encoding: "utf8", timeout: 10000 });
  assert.equal(res.status, 0, res.stderr);
  const replies = res.stdout.trim().split("\n").map(l => JSON.parse(l));
  const names = replies[0].result.tools.map(t => t.name);
  assert.equal(names.length, 24);
  assert.ok(names.includes("trend_report"));
  assert.match(replies[1].result.content[0].text, /"direction": "mixed"/);
});
