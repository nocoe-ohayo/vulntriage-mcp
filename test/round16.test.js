// SLA 预报：这个月还会爆几单，unknown 不许当安全
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { slaForecast, scoreVuln } from "../src/lib/triage.js";
import { slaForecastAction } from "../src/handlers.js";

const SILENT = { title: "silent install ExternalApiService no signature check",
  summary: "exported installer installs any apk, no user confirmation",
  component: "com.example.market.ExternalApiService", impact: "critical",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, privilegeEscalation: true,
  reportedAt: "2026-12-01" };
const CONTACTS = { title: "ContactsProvider exported, contacts readable",
  component: "com.example.contacts.ContactsProvider", impact: "high",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, reportedAt: "2026-11-25" };
const ZIP = { title: "zip slip writes outside app dir",
  component: "com.example.files.PreviewActivity", impact: "medium",
  exploitability: "poc", exported: true, permissionGuard: false,
  requiresUserInteraction: true, reportedAt: "2026-10-10" };
const LOG = { title: "bearer token in logcat plaintext",
  component: "com.example.app.SyncService", impact: "low",
  exploitability: "poc", reportedAt: "2026-12-01" };
const NODATE = { title: "deeplink webview js bridge exposed",
  component: "com.example.app.DeepLinkActivity", impact: "medium",
  exploitability: "poc", exported: true, requiresUserInteraction: true };
const ALL = [SILENT, CONTACTS, ZIP, LOG, NODATE];

test("forecast: buckets, horizon math, next due", () => {
  const r = slaForecast({ reports: ALL, asOf: "2026-12-23" });
  assert.equal(r.horizonDays, 30);
  assert.equal(r.horizonDate, "2027-01-22");
  assert.deepEqual(r.summary, { uniqueReports: 5, overdue: 1,
    dueWithin7: 1, dueWithinHorizon: 1, beyondHorizon: 1, unknown: 1,
    breachingWithinHorizon: 3, overdueAtHorizon: 3 });
  assert.equal(r.bySeverityBreaching.Critical, 1);
  assert.equal(r.bySeverityBreaching.High, 1);
  assert.equal(r.bySeverityBreaching.Medium, 1);
  assert.equal(r.nextDue.index, 1);
  assert.equal(r.nextDue.dueDate, "2026-12-25");
  assert.equal(r.items[0].bucket, "overdue"); // 最先到期的排前面
  assert.equal(r.items[0].daysLeft, -15);
  assert.equal(r.items.at(-1).bucket, "unknown"); // 没日期垫底不消失
  assert.match(r.warnings[0], /unknown is not the same as safe/);
  assert.match(r.note, /nothing gets fixed/);
});

test("forecast: silent install still 96 Critical, CVSS 9.3/9.4", () => {
  const s = scoreVuln(SILENT);
  assert.equal(s.score, 96);
  assert.equal(s.severity, "Critical");
  assert.equal(s.cvss.baseScore, 9.3);
  assert.equal(s.cvss40.baseScore, 9.4);
  const r = slaForecast({ reports: [SILENT], asOf: "2026-12-23" });
  assert.equal(r.items[0].score, 96);
});

test("forecast: duplicates collapse, horizon moves the line", () => {
  const dup = slaForecast({ reports: [SILENT, { ...SILENT }],
    asOf: "2026-12-23" });
  assert.equal(dup.summary.uniqueReports, 1);
  assert.equal(dup.summary.overdue, 1);
  assert.deepEqual(dup.items[0].duplicateIndices, [1]);
  const week = slaForecast({ reports: ALL, asOf: "2026-12-23",
    horizonDays: 7 });
  assert.equal(week.summary.breachingWithinHorizon, 2);
  assert.equal(week.summary.dueWithinHorizon, 0);
  assert.equal(week.summary.beyondHorizon, 2);
  const empty = slaForecast({ reports: [], asOf: "2026-12-23" });
  assert.equal(empty.summary.uniqueReports, 0);
  assert.equal(empty.nextDue, null);
});

test("forecast: bad input named, not guessed", () => {
  assert.throws(() => slaForecast({ reports: ALL }), /asOf/);
  assert.throws(() => slaForecast({ asOf: "2026-12-23" }), /reports/);
  assert.throws(() => slaForecast({ reports: ALL, asOf: "2026-12-23",
    horizonDays: 366 }), /horizonDays/);
  assert.throws(() => slaForecast({ reports: ALL, asOf: "2026-12-23",
    horizonDays: 1.5 }), /horizonDays/);
  assert.throws(() => slaForecast({ reports: ALL, asOf: "next week" }),
    /asOf/);
});

test("handler: JSON string reports parsed, asOf required", async () => {
  assert.match((await slaForecastAction({ reports: "[]" })).error, /asOf/);
  assert.match((await slaForecastAction({ asOf: "2026-12-23" })).error,
    /reports/);
  const ok = await slaForecastAction({
    reports: JSON.stringify(ALL), asOf: "2026-12-23" });
  assert.equal(ok.summary.overdue, 1);
  assert.equal(ok.summary.unknown, 1);
});

test("manifest: sla-forecast wired, inputs <=10 with descriptions", () => {
  const yml = readFileSync(new URL("../manifest.yml", import.meta.url), "utf8");
  assert.ok(yml.includes("- sla-forecast"));
  assert.ok(yml.includes("handler: index.slaForecastAction"));
  const block = yml.split("- key: sla-forecast")[1]
    .split("\n  function:")[0];
  const inputs = block.split("inputs:")[1]
    .split("\n").filter(l => /^ {8}\w+:/.test(l));
  assert.ok(inputs.length <= 10, `${inputs.length} inputs`);
  for (const l of inputs) assert.ok(l.includes("description:"), l);
});

test("cli: --sla-forecast json/md, conflicts rejected", () => {
  const dir = mkdtempSync(join(tmpdir(), "vt-"));
  const file = join(dir, "reports.json");
  writeFileSync(file, JSON.stringify(ALL));
  const run = (args) => spawnSync(process.execPath,
    ["src/cli.js", ...args], { encoding: "utf8", timeout: 10000 });
  const ok = run(["batch", file, "--sla-forecast", "--as-of", "2026-12-23"]);
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout).summary.breachingWithinHorizon, 3);
  const md = run(["batch", file, "--sla-forecast", "--as-of", "2026-12-23",
    "--horizon-days", "7", "--format", "md"]);
  assert.equal(md.status, 0, md.stderr);
  assert.match(md.stdout, /# SLA forecast: 1 overdue, 1 due within 7d/);
  assert.equal(run(["batch", file, "--sla-forecast"]).status, 2);
  assert.equal(run(["batch", file, "--horizon-days", "7"]).status, 2);
  assert.equal(run(["batch", file, "--sla-forecast", "--as-of",
    "2026-12-23", "--quality"]).status, 2);
});

test("local MCP: sla_forecast listed and callable", () => {
  const input = [
    { jsonrpc: "2.0", id: 1, method: "tools/list" },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: {
      name: "sla_forecast",
      arguments: { reports: ALL, asOf: "2026-12-23" } } },
  ].map(x => JSON.stringify(x)).join("\n") + "\n";
  const res = spawnSync(process.execPath, ["src/mcp-local.js"],
    { input, encoding: "utf8", timeout: 10000 });
  assert.equal(res.status, 0, res.stderr);
  const replies = res.stdout.trim().split("\n").map(l => JSON.parse(l));
  const names = replies[0].result.tools.map(t => t.name);
  assert.equal(names.length, 24);
  assert.ok(names.includes("sla_forecast"));
  assert.match(replies[1].result.content[0].text, /"overdue": 1/);
});
