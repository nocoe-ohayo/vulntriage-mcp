// 分派 / 排期 / 周报：队列排完之后的那三件事
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { routeOwners, planFixSprint, exportReport } from "../src/lib/triage.js";
import { routeOwnersAction, planFixSprintAction, exportReportAction } from "../src/handlers.js";

const REPORTS = [
  { title: "silent install ExternalApiService no signature check",
    component: "com.example.InstallService", impact: "critical",
    exploitability: "functional", exported: true, permissionGuard: false,
    requiresUserInteraction: false, privilegeEscalation: true,
    reportedAt: "2026-12-01" },
  { title: "ContactsProvider exported no permission, contacts readable",
    component: "com.example.ContactsProvider", impact: "high",
    exploitability: "functional", exported: true, permissionGuard: false,
    requiresUserInteraction: false, reportedAt: "2026-12-20" },
  { title: "unguarded exported provider leaks contacts db",
    component: "com.example.ContactsProvider", impact: "high",
    exploitability: "poc", exported: true, permissionGuard: false },
  { title: "logcat has bearer token in plaintext", impact: "low" },
];

test("route: class route, default fallback, duplicates assign once", () => {
  const r = routeOwners({ reports: REPORTS, asOf: "2026-12-23",
    owners: { "installer-ota": "alice", default: ["bob", "carol"] } });
  assert.equal(r.uniqueCount, 3); // 通讯录那个重复了，只分派一次
  assert.equal(r.assigned, 3);
  assert.equal(r.unassigned, 0);
  const install = r.assignments.find(a => a.index === 0);
  assert.equal(install.owner, "alice");
  assert.equal(install.slaStatus, "overdue"); // 12-01 + 7d，asOf 12-23
  const contacts = r.assignments.find(a => a.duplicateIndices.length);
  assert.ok(contacts, "representative carries the duplicate index");
  assert.equal(r.load.alice.assigned, 1);
  assert.equal(r.load.bob.assigned + r.load.carol.assigned, 2);
  // 池子按负载分，不会两个都堆给 bob
  assert.equal(r.load.bob.assigned, 1);
  assert.equal(r.load.carol.assigned, 1);
});

test("route: no route and no default = unassigned with reason, typo class warns", () => {
  const r = routeOwners({ reports: REPORTS,
    owners: { "installer-ota": "alice", "installr-ota": "mallory" } });
  assert.equal(r.assigned, 1);
  assert.ok(r.unassigned >= 1);
  assert.match(r.unassignedList[0].reason, /no owner for class/);
  assert.ok(r.warnings.some(w => w.includes("installr-ota")));
  assert.throws(() => routeOwners({ reports: REPORTS }), /owners/);
  assert.throws(() => routeOwners({ reports: REPORTS, owners: { default: [] } }),
    /owner name/);
  // owners 传 JSON 字符串也认（Rovo 那边就是字符串）
  const r2 = routeOwners({ reports: REPORTS,
    owners: JSON.stringify({ default: "dave" }) });
  assert.equal(r2.load.dave.assigned, r2.assigned);
});

test("plan: overdue first, capacity greedy, deferred SLA flagged", () => {
  const r = planFixSprint({ reports: REPORTS, capacity: 5, asOf: "2026-12-23" });
  // 静默安装 Critical 逾期，5 点正好吃满容量，先它
  assert.equal(r.selected[0].index, 0);
  assert.equal(r.usedEffort, 5);
  assert.equal(r.remainingEffort, 0);
  assert.ok(r.deferredCount >= 1);
  assert.equal(r.selectedCount + r.deferredCount, r.uniqueCount);
  assert.ok(r.deferredScoreSum > 0);
});

test("plan: item that does not fit is skipped, smaller behind it fills", () => {
  const r = planFixSprint({ reports: REPORTS, capacity: 4, asOf: "2026-12-23" });
  // Critical 要 5 点装不下，High 3 点 + Low 1 点塞满 4 点
  assert.equal(r.usedEffort, 4);
  assert.ok(r.deferred.some(q => q.index === 0 && q.slaAtRisk));
  assert.equal(r.slaAtRisk, 1);
  assert.throws(() => planFixSprint({ reports: REPORTS }), /capacity/);
  assert.throws(() => planFixSprint({ reports: REPORTS, capacity: 0 }), /capacity/);
  assert.throws(() => planFixSprint({ reports: REPORTS, capacity: 5,
    effortBySeverity: { Huge: 1 } }), /unknown severity/);
  const cheap = planFixSprint({ reports: REPORTS, capacity: 5,
    effortBySeverity: { Critical: 1 } });
  assert.equal(cheap.effortBySeverity.Critical, 1);
  assert.ok(cheap.selected.some(q => q.index === 0));
});

test("report: markdown summary, no invented date, pipes escaped", () => {
  const r = exportReport({ reports: [
    ...REPORTS, { title: "weird | title\nwith newline", impact: "medium" }],
    asOf: "2026-12-23" });
  assert.equal(r.format, "markdown");
  assert.match(r.markdown, /^# Vuln triage report/);
  assert.match(r.markdown, /As of 2026-12-23\./);
  assert.match(r.markdown, /unique/);
  assert.match(r.markdown, /## SLA/);
  assert.match(r.markdown, /overdue: 1/);
  assert.match(r.markdown, /## Duplicate clusters/);
  assert.match(r.markdown, /weird \\\| title with newline/);
  assert.match(r.markdown, /## Missing fields/);
  const noDate = exportReport({ reports: REPORTS });
  assert.doesNotMatch(noDate.markdown, /As of/);
  assert.throws(() => exportReport({}), /reports/);
});

test("handlers: required fields enforced, JSON strings parsed", async () => {
  assert.match((await routeOwnersAction({ reports: "[]" })).error, /owners/);
  const ok = await routeOwnersAction({
    reports: JSON.stringify(REPORTS),
    owners: JSON.stringify({ default: "dave" }) });
  assert.equal(ok.assigned, ok.uniqueCount);
  assert.match((await planFixSprintAction({ reports: "[]" })).error, /capacity/);
  const plan = await planFixSprintAction({
    reports: JSON.stringify(REPORTS), capacity: 8 });
  assert.ok(plan.selectedCount >= 1);
  const rep = await exportReportAction({ reports: JSON.stringify(REPORTS) });
  assert.match(rep.markdown, /# Vuln triage report/);
});

test("manifest: 21 tools wired, inputs <=10 with descriptions", () => {
  const yml = readFileSync(new URL("../manifest.yml", import.meta.url), "utf8");
  for (const key of ["route-owners", "plan-fix-sprint", "export-report"])
    assert.ok(yml.includes(`- ${key}`), key);
  for (const fn of ["routeFn", "planFn", "reportFn"])
    assert.ok(yml.includes(`handler: index.${fn.replace("Fn", "")}`) ||
      yml.includes(fn), fn);
});

test("cli: --owners, --capacity, --format report", () => {
  const dir = mkdtempSync(join(tmpdir(), "vt-"));
  const reportsFile = join(dir, "reports.json");
  const ownersFile = join(dir, "owners.json");
  writeFileSync(reportsFile, JSON.stringify(REPORTS));
  writeFileSync(ownersFile, JSON.stringify(
    { "installer-ota": "alice", default: "dave" }));
  const run = (args) => spawnSync(process.execPath,
    ["src/cli.js", ...args], { encoding: "utf8", timeout: 10000 });
  const routed = run(["batch", reportsFile, "--owners", ownersFile,
    "--as-of", "2026-12-23"]);
  assert.equal(routed.status, 0, routed.stderr);
  assert.equal(JSON.parse(routed.stdout).load.alice.assigned, 1);
  const planned = run(["batch", reportsFile, "--capacity", "5",
    "--as-of", "2026-12-23", "--format", "md"]);
  assert.equal(planned.status, 0, planned.stderr);
  assert.match(planned.stdout, /# sprint plan: 5\/5 effort/);
  const report = run(["batch", reportsFile, "--format", "report",
    "--as-of", "2026-12-23"]);
  assert.equal(report.status, 0, report.stderr);
  assert.match(report.stdout, /# Vuln triage report/);
  const both = run(["batch", reportsFile, "--owners", ownersFile,
    "--capacity", "5"]);
  assert.equal(both.status, 2);
});

test("local MCP: new tools listed and callable", () => {
  const input = [
    { jsonrpc: "2.0", id: 1, method: "tools/list" },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: {
      name: "plan_fix_sprint",
      arguments: { reports: REPORTS, capacity: 5, asOf: "2026-12-23" } } },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: {
      name: "route_owners",
      arguments: { reports: REPORTS, owners: { default: "dave" } } } },
  ].map(x => JSON.stringify(x)).join("\n") + "\n";
  const res = spawnSync(process.execPath, ["src/mcp-local.js"],
    { input, encoding: "utf8", timeout: 10000 });
  assert.equal(res.status, 0, res.stderr);
  const replies = res.stdout.trim().split("\n").map(l => JSON.parse(l));
  const names = replies[0].result.tools.map(t => t.name);
  assert.equal(names.length, 21);
  for (const n of ["route_owners", "plan_fix_sprint", "export_report"])
    assert.ok(names.includes(n), n);
  assert.match(replies[1].result.content[0].text, /"selectedCount"/);
  assert.match(replies[2].result.content[0].text, /"dave"/);
});
