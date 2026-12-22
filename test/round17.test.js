// 组件风险榜：哪个组件身上洞最狠，先修哪个
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { componentRisk, scoreVuln } from "../src/lib/triage.js";
import { componentRiskAction } from "../src/handlers.js";

const SILENT = { title: "silent install ExternalApiService no signature check",
  summary: "exported installer installs any apk, no user confirmation",
  component: "com.example.market.ExternalApiService", impact: "critical",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, privilegeEscalation: true,
  reportedAt: "2026-12-01" };
const OTA = { title: "OTA update package accepted over plain http",
  summary: "update manifest fetched without tls, downgrade possible",
  component: "com.example.market.ExternalApiService", impact: "high",
  exploitability: "poc", exported: false, requiresUserInteraction: true,
  reportedAt: "2026-11-01" };
const CONTACTS = { title: "ContactsProvider exported, contacts readable",
  component: "com.example.contacts.ContactsProvider", impact: "high",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, reportedAt: "2026-11-25" };
const NOCOMP = { title: "somewhere in settings a toggle leaks state",
  impact: "medium", exploitability: "poc" };
const ALL = [SILENT, OTA, CONTACTS, NOCOMP];

test("component-risk: grouping, ranking, class rollup", () => {
  const r = componentRisk({ reports: ALL, asOf: "2026-12-23" });
  assert.equal(r.summary.uniqueReports, 4);
  assert.equal(r.summary.components, 3);
  assert.equal(r.summary.unknownComponent, 1);
  const top = r.components[0];
  assert.equal(top.component, "com.example.market.ExternalApiService");
  assert.equal(top.uniqueCount, 2);
  assert.equal(top.maxScore, 96);
  assert.equal(top.top.index, 0);
  assert.equal(top.oldestReportedAt, "2026-11-01");
  assert.deepEqual(top.classes, ["installer-ota"]);
  assert.equal(top.severity.Critical, 1);
  assert.ok(top.overdue >= 1); // 静默安装 12-01 报的，7 天 SLA 早过了
  assert.equal(r.components.at(-1).component, "(no component)");
  assert.equal(r.byClass[0].componentClass, "installer-ota");
  assert.equal(r.byClass[0].uniqueCount, 2);
  assert.match(r.warnings[0], /no component/);
  assert.match(r.note, /exactly as written/);
});

test("component-risk: silent install still 96 Critical, CVSS 9.3/9.4", () => {
  const s = scoreVuln(SILENT);
  assert.equal(s.score, 96);
  assert.equal(s.severity, "Critical");
  assert.equal(s.cvss.baseScore, 9.3);
  assert.equal(s.cvss40.baseScore, 9.4);
});

test("component-risk: no asOf means overdue null, not zero", () => {
  const r = componentRisk({ reports: ALL });
  assert.equal(r.summary.overdue, null);
  assert.equal(r.components[0].overdue, null);
  assert.equal(r.components[0].dueSoon, null);
  assert.ok(r.warnings.some(w => /not judged/.test(w)));
  assert.equal("asOf" in r, false);
});

test("component-risk: duplicates fold in, topN cuts, bad input named", () => {
  const dup = componentRisk({ reports: [SILENT, { ...SILENT }, CONTACTS],
    asOf: "2026-12-23" });
  assert.equal(dup.summary.uniqueReports, 2);
  assert.equal(dup.components[0].uniqueCount, 1);
  assert.equal(dup.components[0].reports, 2); // 重复算 reports 不算 unique
  const cut = componentRisk({ reports: ALL, topN: 1 });
  assert.equal(cut.components.length, 1);
  assert.equal(cut.summary.shown, 1);
  assert.equal(cut.summary.components, 3);
  assert.throws(() => componentRisk({ reports: ALL, topN: 0 }), /topN/);
  assert.throws(() => componentRisk({ reports: ALL, topN: 51 }), /topN/);
  assert.throws(() => componentRisk({}), /reports/);
  const empty = componentRisk({ reports: [] });
  assert.equal(empty.summary.components, 0);
  assert.deepEqual(empty.components, []);
});

test("handler: JSON string reports parsed", async () => {
  assert.match((await componentRiskAction({})).error, /reports/);
  const ok = await componentRiskAction({
    reports: JSON.stringify(ALL), asOf: "2026-12-23" });
  assert.equal(ok.components[0].maxScore, 96);
});

test("manifest: component-risk wired, inputs <=10 with descriptions", () => {
  const yml = readFileSync(new URL("../manifest.yml", import.meta.url), "utf8");
  assert.ok(yml.includes("- component-risk"));
  assert.ok(yml.includes("handler: index.componentRiskAction"));
  const block = yml.split("- key: component-risk")[1]
    .split("\n  function:")[0];
  const inputs = block.split("inputs:")[1]
    .split("\n").filter(l => /^ {8}\w+:/.test(l));
  assert.ok(inputs.length <= 10, `${inputs.length} inputs`);
  for (const l of inputs) assert.ok(l.includes("description:"), l);
});

test("cli: --component-risk json/md, conflicts rejected", () => {
  const dir = mkdtempSync(join(tmpdir(), "vt-"));
  const file = join(dir, "reports.json");
  writeFileSync(file, JSON.stringify(ALL));
  const run = (args) => spawnSync(process.execPath,
    ["src/cli.js", ...args], { encoding: "utf8", timeout: 10000 });
  const ok = run(["batch", file, "--component-risk",
    "--as-of", "2026-12-23", "--top", "2"]);
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout).components.length, 2);
  const md = run(["batch", file, "--component-risk", "--format", "md"]);
  assert.equal(md.status, 0, md.stderr);
  assert.match(md.stdout, /# component risk: 4 unique reports/);
  assert.match(md.stdout, /ExternalApiService/);
  assert.equal(run(["batch", file, "--top", "2"]).status, 2);
  assert.equal(run(["batch", file, "--component-risk",
    "--quality"]).status, 2);
});

test("local MCP: component_risk listed and callable", () => {
  const input = [
    { jsonrpc: "2.0", id: 1, method: "tools/list" },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: {
      name: "component_risk", arguments: { reports: ALL } } },
  ].map(x => JSON.stringify(x)).join("\n") + "\n";
  const res = spawnSync(process.execPath, ["src/mcp-local.js"],
    { input, encoding: "utf8", timeout: 10000 });
  assert.equal(res.status, 0, res.stderr);
  const replies = res.stdout.trim().split("\n").map(l => JSON.parse(l));
  const names = replies[0].result.tools.map(t => t.name);
  assert.equal(names.length, 24);
  assert.ok(names.includes("component_risk"));
  assert.match(replies[1].result.content[0].text, /"maxScore": 96/);
});
