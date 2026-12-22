// 暴露面：几单开着门还不用敲，unknown 不许充安全
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { exposureSummary, scoreVuln } from "../src/lib/triage.js";
import { exposureSummaryAction } from "../src/handlers.js";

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
const DEEPLINK = { title: "deeplink webview js bridge exposed",
  component: "com.example.app.DeepLinkActivity", impact: "medium",
  exploitability: "poc", exported: true, requiresUserInteraction: true };
const QUIET = { title: "bearer token in logcat plaintext",
  component: "com.example.app.SyncService", impact: "low",
  exploitability: "poc", exported: false, permissionGuard: true };
const ALL = [SILENT, CONTACTS, DEEPLINK, QUIET];

test("exposure: combos, open door, unknown kept apart", () => {
  const r = exposureSummary({ reports: ALL, asOf: "2026-12-23" });
  assert.equal(r.summary.uniqueReports, 4);
  assert.equal(r.summary.unguardedExport, 2);
  assert.equal(r.summary.openDoor, 1);
  assert.equal(r.summary.openDoorOverdue, 1); // 12-01 报，7 天 SLA
  const combo = Object.fromEntries(r.combos.map(c => [c.id, c]));
  assert.deepEqual(combo["open-door"].indices, [0]);
  assert.equal(combo["unguarded-no-ui"].count, 2);
  assert.equal(combo["exported-guard-unknown"].count, 1);
  assert.equal(r.fields.exported.true, 3);
  assert.equal(r.fields.permissionGuard.unknown, 1);
  assert.equal(r.fields.persistent.unknown, 4);
  assert.equal(r.riskiest[0].index, 0);
  assert.equal(r.riskiest[0].exposurePoints, 7);
  assert.ok(r.riskiest[0].factors.includes("privilege escalation"));
  assert.equal(r.byClass[0].componentClass, "installer-ota");
  assert.ok(r.warnings.some(w => /not as safe/.test(w)));
  assert.match(r.note, /never counted as false or safe/);
});

test("exposure: silent install still 96 Critical, CVSS 9.3/9.4", () => {
  const s = scoreVuln(SILENT);
  assert.equal(s.score, 96);
  assert.equal(s.severity, "Critical");
  assert.equal(s.cvss.baseScore, 9.3);
  assert.equal(s.cvss40.baseScore, 9.4);
});

test("exposure: flags count, duplicates collapse, no asOf null", () => {
  const flagged = { ...SILENT, exported: undefined,
    permissionGuard: undefined, requiresUserInteraction: undefined,
    privilegeEscalation: undefined,
    flags: "exported,no-ui,privesc" };
  const r = exposureSummary({ reports: [flagged, { ...flagged }] });
  assert.equal(r.summary.uniqueReports, 1);
  assert.equal(r.summary.unguardedExport, 0); // guard 没说，不算无守卫
  assert.equal(r.combos.find(c => c.id === "exported-guard-unknown").count, 1);
  assert.equal(r.summary.openDoorOverdue, null);
  assert.throws(() => exposureSummary({}), /reports/);
  const empty = exposureSummary({ reports: [] });
  assert.equal(empty.summary.uniqueReports, 0);
  assert.deepEqual(empty.riskiest, []);
});

test("exposure: unstated exported is unknown, not safe", () => {
  const r = exposureSummary({ reports: [
    { title: "mystery bug somewhere in settings", impact: "medium",
      exploitability: "poc" }] });
  assert.equal(r.summary.exportedUnknown, 1);
  assert.equal(r.summary.unguardedExport, 0);
  assert.ok(r.warnings.some(w => /unknown is not not-exported/.test(w)));
  assert.ok(r.riskiest[0].unknownFields.includes("exported"));
});

test("handler: JSON string reports parsed", async () => {
  assert.match((await exposureSummaryAction({})).error, /reports/);
  const ok = await exposureSummaryAction({
    reports: JSON.stringify(ALL) });
  assert.equal(ok.summary.openDoor, 1);
});

test("manifest: exposure-summary wired, inputs <=10 with descriptions", () => {
  const yml = readFileSync(new URL("../manifest.yml", import.meta.url), "utf8");
  assert.ok(yml.includes("- exposure-summary"));
  assert.ok(yml.includes("handler: index.exposureSummaryAction"));
  const block = yml.split("- key: exposure-summary")[1]
    .split("\n  function:")[0];
  const inputs = block.split("inputs:")[1]
    .split("\n").filter(l => /^ {8}\w+:/.test(l));
  assert.ok(inputs.length <= 10, `${inputs.length} inputs`);
  for (const l of inputs) assert.ok(l.includes("description:"), l);
});

test("cli: --exposure json/md, conflicts rejected", () => {
  const dir = mkdtempSync(join(tmpdir(), "vt-"));
  const file = join(dir, "reports.json");
  writeFileSync(file, JSON.stringify(ALL));
  const run = (args) => spawnSync(process.execPath,
    ["src/cli.js", ...args], { encoding: "utf8", timeout: 10000 });
  const ok = run(["batch", file, "--exposure", "--as-of", "2026-12-23"]);
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout).summary.openDoor, 1);
  const md = run(["batch", file, "--exposure", "--format", "md"]);
  assert.equal(md.status, 0, md.stderr);
  assert.match(md.stdout, /# exposure: 2 unguarded export/);
  assert.match(md.stdout, /open-door/);
  assert.equal(run(["batch", file, "--exposure", "--quality"]).status, 2);
  assert.equal(run(["batch", file, "--exposure",
    "--component-risk"]).status, 2);
});

test("local MCP: exposure_summary listed and callable", () => {
  const input = [
    { jsonrpc: "2.0", id: 1, method: "tools/list" },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: {
      name: "exposure_summary", arguments: { reports: ALL } } },
  ].map(x => JSON.stringify(x)).join("\n") + "\n";
  const res = spawnSync(process.execPath, ["src/mcp-local.js"],
    { input, encoding: "utf8", timeout: 10000 });
  assert.equal(res.status, 0, res.stderr);
  const replies = res.stdout.trim().split("\n").map(l => JSON.parse(l));
  const names = replies[0].result.tools.map(t => t.name);
  assert.equal(names.length, 27);
  assert.ok(names.includes("exposure_summary"));
  assert.match(replies[1].result.content[0].text, /"openDoor": 1/);
});
