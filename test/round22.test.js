// duplicate-merge-plan: 留哪张、补哪些字段、冲突列出来
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { duplicateMergePlan, scoreVuln } from "../src/lib/triage.js";
import { duplicateMergePlanAction } from "../src/handlers.js";

const SILENT = { id: "SEC-1",
  title: "silent install ExternalApiService no signature check",
  component: "com.example.market.ExternalApiService", impact: "critical",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, privilegeEscalation: true,
  reportedAt: "2026-12-20" };
const SILENT_DUP = { title: "silent install ExternalApiService no signature check again",
  component: "com.example.market.ExternalApiService", impact: "high",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, persistent: true, affectedVersions: 4,
  reportedAt: "2026-12-18" };
const OTHER = { title: "bluetooth pairing crash in gatt service",
  component: "com.example.BluetoothGattService", impact: "low" };

test("merge plan: canonical kept, fields filled, conflict listed", () => {
  const r = duplicateMergePlan({ reports: [SILENT, SILENT_DUP, OTHER] });
  assert.equal(r.summary.clusters, 1);
  assert.equal(r.summary.singletons, 1);
  assert.equal(r.summary.reportsToClose, 1);
  const p = r.plans[0];
  assert.equal(p.canonical.index, 0);
  assert.equal(p.canonical.key, "SEC-1");
  // 代表没写的 persistent/affectedVersions 从重复那份补
  assert.equal(p.merged.persistent, true);
  assert.equal(p.merged.affectedVersions, 4);
  assert.ok(p.filledFrom.some(f => f.field === "persistent" && f.fromIndex === 1));
  // reportedAt 取最早那份，不是代表那份
  assert.equal(p.merged.reportedAt, "2026-12-18");
  // impact 两边打架：列冲突，保留代表的，不替人拍板
  const c = p.conflicts.find(x => x.field === "impact");
  assert.ok(c);
  assert.equal(c.kept, "critical");
  assert.deepEqual(c.values.map(v => v.value).sort(), ["critical", "high"]);
  // 标题改写、日期不同都不算冲突
  assert.ok(!p.conflicts.some(x => x.field === "title"));
  assert.ok(!p.conflicts.some(x => x.field === "reportedAt"));
  // 合并后重打分，补了 persistent+版本范围，分只涨不跌
  assert.ok(p.mergedScore >= p.canonical.score);
  assert.equal(p.scoreDelta, p.mergedScore - p.canonical.score);
  assert.equal(p.closeDrafts.length, 1);
  assert.equal(p.closeDrafts[0].index, 1);
  assert.match(p.closeDrafts[0].text, /Duplicate of SEC-1/);
  assert.match(r.note, /nothing is closed/);
});

test("merge plan: no duplicates is an empty plan, not an error", () => {
  const r = duplicateMergePlan({ reports: [SILENT, OTHER] });
  assert.equal(r.summary.clusters, 0);
  assert.equal(r.summary.singletons, 2);
  assert.deepEqual(r.plans, []);
  assert.throws(() => duplicateMergePlan({}), /missing required field: reports/);
});

test("merge plan: flags in the duplicate fill booleans too", () => {
  const dup = { title: SILENT.title + " (dup)",
    component: SILENT.component, impact: "critical",
    flags: "exported,unguarded,no-ui,privesc,persistent" };
  const base = { ...SILENT };
  delete base.privilegeEscalation;
  const r = duplicateMergePlan({ reports: [base, dup] });
  assert.equal(r.summary.clusters, 1);
  assert.equal(r.plans[0].merged.persistent, true);
});

test("merge plan: handler takes JSON-string reports, bad JSON errors", async () => {
  const ok = await duplicateMergePlanAction(
    { reports: JSON.stringify([SILENT, SILENT_DUP]) });
  assert.equal(ok.summary.clusters, 1);
  assert.match((await duplicateMergePlanAction({})).error,
    /missing required field: reports/);
  assert.match((await duplicateMergePlanAction({ reports: "[oops" })).error,
    /invalid JSON in reports/);
});

test("merge plan: manifest action wired, inputs within limit", () => {
  const manifest = readFileSync(new URL("../manifest.yml", import.meta.url), "utf8");
  assert.ok(manifest.includes("- duplicate-merge-plan"));
  assert.ok(manifest.includes("handler: index.duplicateMergePlanAction"));
  const block = manifest.split(/    - key: /)
    .find(b => b.startsWith("duplicate-merge-plan\n"));
  assert.ok(block);
  const inputs = block.split("inputs:")[1]
    .split("\n").filter(l => /^        \w+:/.test(l));
  assert.ok(inputs.length >= 1 && inputs.length <= 10);
  for (const l of inputs) assert.ok(l.includes("description:"), l);
});

test("merge plan: cli --merge-plan json and md", () => {
  const dir = mkdtempSync(join(tmpdir(), "vt-merge-"));
  const file = join(dir, "reports.json");
  writeFileSync(file, JSON.stringify([SILENT, SILENT_DUP, OTHER]));
  const json = spawnSync(process.execPath,
    ["src/cli.js", "batch", file, "--merge-plan"], { encoding: "utf8" });
  assert.equal(json.status, 0, json.stderr);
  assert.equal(JSON.parse(json.stdout).summary.reportsToClose, 1);
  const md = spawnSync(process.execPath,
    ["src/cli.js", "batch", file, "--merge-plan", "--format", "md"],
    { encoding: "utf8" });
  assert.equal(md.status, 0, md.stderr);
  assert.match(md.stdout, /duplicate merge plan: 1 cluster/);
  assert.match(md.stdout, /conflict impact/);
  assert.match(md.stdout, /Duplicate of SEC-1/);
  // 跟别的模式一起给要报错，别静默选一个
  const both = spawnSync(process.execPath,
    ["src/cli.js", "batch", file, "--merge-plan", "--quality"],
    { encoding: "utf8" });
  assert.equal(both.status, 2);
});

test("regression: silent install still Critical 96, CVSS 9.3/9.4", () => {
  const s = scoreVuln({ title: "静默安装 ExternalApiService 没验签",
    summary: "第三方 app 直接 startService 就能装包，没弹窗没确认。",
    component: "com.example.market.ExternalApiService",
    impact: "critical", exploitability: "functional", exported: true,
    permissionGuard: false, requiresUserInteraction: false,
    privilegeEscalation: true });
  assert.equal(s.score, 96);
  assert.equal(s.severity, "Critical");
  assert.equal(s.cvss.baseScore, 9.3);
  assert.equal(s.cvss40.baseScore, 9.4);
});
