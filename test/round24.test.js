// sibling-patterns: 不同洞、同根因形状，扎堆就审计兄弟组件
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { siblingPatterns, scoreVuln } from "../src/lib/triage.js";
import { siblingPatternsAction } from "../src/handlers.js";

const CONTACTS = { title: "ContactsProvider exported, any app reads contacts without permission",
  summary: "query returns names and phone numbers",
  component: "com.example.ContactsProvider", impact: "high",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false };
const CALENDAR = { title: "CalendarProvider exported, events leak to third parties",
  summary: "calendar entries including meeting titles exposed via content uri",
  component: "com.example.CalendarProvider", impact: "medium",
  exploitability: "poc", exported: true, permissionGuard: false,
  requiresUserInteraction: false };
const SILENT = { title: "silent install ExternalApiService no signature check",
  component: "com.example.ExternalApiService", impact: "critical",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, privilegeEscalation: true };

test("siblings: same class + top CWE groups, lone Critical stays out", () => {
  const r = siblingPatterns({ reports: [CONTACTS, CALENDAR, SILENT] });
  assert.equal(r.summary.uniqueReports, 3);
  assert.equal(r.summary.groups, 1);
  const p = r.patterns[0];
  assert.equal(p.componentClass, "content-provider");
  assert.equal(p.cwe.id, "CWE-926");
  assert.equal(p.size, 2);
  assert.equal(p.distinctComponents, 2);
  assert.equal(p.maxScore, 78);
  assert.ok(p.sharedConcepts.some(c => c.concept === "exported"));
  assert.match(p.auditHint, /audit other content-provider/);
  assert.match(r.note, /not the same bug/);
});

test("siblings: duplicates collapse before grouping", () => {
  const dup = { ...CONTACTS, title: CONTACTS.title + " (again)" };
  const r = siblingPatterns({ reports: [CONTACTS, dup, CALENDAR] });
  assert.equal(r.summary.uniqueReports, 2);
  assert.equal(r.patterns[0].size, 2);
  const rep = r.patterns[0].members.find(m => m.duplicateIndices.length);
  assert.ok(rep, "representative carries its duplicate");
});

test("siblings: minGroupSize floor and validation", () => {
  const r = siblingPatterns({ reports: [CONTACTS, CALENDAR],
    minGroupSize: 3 });
  assert.equal(r.summary.groups, 0);
  assert.throws(() => siblingPatterns({ reports: [], minGroupSize: 1 }),
    /invalid minGroupSize/);
  assert.throws(() => siblingPatterns({}), /missing required field: reports/);
});

test("siblings: no CWE candidate counted, not grouped", () => {
  const vague = { title: "odd behaviour sometimes",
    component: "com.example.Foo", impact: "low" };
  const r = siblingPatterns({ reports: [CONTACTS, CALENDAR, vague] });
  assert.equal(r.summary.noCweCandidate, 1);
  assert.ok(r.warnings.some(w => /no CWE candidate/.test(w)));
  assert.equal(r.summary.groups, 1);
});

test("siblings: handler JSON string + manifest wiring", async () => {
  const ok = await siblingPatternsAction(
    { reports: JSON.stringify([CONTACTS, CALENDAR]) });
  assert.equal(ok.summary.groups, 1);
  assert.match((await siblingPatternsAction({})).error,
    /missing required field: reports/);
  const manifest = readFileSync(new URL("../manifest.yml", import.meta.url), "utf8");
  assert.ok(manifest.includes("- sibling-patterns"));
  assert.ok(manifest.includes("handler: index.siblingPatternsAction"));
  const block = manifest.split(/    - key: /)
    .find(b => b.startsWith("sibling-patterns\n"));
  const inputs = block.split("inputs:")[1]
    .split("\n").filter(l => /^        \w+:/.test(l));
  assert.ok(inputs.length >= 1 && inputs.length <= 10);
  for (const l of inputs) assert.ok(l.includes("description:"), l);
});

test("siblings: cli --siblings md, --min-group, mode conflict", () => {
  const dir = mkdtempSync(join(tmpdir(), "vt-sibling-"));
  const file = join(dir, "reports.json");
  writeFileSync(file, JSON.stringify([CONTACTS, CALENDAR, SILENT]));
  const md = spawnSync(process.execPath,
    ["src/cli.js", "batch", file, "--siblings", "--format", "md"],
    { encoding: "utf8" });
  assert.equal(md.status, 0, md.stderr);
  assert.match(md.stdout, /sibling patterns: 1 group/);
  assert.match(md.stdout, /CWE-926/);
  const floor = spawnSync(process.execPath,
    ["src/cli.js", "batch", file, "--siblings", "--min-group", "3",
     "--format", "md"], { encoding: "utf8" });
  assert.equal(floor.status, 0, floor.stderr);
  assert.match(floor.stdout, /0 group/);
  const both = spawnSync(process.execPath,
    ["src/cli.js", "batch", file, "--siblings", "--exposure"],
    { encoding: "utf8" });
  assert.equal(both.status, 2);
  const orphan = spawnSync(process.execPath,
    ["src/cli.js", "batch", file, "--min-group", "3"],
    { encoding: "utf8" });
  assert.equal(orphan.status, 2);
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
