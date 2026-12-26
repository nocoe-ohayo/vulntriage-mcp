// 风险接受登记：签了字的单、快到期的、过期回队列的
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { exceptionRegister } from "../src/lib/triage.js";
import { exceptionRegisterAction } from "../src/handlers.js";

const REPORTS = [
  { id: "R-1", jiraKey: "SEC-1", title: "silent install ExternalApiService no signature check",
    component: "com.example.InstallService", impact: "critical",
    exploitability: "functional", exported: true, permissionGuard: false,
    requiresUserInteraction: false, privilegeEscalation: true,
    reportedAt: "2026-12-01" },
  { id: "R-2", title: "ContactsProvider exported no permission, contacts readable",
    component: "com.example.ContactsProvider", impact: "high",
    exploitability: "functional", exported: true, permissionGuard: false,
    requiresUserInteraction: false, reportedAt: "2026-12-20" },
  { title: "unguarded exported provider leaks contacts db",
    component: "com.example.ContactsProvider", impact: "high",
    exploitability: "poc", exported: true, permissionGuard: false },
  { id: "R-4", title: "logcat has bearer token in plaintext", impact: "low" },
];
const EXCEPTIONS = [
  { id: "EX-1", jiraKey: "SEC-1", approvedBy: "alice", reason: "vendor fix in january ota",
    acceptedAt: "2026-12-05", expiresAt: "2027-03-01" },
  { reportId: "R-2", approvedBy: "bob", reason: "provider rewrite already scheduled",
    expiresAt: "2027-01-10" },
  { title: "logcat has bearer token in plaintext", approvedBy: "carol",
    reason: "debug build only, we thought", expiresAt: "2026-12-01" },
];

test("register: active covers, expiring-soon warns, expired resurfaces", () => {
  const r = exceptionRegister({ reports: REPORTS, exceptions: EXCEPTIONS,
    asOf: "2026-12-23" });
  assert.equal(r.summary.uniqueReports, 3); // 通讯录重复，只算一个洞
  assert.equal(r.summary.active, 1);
  assert.equal(r.summary.expiringSoon, 1); // 1-10 到期，warnDays 默认 30
  assert.equal(r.summary.expired, 1);
  assert.equal(r.summary.covered, 2);
  assert.equal(r.summary.resurfaced, 1);
  assert.equal(r.resurfaced[0].index, 3);
  assert.deepEqual(r.resurfaced[0].expiredExceptions, [2]);
  assert.equal(r.uncovered.length, 1);
  // reminders 过期的排前面，点名批的人
  assert.equal(r.reminders[0].status, "expired");
  assert.equal(r.reminders[0].approvedBy, "carol");
  assert.ok(r.reminders[0].daysLeft < 0);
  assert.match(r.reminders[0].action, /back in the queue/);
  assert.equal(r.byApprover.alice.active, 1);
  assert.equal(r.byApprover.bob.expiringSoon, 1);
  // 登记自己的 id 不拿来匹配，echo 回来而已
  assert.equal(r.entries.find(e => e.index === 0).id, "EX-1");
});

test("register: warnDays moves the expiring line, expiry day still covered", () => {
  const tight = exceptionRegister({ reports: REPORTS, exceptions: EXCEPTIONS,
    asOf: "2026-12-23", warnDays: 7 });
  assert.equal(tight.summary.expiringSoon, 0);
  assert.equal(tight.summary.active, 2);
  const onDay = exceptionRegister({ reports: REPORTS, asOf: "2027-01-10",
    exceptions: [EXCEPTIONS[1]] });
  assert.equal(onDay.entries[0].status, "expiring-soon");
  assert.equal(onDay.entries[0].daysLeft, 0);
  assert.equal(onDay.summary.covered, 1);
  assert.throws(() => exceptionRegister({ reports: REPORTS,
    exceptions: EXCEPTIONS, asOf: "2026-12-23", warnDays: 999 }), /warnDays/);
});

test("register: asOf required, no clock reading, bad entries isolated", () => {
  assert.throws(() => exceptionRegister({ reports: REPORTS,
    exceptions: EXCEPTIONS }), /asOf/);
  assert.throws(() => exceptionRegister({ reports: REPORTS,
    asOf: "2026-12-23" }), /exceptions/);
  const r = exceptionRegister({ reports: REPORTS, asOf: "2026-12-23",
    exceptions: [...EXCEPTIONS,
      { reportId: "R-4", reason: "no approver", expiresAt: "2027-06-01" },
      { reportId: "R-4", approvedBy: "dave", reason: "no expiry" },
      { approvedBy: "dave", reason: "matches nothing named",
        expiresAt: "2027-06-01" },
      { reportId: "R-99", approvedBy: "dave", reason: "stale entry",
        expiresAt: "2027-06-01" }] });
  assert.equal(r.summary.invalid, 3);
  assert.equal(r.errors.length, 3);
  assert.ok(r.warnings.some(w => w.includes("R-99")));
  // 坏条目不拖垮整批，好的照常对账
  assert.equal(r.summary.covered, 2);
});

test("register: duplicate live coverage warns, exact title only", () => {
  const r = exceptionRegister({ reports: REPORTS, asOf: "2026-12-23",
    exceptions: [EXCEPTIONS[0],
      { title: "Silent install ExternalApiService no signature check",
        approvedBy: "erin", reason: "second signature, same bug",
        expiresAt: "2027-02-01" },
      { title: "silent install", approvedBy: "erin",
        reason: "fuzzy title must not match", expiresAt: "2027-02-01" }] });
  assert.ok(r.warnings.some(w => w.includes("covered by 2 live exceptions")));
  assert.ok(r.warnings.some(w => w.includes("matches no report")));
  assert.equal(r.summary.covered, 1);
});

test("handler: JSON strings parsed, missing fields named", async () => {
  assert.match((await exceptionRegisterAction({ reports: "[]" })).error,
    /exceptions/);
  const ok = await exceptionRegisterAction({
    reports: JSON.stringify(REPORTS),
    exceptions: JSON.stringify(EXCEPTIONS), asOf: "2026-12-23" });
  assert.equal(ok.summary.covered, 2);
  const noDate = await exceptionRegisterAction({ reports: REPORTS,
    exceptions: EXCEPTIONS });
  assert.match(noDate.error, /asOf/);
});

test("manifest: exception-register wired, inputs <=10 with descriptions", () => {
  const yml = readFileSync(new URL("../manifest.yml", import.meta.url), "utf8");
  assert.ok(yml.includes("- exception-register"));
  assert.ok(yml.includes("handler: index.exceptionRegisterAction"));
  const block = yml.split("- key: exception-register")[1]
    .split("\n  function:")[0];
  const inputs = block.split("inputs:")[1]
    .split("\n").filter(l => /^ {8}\w+:/.test(l));
  assert.ok(inputs.length <= 10, `${inputs.length} inputs`);
  for (const l of inputs) assert.ok(l.includes("description:"), l);
});

test("cli: --exceptions json/md, needs --as-of", () => {
  const dir = mkdtempSync(join(tmpdir(), "vt-"));
  const reportsFile = join(dir, "reports.json");
  const exFile = join(dir, "exceptions.json");
  writeFileSync(reportsFile, JSON.stringify(REPORTS));
  writeFileSync(exFile, JSON.stringify({ exceptions: EXCEPTIONS }));
  const run = (args) => spawnSync(process.execPath,
    ["src/cli.js", ...args], { encoding: "utf8", timeout: 10000 });
  const ok = run(["batch", reportsFile, "--exceptions", exFile,
    "--as-of", "2026-12-23"]);
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout).summary.resurfaced, 1);
  const md = run(["batch", reportsFile, "--exceptions", exFile,
    "--as-of", "2026-12-23", "--format", "md"]);
  assert.equal(md.status, 0, md.stderr);
  assert.match(md.stdout, /# risk acceptance:/);
  assert.match(md.stdout, /back in queue/);
  const noDate = run(["batch", reportsFile, "--exceptions", exFile]);
  assert.equal(noDate.status, 2);
  assert.match(noDate.stderr, /--as-of/);
});

test("local MCP: exception_register listed and callable", () => {
  const input = [
    { jsonrpc: "2.0", id: 1, method: "tools/list" },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: {
      name: "exception_register",
      arguments: { reports: REPORTS, exceptions: EXCEPTIONS,
        asOf: "2026-12-23" } } },
  ].map(x => JSON.stringify(x)).join("\n") + "\n";
  const res = spawnSync(process.execPath, ["src/mcp-local.js"],
    { input, encoding: "utf8", timeout: 10000 });
  assert.equal(res.status, 0, res.stderr);
  const replies = res.stdout.trim().split("\n").map(l => JSON.parse(l));
  const names = replies[0].result.tools.map(t => t.name);
  assert.equal(names.length, 28);
  assert.ok(names.includes("exception_register"));
  assert.match(replies[1].result.content[0].text, /"resurfaced": 1/);
});
