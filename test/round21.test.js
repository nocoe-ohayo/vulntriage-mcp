// Jira 批量更新 diff：只出 diff，匹配只认全等，不在批里不等于修了
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { jiraUpdateDiff, generateJiraIssue, scoreVuln }
  from "../src/lib/triage.js";
import { jiraUpdateDiffAction } from "../src/handlers.js";

const SILENT = { id: "SEC-1",
  title: "silent install ExternalApiService no signature check",
  component: "com.example.market.ExternalApiService", impact: "critical",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, privilegeEscalation: true,
  reportedAt: "2026-12-18" };
const CONTACTS = { title: "ContactsProvider exported, contacts readable",
  component: "com.example.contacts.ContactsProvider", impact: "high",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, reportedAt: "2026-12-19" };
const OWNERS = { "installer-ota": "alice", default: "bob" };

test("diff: create vs update vs not-in-batch, changes named", () => {
  const r = jiraUpdateDiff({ reports: [SILENT, CONTACTS], owners: OWNERS,
    existing: [
      { jiraKey: "SEC-1", title: SILENT.title, priority: "High",
        labels: ["android-security", "stale-label"], status: "Open",
        assignee: "carol" },
      { jiraKey: "SEC-9", title: "old bluetooth thing",
        priority: "Low", status: "Open" }] });
  assert.equal(r.summary.create, 1);
  assert.equal(r.summary.update, 1);
  assert.equal(r.summary.notInBatch, 1);
  assert.equal(r.create[0].proposed.assignee, "bob");
  const up = r.update[0];
  assert.equal(up.jiraKey, "SEC-1");
  assert.equal(up.matchedBy, "id");
  const byField = Object.fromEntries(up.changes.map(c => [c.field, c]));
  assert.equal(byField.priority.from, "High");
  assert.equal(byField.priority.to, "Highest");
  assert.ok(byField.labels.add.includes("cvss-9.3"));
  assert.deepEqual(byField.labels.remove, ["stale-label"]);
  assert.equal(byField.assignee.to, "alice");
  assert.match(r.note, /nothing is created or updated/);
  assert.match(r.note, /not proof of a fix/);
});

test("diff: exact generated summary matches, fuzzy title does not", () => {
  const draft = generateJiraIssue(CONTACTS);
  const hit = jiraUpdateDiff({ reports: [CONTACTS], existing: [
    { jiraKey: "SEC-2", summary: draft.summary, priority: draft.priority,
      labels: draft.labels, status: "Open" }] });
  assert.equal(hit.summary.unchanged, 1);
  assert.equal(hit.unchanged[0].matchedBy, "exact-title");
  const miss = jiraUpdateDiff({ reports: [CONTACTS], existing: [
    { jiraKey: "SEC-3", title: "contacts provider leak maybe",
      priority: "High", status: "Open" }] });
  assert.equal(miss.summary.create, 1);
  assert.equal(miss.summary.notInBatch, 1);
});

test("diff: closed but still reported = reopen, dup existing flagged", () => {
  const r = jiraUpdateDiff({ reports: [CONTACTS], existing: [
    { jiraKey: "SEC-2", title: CONTACTS.title, priority: "High",
      labels: generateJiraIssue(CONTACTS).labels, status: "Resolved" },
    { jiraKey: "SEC-4", title: CONTACTS.title, priority: "High",
      status: "Open" }] });
  assert.equal(r.summary.reopen, 1);
  assert.ok(r.update[0].changes.some(c => c.field === "status"));
  assert.equal(r.summary.duplicateExisting, 1);
  assert.match(r.duplicateExisting[0].suggestion, /do not auto-close/);
});

test("diff: duplicates in batch create once, bad existing isolated", () => {
  const r = jiraUpdateDiff({ reports: [CONTACTS, { ...CONTACTS }],
    existing: [null, { jiraKey: "SEC-9", title: "unrelated" }] });
  assert.equal(r.summary.uniqueReports, 1);
  assert.equal(r.summary.create, 1);
  assert.equal(r.create[0].duplicateIndices.length, 1);
  assert.equal(r.errors.length, 1);
  assert.throws(() => jiraUpdateDiff({ reports: [] }), /existing/);
  assert.throws(() => jiraUpdateDiff({ existing: [] }), /reports/);
  const s = scoreVuln(SILENT);
  assert.equal(s.score, 96);
  assert.equal(s.severity, "Critical");
  assert.equal(s.cvss.baseScore, 9.3);
  assert.equal(s.cvss40.baseScore, 9.4);
});

test("handler + manifest: jira-update-diff wired", async () => {
  assert.match((await jiraUpdateDiffAction({ reports: "[]" })).error,
    /existing/);
  const ok = await jiraUpdateDiffAction({
    reports: JSON.stringify([SILENT]),
    existing: JSON.stringify([{ jiraKey: "SEC-1", priority: "Low" }]),
    owners: JSON.stringify(OWNERS) });
  assert.equal(ok.summary.update, 1);
  const yml = readFileSync(new URL("../manifest.yml", import.meta.url), "utf8");
  assert.ok(yml.includes("- jira-update-diff"));
  assert.ok(yml.includes("handler: index.jiraUpdateDiffAction"));
  const block = yml.split("- key: jira-update-diff")[1]
    .split("\n  function:")[0];
  const inputs = block.split("inputs:")[1]
    .split("\n").filter(l => /^ {8}\w+:/.test(l));
  assert.ok(inputs.length <= 10, `${inputs.length} inputs`);
  for (const l of inputs) assert.ok(l.includes("description:"), l);
});

test("cli + local MCP: --jira-diff with owners, conflicts rejected", () => {
  const dir = mkdtempSync(join(tmpdir(), "vt-"));
  const file = join(dir, "reports.json");
  const existingFile = join(dir, "existing.json");
  const ownersFile = join(dir, "owners.json");
  writeFileSync(file, JSON.stringify([SILENT, CONTACTS]));
  writeFileSync(existingFile, JSON.stringify([
    { jiraKey: "SEC-1", priority: "High", status: "Open" }]));
  writeFileSync(ownersFile, JSON.stringify(OWNERS));
  const run = (args) => spawnSync(process.execPath,
    ["src/cli.js", ...args], { encoding: "utf8", timeout: 10000 });
  const ok = run(["batch", file, "--jira-diff", existingFile,
    "--owners", ownersFile, "--as-of", "2026-12-23"]);
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout).summary.update, 1);
  const md = run(["batch", file, "--jira-diff", existingFile,
    "--format", "md"]);
  assert.match(md.stdout, /# jira update diff: 1 to create, 1 to update/);
  assert.equal(run(["batch", file, "--jira-diff", existingFile,
    "--notify"]).status, 2);
  const input = [
    { jsonrpc: "2.0", id: 1, method: "tools/list" },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: {
      name: "jira_update_diff",
      arguments: { reports: [SILENT], existing: [] } } },
  ].map(x => JSON.stringify(x)).join("\n") + "\n";
  const res = spawnSync(process.execPath, ["src/mcp-local.js"],
    { input, encoding: "utf8", timeout: 10000 });
  const replies = res.stdout.trim().split("\n").map(l => JSON.parse(l));
  assert.equal(replies[0].result.tools.length, 25);
  assert.match(replies[1].result.content[0].text, /"create": 1/);
});
