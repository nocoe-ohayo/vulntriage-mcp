// 3.25: jira-bulk-preview 干跑 + MCP structuredContent/outputSchema。
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { jiraBulkPreview } from "../src/lib/triage.js";
import { jiraBulkPreviewAction } from "../src/handlers.js";

const GOOD = { title: "exported ContactsProvider leaks contacts",
  summary: "any app can read the contacts db. repro: adb shell " +
    "content query, poc attached, observed a full dump of names",
  component: "com.x.ContactsProvider", impact: "high",
  exploitability: "functional", exported: true, permissionGuard: false,
  reportedAt: "2026-12-20" };
const DUP = { title: "unguarded exported provider leaks contacts db",
  summary: "contacts provider exported with no permission, any app " +
    "reads contacts", component: "com.x.ContactsProvider",
  impact: "high", exploitability: "functional", exported: true,
  permissionGuard: false };
const SECRET = { title: "logcat token leak",
  summary: "bearer abcdefghijklmnopqrstuvwxyz0123456789 in logcat",
  component: "com.x.Logger", impact: "medium", exploitability: "poc" };
const THIN = { title: "bug", summary: "", component: "" };

test("bulk preview: dup + secret + already-in-jira held, good one creates", () => {
  const r = jiraBulkPreview({ reports: [GOOD, DUP, SECRET, THIN],
    projectKey: "sec", existing: [{ jiraKey: "SEC-1", title: "bug" }],
    asOf: "2026-12-26" });
  assert.equal(r.projectKey, "SEC");
  assert.deepEqual(r.summary, { reports: 4, uniqueReports: 3,
    wouldCreate: 1, held: 3, failed: 0, dropped: 0 });
  assert.equal(r.wouldCreate[0].index, 0);
  assert.equal(r.wouldCreate[0].clusterSize, 2);
  assert.match(r.wouldCreate[0].summary, /^\[High\]/);
  const held = Object.fromEntries(r.held.map(h => [h.index, h.reasons.join(" ")]));
  assert.match(held[1], /duplicate of report #0/);
  assert.match(held[2], /live secret/);
  assert.match(held[3], /already in Jira \(exact title/);
  // 密钥本体不能出现在预览里
  assert.ok(!JSON.stringify(r).includes("abcdefghijklmnopqrstuvwxyz0123456789"));
});

test("bulk preview: minQuality holds thin reports, default holds none", () => {
  const held = jiraBulkPreview({ reports: [THIN], minQuality: 50 });
  assert.equal(held.summary.wouldCreate, 0);
  assert.match(held.held[0].reasons.join(" "), /quality \d+ below minQuality 50/);
  const free = jiraBulkPreview({ reports: [THIN] });
  assert.equal(free.summary.wouldCreate, 1);
  assert.match(free.wouldCreate[0].warnings.join(" "), /thin report/);
  assert.match(free.warnings.join(" "), /no projectKey/);
});

test("bulk preview: bad inputs throw, handler guards", async () => {
  assert.throws(() => jiraBulkPreview({}), /missing required field: reports/);
  assert.throws(() => jiraBulkPreview({ reports: [], projectKey: "1bad!" }),
    /invalid projectKey/);
  assert.throws(() => jiraBulkPreview({ reports: [], minQuality: 101 }),
    /invalid minQuality/);
  assert.throws(() => jiraBulkPreview({ reports: [], existing: {} }),
    /existing must be an array/);
  const ok = await jiraBulkPreviewAction(
    { reports: JSON.stringify([GOOD]), existing: "[]" });
  assert.equal(ok.summary.wouldCreate, 1);
  const bad = await jiraBulkPreviewAction({ reports: "{nope" });
  assert.match(bad.error, /invalid JSON in reports/);
});

function mcp(lines) {
  const input = lines.map(x => JSON.stringify(x)).join("\n") + "\n";
  const res = spawnSync(process.execPath, ["src/mcp-local.js"],
    { input, encoding: "utf8", timeout: 15000 });
  assert.equal(res.status, 0, res.stderr);
  return res.stdout.trim().split("\n").map(l => JSON.parse(l));
}

test("mcp: 28 tools, outputSchema + title, structuredContent mirrors text", () => {
  const [list, call] = mcp([
    { jsonrpc: "2.0", id: 1, method: "tools/list" },
    { jsonrpc: "2.0", id: 2, method: "tools/call",
      params: { name: "jira_bulk_preview",
        arguments: { reports: [GOOD, DUP], projectKey: "SEC" } } }]);
  const tools = list.result.tools;
  assert.equal(tools.length, 28);
  for (const t of tools) {
    assert.equal(t.outputSchema.type, "object", t.name);
    assert.ok(t.title, t.name);
  }
  const bulk = tools.find(t => t.name === "jira_bulk_preview");
  assert.equal(bulk.annotations.readOnlyHint, true);
  assert.ok(!call.result.isError);
  assert.equal(call.result.structuredContent.summary.wouldCreate, 1);
  assert.deepEqual(call.result.structuredContent,
    JSON.parse(call.result.content[0].text));
});

test("cli: --bulk-preview md on the example inbox", () => {
  const res = spawnSync(process.execPath,
    ["src/cli.js", "batch", "--example", "--bulk-preview",
     "--project-key", "SEC", "--format", "md"],
    { encoding: "utf8", timeout: 15000 });
  assert.equal(res.status, 0, res.stderr);
  assert.match(res.stdout, /# jira bulk preview: would create \d+, held \d+ of 5/);
  assert.match(res.stdout, /## would create/);
});
