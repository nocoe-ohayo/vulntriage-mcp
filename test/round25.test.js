// annotations + 28 个工具全走一遍本地 MCP。
// 以前核心函数都有测，但有几个工具从没经 tools/call 进来过。
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";

const R = { title: "ContactsProvider exported, any app reads contacts",
  summary: "query returns names and phone numbers",
  component: "com.example.ContactsProvider", impact: "high",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, reportedAt: "2026-12-20" };
const R2 = { title: "silent install ExternalApiService no signature check",
  component: "com.example.ExternalApiService", impact: "critical",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, privilegeEscalation: true,
  reportedAt: "2026-12-21" };
const BATCH = [R, R2];

function mcp(lines) {
  const input = lines.map(x => JSON.stringify(x)).join("\n") + "\n";
  const res = spawnSync(process.execPath, ["src/mcp-local.js"],
    { input, encoding: "utf8", timeout: 15000 });
  assert.equal(res.status, 0, res.stderr);
  return res.stdout.trim().split("\n").map(l => JSON.parse(l));
}

test("tools/list: 28 tools, annotations on every one", () => {
  const [reply] = mcp([{ jsonrpc: "2.0", id: 1, method: "tools/list" }]);
  const tools = reply.result.tools;
  assert.equal(tools.length, 28);
  for (const t of tools) {
    assert.ok(t.annotations, `${t.name} has no annotations`);
    assert.equal(t.annotations.destructiveHint, false, t.name);
    if (t.name === "generate_jira_issue") {
      // Forge 版 create=true 真建 Jira 单，不能标只读
      assert.deepEqual(t.annotations, { readOnlyHint: false,
        destructiveHint: false, idempotentHint: false,
        openWorldHint: true });
    } else {
      assert.deepEqual(t.annotations, { readOnlyHint: true,
        destructiveHint: false, idempotentHint: true,
        openWorldHint: false }, t.name);
    }
  }
  assert.equal(tools.filter(t => t.annotations.readOnlyHint).length, 27);
});

const CALLS = {
  score_vuln: R,
  classify_component: { component: R.component },
  suggest_remediation: R,
  generate_jira_issue: R,
  triage_batch: { reports: BATCH },
  export_cvss: R,
  map_cwe: R,
  find_duplicates: { reports: BATCH },
  compare_batches: { before: [R], after: BATCH },
  import_sarif: { sarif: { version: "2.1.0", runs: [{
    tool: { driver: { name: "scanner" } }, results: [] }] } },
  export_sarif: { reports: BATCH },
  import_csv: { csv: "title,component\nleak,com.example.ContactsProvider\n" },
  export_jira_csv: { reports: BATCH },
  route_owners: { reports: BATCH, owners: { default: "alice" } },
  plan_fix_sprint: { reports: BATCH, capacity: 8 },
  export_report: { reports: BATCH },
  exception_register: { reports: BATCH, exceptions: [],
    asOf: "2026-12-23" },
  trend_report: { snapshots: [
    { label: "w1", asOf: "2026-12-16", reports: [R] },
    { label: "w2", asOf: "2026-12-23", reports: BATCH }] },
  triage_quality: { reports: BATCH },
  sla_forecast: { reports: BATCH, asOf: "2026-12-23" },
  component_risk: { reports: BATCH },
  exposure_summary: { reports: BATCH },
  notification_payloads: { reports: BATCH },
  jira_update_diff: { reports: BATCH, existing: [] },
  duplicate_merge_plan: { reports: BATCH },
  redaction_check: { reports: BATCH },
  sibling_patterns: { reports: BATCH },
  jira_bulk_preview: { reports: BATCH },
};

test("tools/call: all 28 answer through local MCP, none error", () => {
  const names = Object.keys(CALLS);
  assert.equal(names.length, 28);
  const replies = mcp(names.map((name, i) => ({ jsonrpc: "2.0",
    id: i + 1, method: "tools/call",
    params: { name, arguments: CALLS[name] } })));
  assert.equal(replies.length, 28);
  replies.forEach((reply, i) => {
    assert.ok(!reply.result.isError,
      `${names[i]}: ${reply.result.content?.[0]?.text}`);
    assert.ok(reply.result.content[0].text.length > 2, names[i]);
  });
});
