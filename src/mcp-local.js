#!/usr/bin/env node
// 本地 stdio 版 MCP，没有 Atlassian 站点也能试。
// 工具列表跟 manifest 里那 7 个保持一致，加工具记得两边都加。
import readline from "node:readline";
import { scoreVuln, classifyComponent, suggestRemediation, generateJiraIssue, triageBatch, exportCvss, findDuplicates } from "./lib/triage.js";
const TOOLS = {
  score_vuln: { fn: scoreVuln, description: "Score an Android vuln 0-100 with severity/SLA/rationale" },
  classify_component: { fn: classifyComponent, description: "Classify Android component attack surface" },
  suggest_remediation: { fn: suggestRemediation, description: "Remediation + verification steps" },
  generate_jira_issue: { fn: generateJiraIssue, description: "Draft a Jira Bug from a vuln report" },
  triage_batch: { fn: triageBatch, description: "Score and rank a batch of reports, flagging likely duplicates" },
  export_cvss: { fn: exportCvss, description: "Export CVSS 3.1 vector + base score (derive from triage fields or score a supplied vector)" },
  find_duplicates: { fn: findDuplicates, description: "Find duplicate reports by explainable token similarity" },
};
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  let msg; try { msg = JSON.parse(line); } catch { return; }
  const reply = (result) => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id ?? null, result }) + "\n");
  if (msg.method === "initialize") return reply({ protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "vulntriage-mcp", version: "1.1.0" } });
  if (msg.method === "tools/list") return reply({ tools: Object.entries(TOOLS).map(([name, t]) => ({ name, description: t.description, inputSchema: { type: "object" } })) });
  if (msg.method === "tools/call") {
    const t = TOOLS[msg.params?.name];
    if (!t) return reply({ isError: true, content: [{ type: "text", text: "unknown tool" }] });
    try {
      return reply({ content: [{ type: "text", text: JSON.stringify(t.fn(msg.params.arguments || {}), null, 2) }] });
    } catch (e) {
      return reply({ isError: true, content: [{ type: "text", text: String(e.message || e) }] });
    }
  }
  if (msg.id !== undefined) reply({});
});
