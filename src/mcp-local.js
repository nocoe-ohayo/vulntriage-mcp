#!/usr/bin/env node
// 本地 stdio 版 MCP，没有 Atlassian 站点也能试。
// 工具列表跟 manifest 里那 7 个保持一致，加工具记得两边都加。
import readline from "node:readline";
import { scoreVuln, classifyComponent, suggestRemediation, generateJiraIssue, triageBatch, exportCvss, findDuplicates } from "./lib/triage.js";

// inputSchema 以前是空 object，客户端根本不知道该传什么。
// 字段跟 manifest 的 inputs 对齐，枚举写进 schema 让客户端先拦一层。
const str = (description) => ({ type: "string", description });
const bool = (description) => ({ type: "boolean", description });
const reportProps = {
  title: str("Report title"),
  summary: str("Report summary"),
  component: str("Android component name"),
  componentType: str("Component type"),
  impact: { type: "string", enum: ["none", "low", "medium", "high", "critical"] },
  exploitability: { type: "string", enum: ["theoretical", "poc", "functional", "weaponized"] },
  exported: bool("Component is exported"),
  permissionGuard: bool("Export guarded by a permission"),
  requiresUserInteraction: bool("Exploit needs user interaction"),
  privilegeEscalation: bool("Leads to privilege escalation"),
  persistent: bool("Effect persists"),
  affectedVersions: { type: "number", description: "Affected version count" },
};
const schema = (properties, required = []) =>
  ({ type: "object", properties, ...(required.length ? { required } : {}) });
const reportSchema = schema(reportProps);
const TOOLS = {
  score_vuln: { fn: scoreVuln, description: "Score an Android vuln 0-100 with severity/SLA/rationale", inputSchema: reportSchema },
  classify_component: { fn: classifyComponent, description: "Classify Android component attack surface",
    inputSchema: schema({ component: reportProps.component, componentType: reportProps.componentType }, ["component"]) },
  suggest_remediation: { fn: suggestRemediation, description: "Remediation + verification steps", inputSchema: reportSchema },
  generate_jira_issue: { fn: generateJiraIssue, description: "Draft a Jira Bug from a vuln report", inputSchema: reportSchema },
  triage_batch: { fn: triageBatch, description: "Score and rank a batch of reports, flagging likely duplicates",
    inputSchema: schema({ reports: { type: "array", maxItems: 100,
      items: { type: "object", properties: reportProps } } }, ["reports"]) },
  export_cvss: { fn: exportCvss, description: "Export CVSS 3.1 vector + base score (derive from triage fields or score a supplied vector)",
    inputSchema: schema({ ...reportProps,
      vector: str("CVSS 3.1 vector to score as-is"),
      attackVector: { type: "string", enum: ["N", "A", "L", "P"] },
      attackComplexity: { type: "string", enum: ["L", "H"] },
      privilegesRequired: { type: "string", enum: ["N", "L", "H"] },
      userInteraction: { type: "string", enum: ["N", "R"] },
      scope: { type: "string", enum: ["U", "C"] },
      confidentiality: { type: "string", enum: ["none", "low", "high"] },
      integrity: { type: "string", enum: ["none", "low", "high"] },
      availability: { type: "string", enum: ["none", "low", "high"] } }) },
  find_duplicates: { fn: findDuplicates, description: "Find duplicate reports by explainable token similarity",
    inputSchema: schema({
      report: { type: "object", properties: reportProps },
      candidates: { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
      reports: { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
      threshold: { type: "number", minimum: 0, maximum: 1, description: "Similarity threshold, default 0.25" } }) },
};
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  let msg; try { msg = JSON.parse(line); } catch { return; }
  const reply = (result) => process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id ?? null, result }) + "\n");
  const replyError = (code, message) =>
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id ?? null, error: { code, message } }) + "\n");
  if (msg.method === "initialize") return reply({ protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "vulntriage-mcp", version: "2.2.0" } });
  if (msg.method === "ping") return reply({});
  if (msg.method === "tools/list") return reply({ tools: Object.entries(TOOLS).map(([name, t]) =>
    ({ name, description: t.description, inputSchema: t.inputSchema })) });
  if (msg.method === "tools/call") {
    // hasOwn 防 "constructor" 这种原型键取到函数
    const name = msg.params?.name;
    const t = typeof name === "string" && Object.hasOwn(TOOLS, name) ? TOOLS[name] : null;
    if (!t) return reply({ isError: true, content: [{ type: "text", text: `unknown tool: ${name}` }] });
    const args = msg.params.arguments ?? {};
    if (!args || typeof args !== "object" || Array.isArray(args))
      return reply({ isError: true, content: [{ type: "text", text: "arguments must be an object" }] });
    try {
      return reply({ content: [{ type: "text", text: JSON.stringify(t.fn(args), null, 2) }] });
    } catch (e) {
      return reply({ isError: true, content: [{ type: "text", text: String(e.message || e) }] });
    }
  }
  // 未知 method：有 id 是 request，回 JSON-RPC error；没 id 是
  // notification（比如 notifications/initialized），不回。
  if (msg.id !== undefined) replyError(-32601, `method not found: ${msg.method}`);
});
