import api, { route } from "@forge/api";
import { scoreVuln, classifyComponent, suggestRemediation, generateJiraIssue, triageBatch, exportCvss, findDuplicates } from "./lib/triage.js";

// rovo:mcp 的 handler 就这一层薄封装，逻辑全在 lib/triage.js
export async function scoreVulnAction(payload) { return scoreVuln(payload || {}); }
export async function classifyComponentAction(payload) { return classifyComponent(payload || {}); }
export async function suggestRemediationAction(payload) { return suggestRemediation(payload || {}); }
export async function triageBatchAction(payload) {
  // Rovo 有时候把数组塞成 JSON 字符串传过来（踩过），这里兜一下
  const p = { ...(payload || {}) };
  if (typeof p.reports === "string") { try { p.reports = JSON.parse(p.reports); } catch { p.reports = []; } }
  return triageBatch(p);
}
export async function exportCvssAction(payload) {
  try { return exportCvss(payload || {}); }
  catch (e) { return { error: String(e.message || e) }; }
}
export async function findDuplicatesAction(payload) {
  const p = { ...(payload || {}) };
  for (const key of ["report", "candidates", "reports"]) {
    if (typeof p[key] === "string") { try { p[key] = JSON.parse(p[key]); } catch { p[key] = key === "report" ? {} : []; } }
  }
  if (typeof p.threshold === "string") p.threshold = Number(p.threshold);
  return findDuplicates(p);
}

export async function generateJiraIssueAction(payload) {
  const draft = generateJiraIssue(payload || {});
  // 默认只出草稿。真建单必须显式 create:true，怕 agent 手滑
  if (!payload?.projectKey || payload?.create !== true) return { created: false, draft };
  const res = await api.asUser().requestJira(route`/rest/api/3/issue`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ fields: { project: { key: payload.projectKey }, summary: draft.summary,
      issuetype: { name: "Bug" }, labels: draft.labels,
      description: { type: "doc", version: 1, content: [{ type: "paragraph",
        content: [{ type: "text", text: draft.description }] }] } } }),
  });
  const data = await res.json().catch(() => ({}));
  return { created: res.ok, issueKey: data.key || null, status: res.status, draft };
}
