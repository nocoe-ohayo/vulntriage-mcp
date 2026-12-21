// Forge handler 的纯逻辑层，不 import @forge/api。
// index.js 只负责把真正的 Jira 调用塞进来，这样 test 里能直接
// mock 掉建单那一步，不用装 Forge 运行时也能测 handler。
import { scoreVuln, classifyComponent, suggestRemediation, generateJiraIssue, triageBatch, exportCvss, findDuplicates } from "./lib/triage.js";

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

// createIssue: async (requestBody) => Response-like { ok, status, json() }
// index.js 里接 api.asUser().requestJira，test 里塞假的。
export async function generateJiraIssueAction(payload, createIssue) {
  const draft = generateJiraIssue(payload || {});
  // 默认只出草稿。真建单必须显式 create:true，怕 agent 手滑
  if (!payload?.projectKey || payload?.create !== true) return { created: false, draft };
  const body = { fields: { project: { key: payload.projectKey }, summary: draft.summary,
    issuetype: { name: "Bug" }, labels: draft.labels,
    description: { type: "doc", version: 1, content: [{ type: "paragraph",
      content: [{ type: "text", text: draft.description }] }] } } };
  const res = await createIssue(body);
  const data = await res.json().catch(() => ({}));
  return { created: res.ok, issueKey: data.key || null, status: res.status, draft };
}
