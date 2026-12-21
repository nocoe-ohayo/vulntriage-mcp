// Forge handler 的纯逻辑层，不 import @forge/api。
// index.js 只负责把真正的 Jira 调用塞进来，这样 test 里能直接
// mock 掉建单那一步，不用装 Forge 运行时也能测 handler。
import { scoreVuln, classifyComponent, suggestRemediation, generateJiraIssue, triageBatch, exportCvss, findDuplicates } from "./lib/triage.js";

// 所有 action 统一兜底：以前只有 export-cvss 有 catch，其余抛错
// 原样砸到 agent 脸上，错误信息还没法看。现在统一 { error }。
function guard(fn) {
  return async (payload, ...rest) => {
    try { return await fn(payload, ...rest); }
    catch (e) { return { error: String(e?.message || e) }; }
  };
}
const asPayload = (payload) =>
  payload && typeof payload === "object" && !Array.isArray(payload) ? { ...payload } : {};

export const scoreVulnAction = guard(async (payload) => scoreVuln(asPayload(payload)));
export const classifyComponentAction = guard(async (payload) => classifyComponent(asPayload(payload)));
export const suggestRemediationAction = guard(async (payload) => suggestRemediation(asPayload(payload)));
export const triageBatchAction = guard(async (payload) => {
  // Rovo 有时候把数组塞成 JSON 字符串传过来（踩过），这里兜一下。
  // 解析出 null/对象这种非数组也别崩，core 那边按空批处理。
  const p = asPayload(payload);
  if (typeof p.reports === "string") { try { p.reports = JSON.parse(p.reports); } catch { p.reports = []; } }
  return triageBatch(p);
});
export const exportCvssAction = guard(async (payload) => exportCvss(asPayload(payload)));
export const findDuplicatesAction = guard(async (payload) => {
  const p = asPayload(payload);
  for (const key of ["report", "candidates", "reports"]) {
    if (typeof p[key] === "string") { try { p[key] = JSON.parse(p[key]); } catch { p[key] = key === "report" ? {} : []; } }
  }
  return findDuplicates(p);
});

// draft.description 是 markdown 风格纯文本，以前整篇塞一个 ADF
// paragraph，## 和列表在 Jira 里就是一坨。拆成 heading/list/paragraph。
export function descriptionToAdf(description) {
  const text = (t) => ({ type: "text", text: t });
  const content = [];
  let para = [], bullets = [], ordered = [];
  const flush = () => {
    if (para.length) {
      const nodes = [];
      para.forEach((l, i) => { if (i) nodes.push({ type: "hardBreak" }); nodes.push(text(l)); });
      content.push({ type: "paragraph", content: nodes }); para = [];
    }
    if (bullets.length) {
      content.push({ type: "bulletList", content: bullets.map(l => ({
        type: "listItem", content: [{ type: "paragraph", content: [text(l)] }] })) });
      bullets = [];
    }
    if (ordered.length) {
      content.push({ type: "orderedList", content: ordered.map(l => ({
        type: "listItem", content: [{ type: "paragraph", content: [text(l)] }] })) });
      ordered = [];
    }
  };
  for (const line of String(description || "").split("\n")) {
    if (line.trim() === "") { flush(); continue; }
    if (line.startsWith("## ")) {
      flush();
      content.push({ type: "heading", attrs: { level: 2 }, content: [text(line.slice(3).trim())] });
    } else if (line.startsWith("- ")) { if (para.length || ordered.length) flush(); bullets.push(line.slice(2)); }
    else if (/^\d+\.\s/.test(line)) { if (para.length || bullets.length) flush(); ordered.push(line.replace(/^\d+\.\s/, "")); }
    else { if (bullets.length || ordered.length) flush(); para.push(line); }
  }
  flush();
  if (!content.length) content.push({ type: "paragraph", content: [text("")] });
  return { type: "doc", version: 1, content };
}

// Jira project key：大写字母开头，后跟大写字母/数字/下划线。
// 以前不校验，靠 Jira 400 兜底，agent 还看不懂错在哪。
const PROJECT_KEY_RE = /^[A-Z][A-Z0-9_]{1,9}$/;

// createIssue: async (requestBody) => Response-like { ok, status, json() }
// index.js 里接 api.asUser().requestJira，test 里塞假的。
export const generateJiraIssueAction = guard(async (payload, createIssue) => {
  const p = asPayload(payload);
  const draft = generateJiraIssue(p);
  // 默认只出草稿。真建单必须显式 create:true，怕 agent 手滑
  if (!p.projectKey || p.create !== true) return { created: false, draft };
  if (!PROJECT_KEY_RE.test(String(p.projectKey)))
    return { created: false, draft,
      error: `invalid projectKey: ${p.projectKey} (expected e.g. SEC, uppercase letters/digits)` };
  const body = { fields: { project: { key: p.projectKey }, summary: draft.summary,
    issuetype: { name: "Bug" }, labels: draft.labels,
    description: descriptionToAdf(draft.description) } };
  let res;
  try { res = await createIssue(body); }
  catch (e) { return { created: false, issueKey: null, draft, error: String(e?.message || e) }; }
  const data = await res.json().catch(() => ({}));
  return { created: res.ok, issueKey: data.key || null, status: res.status, draft };
});
