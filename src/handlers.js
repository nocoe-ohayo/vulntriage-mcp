// Forge handler 的纯逻辑层，不 import @forge/api。
// index.js 只负责把真正的 Jira 调用塞进来，这样 test 里能直接
// mock 掉建单那一步，不用装 Forge 运行时也能测 handler。
import { scoreVuln, classifyComponent, suggestRemediation, generateJiraIssue, triageBatch, exportCvss, findDuplicates, mapCwe, compareBatches, importSarif, exportSarif, importCsv, exportJiraCsv, routeOwners, planFixSprint, exportReport, exceptionRegister, trendReport, triageQuality, slaForecast, componentRisk, exposureSummary, notificationPayloads, jiraUpdateDiff, duplicateMergePlan, redactionCheck, siblingPatterns, jiraBulkPreview } from "./lib/triage.js";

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

// manifest 里 required:true 的字段在这儿真拦一下。以前只写在
// manifest 上装样子，{} 传进来照样出分，agent 还以为查过了。
// core 函数本身不拦（内部互相调用时 title 本来就可有可无）。
function need(p, field) {
  if (typeof p[field] !== "string" || !p[field].trim())
    throw new Error(`missing required field: ${field}`);
}
// Rovo 有时候把数组塞成 JSON 字符串传过来（踩过），这里兜一下。
// 但解析失败必须报错：以前静默变空数组，坏 JSON 和"没重复"长一个样。
function parseJsonField(p, key, kind) {
  if (typeof p[key] !== "string") return;
  try { p[key] = JSON.parse(p[key]); }
  catch { throw new Error(`invalid JSON in ${key}: ${p[key].slice(0, 80)}`); }
  const ok = kind === "array" ? Array.isArray(p[key])
    : p[key] && typeof p[key] === "object" && !Array.isArray(p[key]);
  if (!ok) throw new Error(`${key} must be a JSON ${kind}`);
}

export const scoreVulnAction = guard(async (payload) => {
  const p = asPayload(payload); need(p, "title"); return scoreVuln(p);
});
export const classifyComponentAction = guard(async (payload) => {
  const p = asPayload(payload); need(p, "component"); return classifyComponent(p);
});
export const suggestRemediationAction = guard(async (payload) => {
  const p = asPayload(payload); need(p, "component"); return suggestRemediation(p);
});
export const triageBatchAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (p.reports === undefined || p.reports === null)
    throw new Error("missing required field: reports");
  parseJsonField(p, "reports", "array");
  return triageBatch(p);
});
export const compareBatchesAction = guard(async (payload) => {
  const p = asPayload(payload);
  for (const f of ["before", "after"])
    if (p[f] === undefined || p[f] === null)
      throw new Error(`missing required field: ${f}`);
  parseJsonField(p, "before", "array");
  parseJsonField(p, "after", "array");
  return compareBatches(p);
});
export const importSarifAction = guard(async (payload) => {
  const p = asPayload(payload);
  // agent 有时直接把整个 SARIF log 当 payload 传，认
  if ((p.sarif === undefined || p.sarif === null) && Array.isArray(p.runs))
    return importSarif(p);
  if (p.sarif === undefined || p.sarif === null)
    throw new Error("missing required field: sarif");
  parseJsonField(p, "sarif", "object");
  return importSarif(p);
});
export const exportSarifAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (p.reports === undefined || p.reports === null)
    throw new Error("missing required field: reports");
  parseJsonField(p, "reports", "array");
  return exportSarif(p);
});
export const importCsvAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (typeof p.csv !== "string" || !p.csv.trim())
    throw new Error("missing required field: csv");
  return importCsv(p);
});
export const exportJiraCsvAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (p.reports === undefined || p.reports === null)
    throw new Error("missing required field: reports");
  parseJsonField(p, "reports", "array");
  return exportJiraCsv(p);
});
export const routeOwnersAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (p.reports === undefined || p.reports === null)
    throw new Error("missing required field: reports");
  if (p.owners === undefined || p.owners === null)
    throw new Error("missing required field: owners");
  parseJsonField(p, "reports", "array");
  parseJsonField(p, "owners", "object");
  return routeOwners(p);
});
export const planFixSprintAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (p.reports === undefined || p.reports === null)
    throw new Error("missing required field: reports");
  if (p.capacity === undefined || p.capacity === null || p.capacity === "")
    throw new Error("missing required field: capacity");
  parseJsonField(p, "reports", "array");
  parseJsonField(p, "effortBySeverity", "object");
  return planFixSprint(p);
});
export const exportReportAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (p.reports === undefined || p.reports === null)
    throw new Error("missing required field: reports");
  parseJsonField(p, "reports", "array");
  return exportReport(p);
});
export const exceptionRegisterAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (p.reports === undefined || p.reports === null)
    throw new Error("missing required field: reports");
  if (p.exceptions === undefined || p.exceptions === null)
    throw new Error("missing required field: exceptions");
  parseJsonField(p, "reports", "array");
  parseJsonField(p, "exceptions", "array");
  return exceptionRegister(p);
});
export const trendReportAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (p.snapshots === undefined || p.snapshots === null)
    throw new Error("missing required field: snapshots");
  parseJsonField(p, "snapshots", "array");
  return trendReport(p);
});
export const triageQualityAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (p.reports === undefined || p.reports === null)
    throw new Error("missing required field: reports");
  parseJsonField(p, "reports", "array");
  return triageQuality(p);
});
export const slaForecastAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (p.reports === undefined || p.reports === null)
    throw new Error("missing required field: reports");
  parseJsonField(p, "reports", "array");
  return slaForecast(p);
});
export const componentRiskAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (p.reports === undefined || p.reports === null)
    throw new Error("missing required field: reports");
  parseJsonField(p, "reports", "array");
  return componentRisk(p);
});
export const exposureSummaryAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (p.reports === undefined || p.reports === null)
    throw new Error("missing required field: reports");
  parseJsonField(p, "reports", "array");
  return exposureSummary(p);
});
export const notificationPayloadsAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (p.reports === undefined || p.reports === null)
    throw new Error("missing required field: reports");
  parseJsonField(p, "reports", "array");
  parseJsonField(p, "owners", "object");
  return notificationPayloads(p);
});
export const jiraUpdateDiffAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (p.reports === undefined || p.reports === null)
    throw new Error("missing required field: reports");
  if (p.existing === undefined || p.existing === null)
    throw new Error("missing required field: existing");
  parseJsonField(p, "reports", "array");
  parseJsonField(p, "existing", "array");
  parseJsonField(p, "owners", "object");
  return jiraUpdateDiff(p);
});
export const duplicateMergePlanAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (p.reports === undefined || p.reports === null)
    throw new Error("missing required field: reports");
  parseJsonField(p, "reports", "array");
  return duplicateMergePlan(p);
});
export const redactionCheckAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (p.reports === undefined || p.reports === null)
    throw new Error("missing required field: reports");
  parseJsonField(p, "reports", "array");
  return redactionCheck(p);
});
export const siblingPatternsAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (p.reports === undefined || p.reports === null)
    throw new Error("missing required field: reports");
  parseJsonField(p, "reports", "array");
  return siblingPatterns(p);
});
export const jiraBulkPreviewAction = guard(async (payload) => {
  const p = asPayload(payload);
  if (p.reports === undefined || p.reports === null)
    throw new Error("missing required field: reports");
  parseJsonField(p, "reports", "array");
  parseJsonField(p, "existing", "array");
  return jiraBulkPreview(p);
});
export const mapCweAction = guard(async (payload) => {
  const p = asPayload(payload); need(p, "title"); return mapCwe(p);
});
export const exportCvssAction = guard(async (payload) => exportCvss(asPayload(payload)));
export const findDuplicatesAction = guard(async (payload) => {
  const p = asPayload(payload);
  parseJsonField(p, "report", "object");
  parseJsonField(p, "candidates", "array");
  parseJsonField(p, "reports", "array");
  return findDuplicates(p);
});

// draft.description 是 markdown 风格纯文本，以前整篇塞一个 ADF
// paragraph，## 和列表在 Jira 里就是一坨。拆成 heading/list/paragraph。
const KNOWN_HEADINGS = new Set(["Summary", "Scoring rationale",
  "Consistency warnings", "CVSS derivation", "Remediation", "Verification"]);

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
    // 只认自己生成的章节标题。summary 里混进来的 "## Remediation"
    // 以前会被提升成真标题伪造结构（generateJiraIssue 那边也转义了，
    // 这里再兜一层）；不认识的 ## 行按普通段落原样保留。
    if (line.startsWith("## ") && KNOWN_HEADINGS.has(line.slice(3).trim())) {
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
  need(p, "title");
  const draft = generateJiraIssue(p);
  // 默认只出草稿。真建单必须显式 create:true，怕 agent 手滑
  if (!p.projectKey || p.create !== true) return { created: false, draft };
  if (!PROJECT_KEY_RE.test(String(p.projectKey)))
    return { created: false, draft,
      error: `invalid projectKey: ${p.projectKey} (expected e.g. SEC, uppercase letters/digits)` };
  // priority 以前 draft 算了但建单 body 没带，等于白算；issuetype
  // 用 draft 里的（可由调用方指定），不再写死 Bug。
  const body = { fields: { project: { key: p.projectKey }, summary: draft.summary,
    issuetype: { name: draft.issuetype }, labels: draft.labels,
    priority: { name: draft.priority },
    description: descriptionToAdf(draft.description) } };
  // 以前只回 status，Jira 到底为啥拒（没 Bug 类型/没权限/字段不对）
  // 全靠猜。把 errorMessages/errors 摘出来。
  const detailOf = (data) => [
    ...(Array.isArray(data.errorMessages) ? data.errorMessages : []),
    ...Object.entries(data.errors || {}).map(([k, v]) => `${k}: ${v}`),
    ...(data.message ? [data.message] : []),
  ].join("; ");
  const attempt = async (b) => {
    const res = await createIssue(b);
    const data = await res.json().catch(() => ({}));
    return { res, data, detail: detailOf(data) };
  };
  let first;
  try { first = await attempt(body); }
  catch (e) { return { created: false, issueKey: null, draft, error: String(e?.message || e) }; }
  if (first.res.ok)
    return { created: true, issueKey: first.data.key || null, status: first.res.status, draft };
  // 新项目常常没 Bug 类型、或者 priority 字段没挂到建单屏上，
  // 第一次就 400。错误明确提到 issuetype/priority 时降级重试一次：
  // 类型换 Task（哪个项目都有）、去掉 priority。权限之类的错不重试，
  // 重了也白重。回包注明 fallback，别装作按原样建的。
  if (!/issuetype|issue type|priority/i.test(first.detail))
    return { created: false, issueKey: null, status: first.res.status, draft,
      error: `Jira create failed (${first.res.status})${first.detail ? ": " + first.detail : ""}` };
  const retryBody = { fields: { ...body.fields, issuetype: { name: "Task" } } };
  delete retryBody.fields.priority;
  let second;
  try { second = await attempt(retryBody); }
  catch (e) {
    return { created: false, issueKey: null, status: first.res.status, draft,
      fallback: "task-no-priority",
      error: `Jira create failed (${first.res.status}): ${first.detail}; ` +
        `fallback Task without priority also failed: ${String(e?.message || e)}` };
  }
  if (second.res.ok)
    return { created: true, issueKey: second.data.key || null, status: second.res.status,
      draft, fallback: "task-no-priority" };
  return { created: false, issueKey: null, status: second.res.status, draft,
    fallback: "task-no-priority",
    error: `Jira create failed (${first.res.status}): ${first.detail}; ` +
      `fallback Task without priority also failed (${second.res.status})` +
      `${second.detail ? ": " + second.detail : ""}` };
});
