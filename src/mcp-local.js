#!/usr/bin/env node
// 本地 stdio 版 MCP，没有 Atlassian 站点也能试。
// 工具列表跟 manifest 里那 28 个保持一致，加工具记得两边都加。
import { scoreVuln, classifyComponent, suggestRemediation, generateJiraIssue, triageBatch, exportCvss, findDuplicates, mapCwe, compareBatches, importSarif, exportSarif, importCsv, exportJiraCsv, routeOwners, planFixSprint, exportReport, exceptionRegister, trendReport, triageQuality, slaForecast, componentRisk, exposureSummary, notificationPayloads, jiraUpdateDiff, duplicateMergePlan, redactionCheck, siblingPatterns, jiraBulkPreview, VERSION } from "./lib/triage.js";

// inputSchema 以前是空 object，客户端根本不知道该传什么。
// 字段跟 manifest 的 inputs 对齐，枚举写进 schema 让客户端先拦一层。
const str = (description) => ({ type: "string", description });
const bool = (description) => ({ type: "boolean", description });
const reportProps = {
  id: str("Stable report id from your tracker, if any (compare_batches matches on it)"),
  jiraKey: str("Jira issue key, if any (compare_batches matches on it)"),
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
  reportedAt: str("ISO date reported, e.g. 2026-12-23 (score returns SLA due date)"),
  affectedVersions: { type: "number", description: "Affected version count" },
  // 威胁情报，全可选。值从 EPSS/KEV 查（src/lib/threat-intel.js
  // 有抓取 helper），没给就按老样子打分。
  cveId: str("CVE id, e.g. CVE-2021-44228"),
  epssScore: { type: "number", minimum: 0, maximum: 1,
    description: "FIRST EPSS 30-day exploitation probability 0-1" },
  epssPercentile: { type: "number", minimum: 0, maximum: 1,
    description: "EPSS percentile 0-1" },
  inKev: bool("Listed in CISA Known Exploited Vulnerabilities catalog"),
  kevDueDate: str("CISA KEV remediation due date, ISO e.g. 2022-05-03"),
  knownRansomwareUse: bool("KEV known ransomware campaign use"),
};
const schema = (properties, required = []) =>
  ({ type: "object", properties, ...(required.length ? { required } : {}) });
const reportSchema = schema(reportProps);
// annotations 给客户端看的：27 个纯计算，不读不写外面。
// generate_jira_issue 例外，Forge 版 create=true 真建单，
// 本地只是草稿也别标只读，免得客户端放行错了。
const READ_ONLY = { readOnlyHint: true, destructiveHint: false,
  idempotentHint: true, openWorldHint: false };
const CREATES_ISSUE = { readOnlyHint: false, destructiveHint: false,
  idempotentHint: false, openWorldHint: true };
const TOOLS = {
  score_vuln: { fn: scoreVuln, required: ["title"], description: "Score an Android vuln 0-100 with severity/SLA/rationale", inputSchema: schema(reportProps, ["title"]) },
  classify_component: { fn: classifyComponent, required: ["component"], description: "Classify Android component attack surface",
    inputSchema: schema({ component: reportProps.component, componentType: reportProps.componentType }, ["component"]) },
  suggest_remediation: { fn: suggestRemediation, required: ["component"], description: "Remediation + verification steps", inputSchema: schema(reportProps, ["component"]) },
  generate_jira_issue: { fn: generateJiraIssue, required: ["title"], description: "Draft a Jira issue from a vuln report (draft only locally; create:true is ignored)",
    inputSchema: schema({ ...reportProps, issuetype: str("Jira issue type, default Bug") }, ["title"]) },
  triage_batch: { fn: triageBatch, required: ["reports"], description: "Score and rank a batch of reports, flagging likely duplicates",
    inputSchema: schema({ asOf: str("ISO date to judge SLA overdue/due-soon against"), reports: { anyOf: [
      { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
      { type: "string", description: "JSON array as string (same as Forge action)" }] } }, ["reports"]) },
  export_cvss: { fn: exportCvss, description: "Export CVSS 3.1 or 4.0 vector + base score (derive from triage fields or score a supplied vector)",
    inputSchema: schema({ ...reportProps,
      cvssVersion: { type: "string", enum: ["3.1", "4.0"], description: "Default 3.1; a supplied vector auto-detects" },
      vector: str("CVSS 3.1/4.0 vector to score as-is"),
      attackVector: { type: "string", enum: ["N", "A", "L", "P"] },
      attackComplexity: { type: "string", enum: ["L", "H"] },
      privilegesRequired: { type: "string", enum: ["N", "L", "H"] },
      userInteraction: { type: "string", enum: ["N", "R", "P", "A"], description: "3.1: N/R; 4.0: N/P/A" },
      attackRequirements: { type: "string", enum: ["N", "P"], description: "CVSS 4.0 AT" },
      exploitMaturity: { type: "string", enum: ["A", "P", "U", "X"], description: "CVSS 4.0 E (threat)" },
      scope: { type: "string", enum: ["U", "C"] },
      confidentiality: { type: "string", enum: ["none", "low", "high"] },
      integrity: { type: "string", enum: ["none", "low", "high"] },
      availability: { type: "string", enum: ["none", "low", "high"] },
      subsequentConfidentiality: { type: "string", enum: ["none", "low", "high"], description: "CVSS 4.0 SC" },
      subsequentIntegrity: { type: "string", enum: ["none", "low", "high"], description: "CVSS 4.0 SI" },
      subsequentAvailability: { type: "string", enum: ["none", "low", "high"], description: "CVSS 4.0 SA" } }) },
  map_cwe: { fn: mapCwe, required: ["title"], description: "Map a report to CWE candidates + MASVS controls with rationale",
    inputSchema: schema(reportProps, ["title"]) },
  find_duplicates: { fn: findDuplicates, description: "Find duplicate reports by explainable token + bilingual (zh/en) concept similarity",
    inputSchema: schema({
      report: { anyOf: [{ type: "object", properties: reportProps },
        { type: "string", description: "JSON object as string (same as Forge action)" }] },
      candidates: { anyOf: [{ type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string" }] },
      reports: { anyOf: [{ type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string" }] },
      threshold: { type: "number", minimum: 0, maximum: 1, description: "Similarity threshold, default 0.25" } }) },
  compare_batches: { fn: compareBatches, required: ["before", "after"],
    description: "Trend diff of two batches: added/gone/score+SLA changes, matched after duplicate clustering (same id/key matches even if retitled)",
    inputSchema: schema({
      before: { anyOf: [{ type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      after: { anyOf: [{ type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      asOf: str("ISO date to judge SLA status against for both batches"),
      asOfBefore: str("ISO date for the before batch (overrides asOf)"),
      asOfAfter: str("ISO date for the after batch (overrides asOf)"),
      threshold: { type: "number", minimum: 0, maximum: 1, description: "Match similarity threshold, default 0.4" } },
      ["before", "after"]) },
  import_sarif: { fn: importSarif, required: ["sarif"],
    description: "Import a SARIF 2.1.0 scanner log (CodeQL/semgrep/apkhawk): results become reports, ranked queue out, suppressed/absent/pass skipped and counted",
    inputSchema: schema({
      sarif: { anyOf: [{ type: "object", description: "SARIF 2.1.0 log object" },
        { type: "string", description: "SARIF log as JSON string (same as Forge action)" }] },
      asOf: str("ISO date to judge SLA overdue/due-soon against"),
      includeSuppressed: bool("Also import suppressed results (default skip)") },
      ["sarif"]) },
  export_sarif: { fn: exportSarif, required: ["reports"],
    description: "Export a triaged batch as a SARIF 2.1.0 log (GitHub code scanning etc.): rule per top CWE candidate, CVSS as security-severity, duplicates collapsed to one result by default",
    inputSchema: schema({
      reports: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      asOf: str("ISO date to judge SLA status against (rides in result properties)"),
      uniqueOnly: bool("Collapse duplicate clusters to the representative (default true)") },
      ["reports"]) },
  import_csv: { fn: importCsv, required: ["csv"],
    description: "Import a CSV table of reports (Jira/HackerOne/Bugcrowd export, spreadsheet): header aliases mapped, delimiter sniffed, closed/resolved/duplicate rows skipped and counted, ranked queue out",
    inputSchema: schema({
      csv: str("CSV text including the header row"),
      asOf: str("ISO date to judge SLA overdue/due-soon against"),
      delimiter: { type: "string", enum: [",", ";", "tab", "|"], description: "Default sniffed from the header row" },
      includeClosed: bool("Also import closed/resolved/duplicate rows (default skip)") },
      ["csv"]) },
  export_jira_csv: { fn: exportJiraCsv, required: ["reports"],
    description: "Export a batch as CSV for the Jira CSV importer (Summary/Description/Issue Type/Priority/Labels/Component/s), one row per issue, duplicates collapsed by default",
    inputSchema: schema({
      reports: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      asOf: str("ISO date to judge SLA status against"),
      uniqueOnly: bool("Collapse duplicate clusters to one row (default true)"),
      projectKey: str("Adds a Project Key column, e.g. SEC") },
      ["reports"]) },
  route_owners: { fn: routeOwners, required: ["reports", "owners"],
    description: "Assign each unique report to an owner by component class (owners map class -> name or pool of names, \"default\" catches the rest); pools split by current load, duplicates assign once",
    inputSchema: schema({
      reports: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      owners: { anyOf: [
        { type: "object", description: "Map of component class to owner name or list of names, e.g. {\"installer-ota\": \"alice\", \"default\": [\"bob\", \"carol\"]}" },
        { type: "string", description: "Same map as a JSON string (Forge action style)" }] },
      asOf: str("ISO date to judge SLA overdue/due-soon against") },
      ["reports", "owners"]) },
  plan_fix_sprint: { fn: planFixSprint, required: ["reports", "capacity"],
    description: "Pick what fits this sprint: capacity in effort points, overdue first then score, duplicates take no slot, deferred SLA risks flagged",
    inputSchema: schema({
      reports: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      capacity: { type: "number", description: "Effort points available this sprint" },
      effortBySeverity: { anyOf: [
        { type: "object", description: "Override effort per severity, default Critical 5 / High 3 / Medium 2 / Low 1 / Informational 1" },
        { type: "string", description: "Same object as a JSON string (Forge action style)" }] },
      asOf: str("ISO date to judge SLA overdue/due-soon against") },
      ["reports", "capacity"]) },
  export_report: { fn: exportReport, required: ["reports"],
    description: "Markdown triage report for Confluence/Jira comments: severity + SLA summary, unique queue top 20, duplicate clusters, missing-field tally",
    inputSchema: schema({
      reports: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      asOf: str("ISO date the report is as of (shown in the report; omitted = no date line)"),
      title: str("Report title, default \"Vuln triage report\"") },
      ["reports"]) },
  exception_register: { fn: exceptionRegister, required: ["reports", "exceptions", "asOf"],
    description: "Risk-acceptance register vs batch: covered unique reports, acceptances expiring within warnDays, expired ones resurfaced back into the queue, reminders naming the approver. Matches by reportId/jiraKey or exact title, never fuzzy; approves nothing",
    inputSchema: schema({
      reports: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      exceptions: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: {
          id: str("Register entry id (echoed, not used for matching)"),
          reportId: str("Report id to match"), jiraKey: str("Jira key to match"),
          title: str("Exact report title to match"),
          approvedBy: str("Who signed the acceptance"),
          reason: str("Why the risk is accepted"),
          acceptedAt: str("ISO date accepted"), expiresAt: str("ISO expiry date") } } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      asOf: str("ISO date to judge expiry against (required, no clock reading)"),
      warnDays: { type: "number", description: "Expiring-soon window in days, default 30" } },
      ["reports", "exceptions", "asOf"]) },
  trend_report: { fn: trendReport, required: ["snapshots"],
    description: "Trend across 2-12 dated snapshots: unique/severity/SLA/ageing buckets per snapshot, added/gone per step and first-to-last, oldest in the latest, direction from four named signals. Duplicates clustered before counting",
    inputSchema: schema({
      snapshots: { anyOf: [
        { type: "array", maxItems: 12, items: { type: "object", properties: {
          label: str("Snapshot label, e.g. week-48"),
          asOf: str("ISO date this snapshot is as of"),
          reports: { type: "array", maxItems: 100,
            items: { type: "object", properties: reportProps } } } } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      threshold: { type: "number", minimum: 0, maximum: 1,
        description: "Match similarity threshold, default 0.4" } },
      ["snapshots"]) },
  triage_quality: { fn: triageQuality, required: ["reports"],
    description: "Score how triageable each report is as written (title/summary/repro/component/valid fields), worst first, with a ready-made bounce-back message listing exactly what to ask for. Completeness, not whether the bug is real",
    inputSchema: schema({
      reports: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      minReadyScore: { type: "number", minimum: 0, maximum: 100,
        description: "Ready threshold, default 70" } },
      ["reports"]) },
  sla_forecast: { fn: slaForecast, required: ["reports", "asOf"],
    description: "Forecast SLA breaches from asOf over horizonDays (default 30): overdue / due within 7 / due within horizon / beyond / unknown (no reportedAt, not safe), breaching severity mix, next due. Assumes nothing gets fixed; duplicates collapsed",
    inputSchema: schema({
      reports: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      asOf: str("ISO date to forecast from (required, no clock reading)"),
      horizonDays: { type: "number", minimum: 0, maximum: 365,
        description: "Forecast window in days, default 30" } },
      ["reports", "asOf"]) },
  component_risk: { fn: componentRisk, required: ["reports"],
    description: "Rank components by unique reports on them: unique count, severity mix, max/avg score, top report, oldest reportedAt, overdue when asOf given (null not zero when not). Exact component string grouping, duplicates collapsed, class rollup included",
    inputSchema: schema({
      reports: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      asOf: str("ISO date to judge overdue/due-soon against (omitted = not judged)"),
      topN: { type: "number", minimum: 1, maximum: 50,
        description: "Components to return, default 10" } },
      ["reports"]) },
  exposure_summary: { fn: exposureSummary, required: ["reports"],
    description: "Count unique reports by stated reachability: unguarded export, no user interaction, privilege escalation, persistent, open-door combo (all three). Unstated fields are unknown, never false/safe; riskiest ten by exposure points",
    inputSchema: schema({
      reports: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      asOf: str("ISO date to judge overdue against (adds openDoorOverdue)") },
      ["reports"]) },
  notification_payloads: { fn: notificationPayloads, required: ["reports"],
    description: "Ready-to-send notification payloads grouped by owner (owners map or one unassigned payload): Slack Block Kit or generic text, minSeverity default High, titles escaped. Generates only, sends nothing",
    inputSchema: schema({
      reports: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      owners: { anyOf: [
        { type: "object", description: "Map of component class to owner name or list of names" },
        { type: "string", description: "Same map as a JSON string (Forge action style)" }] },
      asOf: str("ISO date to judge SLA overdue/due-soon against"),
      channel: { type: "string", enum: ["slack", "generic"], description: "Default slack" },
      minSeverity: { type: "string", enum: ["Critical", "High", "Medium", "Low", "Informational"], description: "Default High" },
      maxPerOwner: { type: "number", minimum: 1, maximum: 20, description: "Reports listed per payload, default 5" } },
      ["reports"]) },
  jira_update_diff: { fn: jiraUpdateDiff, required: ["reports", "existing"],
    description: "Diff a batch against existing Jira issues: create / update (priority, labels, assignee, reopen) / unchanged / not-in-batch. Exact id or title matching, never fuzzy. Diff only, applies nothing",
    inputSchema: schema({
      reports: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      existing: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: {
          jiraKey: str("Jira issue key"), title: str("Issue title"),
          summary: str("Issue summary"), priority: str("Current priority"),
          labels: { type: "array", items: { type: "string" }, description: "Current labels" },
          status: str("Current status"), assignee: str("Current assignee") } } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      owners: { anyOf: [
        { type: "object", description: "Map of component class to owner; enables assignee diff" },
        { type: "string", description: "Same map as a JSON string (Forge action style)" }] },
      asOf: str("ISO date to judge SLA status against") },
      ["reports", "existing"]) },
  duplicate_merge_plan: { fn: duplicateMergePlan, required: ["reports"],
    description: "Plan merging each duplicate cluster: canonical (highest scored), fields filled from cluster mates with source, conflicts listed not resolved, earliest reportedAt kept, merged report rescored, close drafts. Plan only, closes nothing",
    inputSchema: schema({
      reports: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      asOf: str("ISO date to judge SLA status against") },
      ["reports"]) },
  redaction_check: { fn: redactionCheck, required: ["reports"],
    description: "Scan title/summary/component for secrets and PII before sharing: private keys, AWS keys, JWTs, bearer tokens, URL credentials, named secrets, emails, long hex, IPs. Values masked never echoed; verdict do-not-share/review/shareable. Pattern scan, no findings is not proof of clean",
    inputSchema: schema({
      reports: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] } },
      ["reports"]) },
  sibling_patterns: { fn: siblingPatterns, required: ["reports"],
    description: "Group unique reports by component class + top CWE: different bugs, same root-cause shape, with shared concepts and an audit hint for sibling components. Duplicates collapsed first; no-CWE reports counted not grouped",
    inputSchema: schema({
      reports: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      asOf: str("ISO date to judge SLA status against"),
      minGroupSize: { type: "number", minimum: 2, maximum: 10, description: "Default 2" } },
      ["reports"]) },
  jira_bulk_preview: { fn: jiraBulkPreview, required: ["reports"],
    description: "Dry-run preview of bulk-filing a batch into Jira: would-create tickets (summary/priority/labels) vs held with reasons (duplicate, secret-looking text, exact already-in-Jira match, quality below minQuality). Creates nothing",
    inputSchema: schema({
      reports: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: reportProps } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      existing: { anyOf: [
        { type: "array", maxItems: 100, items: { type: "object", properties: {
          jiraKey: str("Jira issue key"), title: str("Issue title"),
          summary: str("Issue summary") } } },
        { type: "string", description: "JSON array as string (same as Forge action)" }] },
      projectKey: str("Target Jira project, e.g. SEC"),
      minQuality: { type: "number", minimum: 0, maximum: 100,
        description: "Hold reports below this triage-quality score, default 0" },
      asOf: str("ISO date to judge SLA status against") },
      ["reports"]) },
};
// 字符串形式的 reports/candidates/report 跟 Forge handler 一样兜底解析。
// 解析失败就报错，别静默空批（跟 handler 那边一个口径）。
function normalizeArgs(name, args) {
  const a = { ...args };
  const parse = (key, kind) => {
    if (typeof a[key] !== "string") return;
    try { a[key] = JSON.parse(a[key]); }
    catch { throw new Error(`invalid JSON in ${key}: ${a[key].slice(0, 80)}`); }
    const ok = kind === "array" ? Array.isArray(a[key])
      : a[key] && typeof a[key] === "object" && !Array.isArray(a[key]);
    if (!ok) throw new Error(`${key} must be a JSON ${kind}`);
  };
  if (["triage_batch", "export_sarif", "export_jira_csv", "route_owners", "plan_fix_sprint", "export_report", "exception_register", "triage_quality", "sla_forecast", "component_risk", "exposure_summary", "notification_payloads", "jira_update_diff", "duplicate_merge_plan", "redaction_check", "sibling_patterns", "jira_bulk_preview"].includes(name)) parse("reports", "array");
  if (name === "route_owners" || name === "notification_payloads" || name === "jira_update_diff") parse("owners", "object");
  if (name === "jira_update_diff" || name === "jira_bulk_preview") parse("existing", "array");
  if (name === "exception_register") parse("exceptions", "array");
  if (name === "trend_report") parse("snapshots", "array");
  if (name === "plan_fix_sprint") parse("effortBySeverity", "object");
  if (name === "import_sarif") parse("sarif", "object");
  if (name === "compare_batches") { parse("before", "array"); parse("after", "array"); }
  if (name === "find_duplicates") { parse("report", "object"); parse("candidates", "array"); parse("reports", "array"); }
  // 必填跟 manifest 对齐，schema 写了 required 也得真拦
  for (const f of TOOLS[name].required || []) {
    const v = a[f];
    if (v === undefined || v === null || (typeof v === "string" && !v.trim()))
      throw new Error(`missing required field: ${f}`);
  }
  return a;
}

function handleLine(line) {
  if (!line.trim()) return;
  let msg; try { msg = JSON.parse(line); } catch { return; }
  const send = (obj) => process.stdout.write(JSON.stringify(obj) + "\n");
  // JSON null / 数字 / 字符串以前直接 msg.method 抛错把进程带崩
  if (!msg || typeof msg !== "object" || Array.isArray(msg))
    return send({ jsonrpc: "2.0", id: null,
      error: { code: -32600, message: "invalid request: expected a JSON-RPC object" } });
  const reply = (result) => send({ jsonrpc: "2.0", id: msg.id ?? null, result });
  const replyError = (code, message) =>
    send({ jsonrpc: "2.0", id: msg.id ?? null, error: { code, message } });
  if (msg.method === "initialize") return reply({ protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "vulntriage-mcp", version: VERSION } });
  if (msg.method === "ping") return reply({});
  if (msg.method === "tools/list") return reply({ tools: Object.entries(TOOLS).map(([name, t]) =>
    ({ name, title: name.replaceAll("_", " "), description: t.description,
      inputSchema: t.inputSchema,
      // 结果都是 JSON 对象，outputSchema 如实写 object，
      // 不给每个工具编一份没校验过的细 schema 充数
      outputSchema: { type: "object", additionalProperties: true },
      annotations: name === "generate_jira_issue" ? CREATES_ISSUE : READ_ONLY })) });
  if (msg.method === "tools/call") {
    // hasOwn 防 "constructor" 这种原型键取到函数
    const name = msg.params?.name;
    const t = typeof name === "string" && Object.hasOwn(TOOLS, name) ? TOOLS[name] : null;
    if (!t) return reply({ isError: true, content: [{ type: "text", text: `unknown tool: ${name}` }] });
    const args = msg.params.arguments ?? {};
    if (!args || typeof args !== "object" || Array.isArray(args))
      return reply({ isError: true, content: [{ type: "text", text: "arguments must be an object" }] });
    try {
      const result = t.fn(normalizeArgs(name, args));
      return reply({ content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
        ...(result && typeof result === "object" && !Array.isArray(result)
          ? { structuredContent: result } : {}) });
    } catch (e) {
      return reply({ isError: true, content: [{ type: "text", text: String(e.message || e) }] });
    }
  }
  // 未知 method：有 id 是 request，回 JSON-RPC error；没 id 是
  // notification（比如 notifications/initialized），不回。
  if (msg.id !== undefined) replyError(-32601, `method not found: ${msg.method}`);
}

// 单行上限 1MB：readline 会把无换行的超长行全缓冲进内存，
// 这里自己切行，超限整行丢弃并回一个错误，后面的行照常处理。
const MAX_LINE = 1024 * 1024;
let buf = "";
let discarding = false;
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  buf += chunk;
  let nl;
  while ((nl = buf.indexOf("\n")) >= 0) {
    const line = buf.slice(0, nl).replace(/\r$/, "");
    buf = buf.slice(nl + 1);
    if (discarding) { discarding = false; continue; }
    if (line.length > MAX_LINE) {
      process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null,
        error: { code: -32600, message: `line exceeds ${MAX_LINE} bytes` } }) + "\n");
      continue;
    }
    handleLine(line);
  }
  if (!discarding && buf.length > MAX_LINE) {
    discarding = true;
    buf = "";
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null,
      error: { code: -32600, message: `line exceeds ${MAX_LINE} bytes` } }) + "\n");
  } else if (discarding) {
    buf = "";
  }
});
process.stdin.on("end", () => { if (!discarding && buf.trim()) handleLine(buf); });
