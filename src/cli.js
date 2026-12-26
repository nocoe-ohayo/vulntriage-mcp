#!/usr/bin/env node
// 命令行入口。MCP 是给 agent 的，这个是给人用的：
// 一份 reports.json 进来，队列出去。json 给脚本，md 贴周报，
// csv 扔表格。零依赖，node 直接跑。
import { readFileSync } from "node:fs";
import { scoreVuln, triageBatch, compareBatches, importSarif, exportSarif, importCsv, exportJiraCsv, routeOwners, planFixSprint, exportReport, exceptionRegister, trendReport, triageQuality, slaForecast, componentRisk, exposureSummary, notificationPayloads, jiraUpdateDiff, duplicateMergePlan, redactionCheck, siblingPatterns, jiraBulkPreview } from "./lib/triage.js";

const HELP = `vulntriage — score and rank Android vuln reports, locally

usage:
  vulntriage batch <reports.json|reports.jsonl|results.sarif|export.csv|-> [--as-of YYYY-MM-DD] [--format json|md|csv|sarif|jira-csv|report]
             [--owners owners.json] [--capacity N] [--exceptions exceptions.json --as-of YYYY-MM-DD] [--quality]
             [--sla-forecast --as-of YYYY-MM-DD [--horizon-days N]] [--component-risk [--top N]] [--exposure]
             [--notify [--owners owners.json] [--channel slack|generic] [--min-severity High] [--max-per-owner 5]]
             [--jira-diff existing.json [--owners owners.json]] [--merge-plan] [--redaction-check] [--siblings [--min-group N]]
             [--bulk-preview [--existing existing.json] [--project-key SEC] [--min-quality N]]
  vulntriage batch --example [--as-of YYYY-MM-DD] [--format json|md|csv|sarif]
  vulntriage batch <after.json> --compare <before.json> [--format json|md|csv]
             [--as-of-before YYYY-MM-DD] [--as-of-after YYYY-MM-DD] [--threshold 0.4]
  vulntriage score <report.json|-> [--as-of YYYY-MM-DD]
  vulntriage trend <snapshots.json|-> [--format json|md] [--threshold 0.4]
  vulntriage --help

reports.json is a JSON array of reports (or {"reports": [...]}).
JSONL works too: one report object per line, a bad line only
fails itself, the rest of the queue still comes out.
--example runs the bundled demo reports, no file to hunt for.
--compare diffs this batch against an earlier one: added / gone /
score+SLA changes, matched after duplicate clustering, so a bug
filed three times last week and once now is not "two fixed".
gone only means not in the newer batch, not proof of a fix.
SARIF 2.1.0 logs (CodeQL / semgrep / apkhawk) import directly:
results become reports, suppressed/absent/pass are skipped and
counted (--include-suppressed keeps suppressed ones). --compare
takes SARIF on either side too, so last week's scan vs this
week's scan diffs by fingerprint id where the scanner gave one.
CSV tables import too: Jira issue export, HackerOne/Bugcrowd
export, your own spreadsheet. header aliases are mapped
(Summary=title when Description is present), delimiter sniffed
(comma/semicolon/tab), closed/resolved/duplicate rows skipped
and counted (--include-closed keeps them), unmapped columns
listed, not guessed. queue index is the spreadsheet row.
--format jira-csv goes the other way: one row per issue in
Jira CSV importer columns (Summary/Description/Issue Type/
Priority/Labels/Component/s) for bulk create, duplicates
collapsed (--keep-duplicates exports all, --project-key SEC
adds the Project Key column).
--format sarif goes the other way: the triaged queue out as a
SARIF 2.1.0 log for GitHub code scanning / any SARIF consumer.
duplicate clusters collapse to one result (--keep-duplicates
exports every report), failed reports are counted on stderr and
in the log properties, exit 1, but the log still prints.
--exceptions exceptions.json checks a risk-acceptance
register ([{reportId|jiraKey|title, approvedBy, reason,
expiresAt}]) against the batch at --as-of: covered reports,
expiring acceptances, expired ones back in the queue.
--quality scores how triageable each report is as written
and drafts the bounce-back asking for what is missing.
--sla-forecast --as-of YYYY-MM-DD [--horizon-days N] says
what breaches by then if nothing gets fixed: overdue, due
within 7, due within the horizon, beyond, unknown (no
reportedAt is not safe).
--component-risk ranks components by the unique reports on
them (max score, overdue, count), --top N rows (default
10). no --as-of means overdue is not judged, shown as -.
--exposure counts unique reports by stated reachability:
unguarded export, no user interaction, privilege
escalation, and the open-door combo. unstated is unknown,
never safe.
--notify builds ready-to-send payloads per owner (slack
Block Kit or --channel generic plain text), High and above
by default (--min-severity moves the line). add --owners to
group by owner, without it everyone is unassigned. it only
generates payloads, nothing is sent.
--siblings groups unique reports by component class + top
CWE: different bugs, same root-cause shape, audit hint
for sibling components. --min-group N moves the floor
(default 2).
--redaction-check scans title/summary/component for secrets
and PII before the batch goes out (private keys, tokens,
emails, IPs): values masked, verdict per report. pattern
scan only, clean scan is not proof.
--merge-plan plans merging each duplicate cluster: canonical
report, fields filled from cluster mates, conflicts listed,
merged report rescored, close-as-duplicate drafts. plan
only, nothing is closed.
--bulk-preview dry-runs bulk-filing the batch into Jira:
would-create tickets vs held with reasons (duplicate,
secret-looking text, exact already-in-Jira match via
--existing, quality below --min-quality). creates nothing.
--jira-diff existing.json diffs the batch against a
snapshot of existing Jira issues ([{jiraKey,title,priority,
labels,status,assignee}]): create / update / unchanged /
not-in-batch. exact id/title matching only. diff only,
nothing in Jira is touched. --owners adds assignee diff.
--owners owners.json assigns each unique report by component
class ({"installer-ota":"alice","default":["bob","carol"]}),
pools split by load. --capacity N plans the sprint: overdue
first, then score, what fits in N effort points (Critical 5,
High 3, Medium 2, Low 1). --format report prints the markdown
triage report (severity/SLA summary, queue, duplicates,
missing fields) for Confluence or a Jira comment.
trend takes [{"label":"week-48","asOf":"2026-11-25",
"reports":[...]}, ...] oldest first (or {"snapshots":[...]}):
unique/severity/SLA/ageing buckets per snapshot, added/gone
per step, oldest in the latest, direction from four signals.
- reads stdin. exit 0 ok, 1 bad input, 2 usage.
`;

function fail(msg, code = 1) {
  process.stderr.write(`vulntriage: ${msg}\n`);
  process.exit(code);
}

function readInput(path) {
  let text;
  try {
    text = path === "-" ? readFileSync(0, "utf8") : readFileSync(path, "utf8");
  } catch (e) {
    // 路径打错是最常见的，别只甩个 ENOENT 就完事
    fail(`cannot read ${path}: ${e.message}` +
      (e.code === "ENOENT" ? "\ncheck the path, or try: vulntriage batch --example" : ""));
  }
  // 文件别太离谱。batch 上限 100 条，正常文件到不了 5MB，
  // 超了多半是拿错文件了，早报错比解析半天强。
  if (text.length > 5 * 1024 * 1024) fail("input over 5MB, wrong file?");
  return parseInput(text, path);
}

// 两种吃法：整份 JSON（数组 / {"reports":[...]}），或者 JSONL
// 一行一条。扫描器/收件箱导出来经常是 JSONL，以前整份 parse
// 一行坏全批陪葬。现在坏行单独进 errors（带行号），好行照常排。
// .jsonl/.ndjson 后缀强制按行读，单行文件也不会被当成单个对象拒掉。
function parseInput(text, path) {
  // .csv/.tsv 直接当表格。stdin 没扩展名就嗅表头：第一行不
  // 是 JSON 开头、带分隔符、又有 title/summary 这类列名。
  if (/\.(csv|tsv)$/i.test(path || ""))
    return { data: { csv: text }, lineErrors: [], indexMap: null };
  const forceJsonl = /\.(jsonl|ndjson)$/i.test(path || "");
  let jsonErr = null;
  if (!forceJsonl) {
    try { return { data: JSON.parse(text), lineErrors: [], indexMap: null }; }
    catch (e) { jsonErr = e; }
  }
  if (jsonErr && /\.sarif$/i.test(path || ""))
    fail(`invalid SARIF JSON in ${path}: ${jsonErr.message}`);
  if (jsonErr) {
    const head = text.replace(/^\uFEFF/, "").split(/\r?\n/).find(l => l.trim()) || "";
    if (!/^\s*[{[]/.test(head) && /[,;\t|]/.test(head) &&
        /(^|[,;\t|])\s*"?(title|summary|name|vulnerability|finding)"?\s*([,;\t|]|$)/i.test(head))
      return { data: { csv: text }, lineErrors: [], indexMap: null };
  }
  const reports = [], lineErrors = [], indexMap = [];
  text.split(/\r?\n/).forEach((line, i) => {
    if (!line.trim()) return; // 空行跳过，行号照实算，方便回去找
    let v;
    try { v = JSON.parse(line); }
    catch (e) {
      lineErrors.push({ index: i, title: `(line ${i + 1})`,
        error: `invalid JSON on line ${i + 1}: ${e.message}` });
      return;
    }
    if (!v || typeof v !== "object" || Array.isArray(v)) {
      lineErrors.push({ index: i, title: `(line ${i + 1})`,
        error: `line ${i + 1} is not a report object` });
      return;
    }
    indexMap.push(i);
    reports.push(v);
  });
  // 一行好报告都没有、又不是明说 .jsonl 的，那多半就是 JSON 写坏了，
  // 把原来的 parse 错误报出来，别假装是空批。
  if (!reports.length && !forceJsonl)
    fail(`invalid JSON: ${jsonErr.message}\n` +
      "expected a JSON array, {\"reports\": [...]}, or JSONL (one report object per line)");
  return { data: reports, lineErrors, indexMap };
}

// csv 字段带逗号/引号/换行要转义，不然表格直接错列。
// 标题是报告作者写的，什么字符都可能有。
const csvCell = (v) => {
  const s = String(v ?? "");
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};
// md 表格里 | 和换行会把行撑破，换掉。
const mdCell = (v) => String(v ?? "").replace(/\|/g, "\\|").replace(/\s*\n\s*/g, " ");

function batchMd(r) {
  const lines = [
    `# triage queue: ${r.count} reports, ${r.uniqueCount} unique`,
    ...(r.format === "csv" ? ["",
      `csv: ${r.totalRows} rows, ${r.imported} imported` +
      (Object.entries(r.skipped).filter(([, n]) => n)
        .map(([k, n]) => `, skipped ${k} ${n}`).join("")) +
      (r.ignoredColumns.length ? `, ignored columns: ${r.ignoredColumns.join(", ")}` : "")] : []),
    ...(r.format === "sarif" ? ["",
      `sarif: ${r.drivers.join(", ") || "unknown tool"}, ${r.totalResults} results, ` +
      `${r.imported} imported` +
      (Object.entries(r.skipped).filter(([, n]) => n)
        .map(([k, n]) => `, skipped ${k} ${n}`).join(""))] : []),
    "",
    `severity: ${Object.entries(r.summary).map(([k, v]) => `${k} ${v}`).join(", ") || "none"}` +
      ` | SLA overdue ${r.slaSummary.overdue}, due soon ${r.slaSummary.dueSoon}, on track ${r.slaSummary.onTrack}, unknown ${r.slaSummary.unknown}` +
      (r.totalDuplicates ? ` | duplicate pairs ${r.totalDuplicates} in ${r.clusters.length} cluster(s)` : "") +
      (r.failed ? ` | failed ${r.failed}` : "") +
      (r.dropped ? ` | dropped ${r.dropped} non-report entr${r.dropped === 1 ? "y" : "ies"}` : ""),
    "",
    "| # | score | severity | CVSS 3.1 | SLA due | status | title |",
    "|---|---|---|---|---|---|---|",
    ...r.queue.map((q) => `| ${q.index} | ${q.score} | ${q.severity} | ${q.cvss.baseScore.toFixed(1)} | ${q.sla?.dueDate || "-"} | ${q.sla?.status || "-"} | ${mdCell(q.title + (q.source?.uri ? ` (${q.source.uri}${q.source.line ? ":" + q.source.line : ""})` : ""))} |`),
  ];
  if (r.warnings?.length) {
    lines.push("", "warnings:");
    for (const w of r.warnings) lines.push(`- ${mdCell(w.warning)}`);
  }
  if (r.errors.length) {
    lines.push("", "failed to score:");
    for (const e of r.errors) lines.push(`- #${e.index} ${mdCell(e.title)}: ${mdCell(e.error)}`);
  }
  return lines.join("\n") + "\n";
}

function batchCsv(r) {
  const sarif = r.format === "sarif";
  const csvIn = r.format === "csv";
  const head = ["index", "score", "severity", "cvss31", "cvss40", "componentClass",
    "slaDays", "slaDue", "slaStatus", "cwe", "title",
    ...(sarif ? ["ruleId", "location", "sarifCwe"] : []),
    ...(csvIn ? ["row", "id"] : [])];
  const rows = r.queue.map((q) => [q.index, q.score, q.severity,
    q.cvss.baseScore.toFixed(1), q.cvss40.baseScore.toFixed(1), q.componentClass,
    q.slaDays, q.sla?.dueDate || "", q.sla?.status || "",
    q.cwe.candidates.map((c) => c.id).join(" "), q.title,
    ...(sarif ? [q.source?.ruleId || "",
      q.source?.uri ? q.source.uri + (q.source.line ? ":" + q.source.line : "") : "",
      (q.source?.cwe || []).join(" ")] : []),
    ...(csvIn ? [q.source?.row ?? "", q.source?.id || ""] : [])].map(csvCell).join(","));
  return [head.join(","), ...rows].join("\n") + "\n";
}

const signed = (n) => (n > 0 ? `+${n}` : `${n}`);
function compareMd(r) {
  const n = r.net;
  const lines = [
    `# batch compare: unique ${r.before.uniqueCount} -> ${r.after.uniqueCount} (net ${signed(n.uniqueDelta)}), ` +
      `added ${n.added}, gone ${n.gone}, changed ${n.changed}, unchanged ${n.unchanged}`,
    "",
    `severity (unique): ${Object.entries(n.severityDelta).map(([k, v]) => `${k} ${signed(v)}`).join(", ")}` +
      ` | SLA overdue ${signed(n.slaDelta.overdue)}, due soon ${signed(n.slaDelta.dueSoon)}, on track ${signed(n.slaDelta.onTrack)}` +
      (r.before.avgScore !== null && r.after.avgScore !== null
        ? ` | avg score ${r.before.avgScore} -> ${r.after.avgScore} (${signed(n.avgScoreDelta)})` : "") +
      ((r.before.failed + r.after.failed) ? ` | failed ${r.before.failed}+${r.after.failed}` : "") +
      ((r.before.dropped + r.after.dropped) ? ` | dropped ${r.before.dropped}+${r.after.dropped}` : ""),
  ];
  const briefTable = (title, rows) => {
    if (!rows.length) return;
    lines.push("", `## ${title} (${rows.length})`, "",
      "| # | score | severity | SLA due | status | title |",
      "|---|---|---|---|---|---|",
      ...rows.map((q) => `| ${q.index} | ${q.score} | ${q.severity} | ${q.slaDue || "-"} | ${q.slaStatus || "-"} | ${mdCell(q.title)} |`));
  };
  briefTable("added", r.added);
  briefTable("gone (not in newer batch, not proof of fix)", r.gone);
  if (r.changed.length) {
    lines.push("", `## changed (${r.changed.length})`, "",
      "| before# | after# | score | severity | SLA status | duplicates | title |",
      "|---|---|---|---|---|---|---|",
      ...r.changed.map((c) => `| ${c.beforeIndex} | ${c.afterIndex} | ${c.scoreBefore} -> ${c.scoreAfter} (${signed(c.scoreDelta)}) | ` +
        `${c.severityBefore} -> ${c.severityAfter} | ${c.slaStatusBefore || "-"} -> ${c.slaStatusAfter || "-"} | ` +
        `${c.clusterSizeBefore} -> ${c.clusterSizeAfter} | ${mdCell(c.title)} |`));
  }
  if (!r.added.length && !r.gone.length && !r.changed.length)
    lines.push("", "no changes. same unique bugs, same scores.");
  const failed = [...r.before.errors.map(e => ["before", e]),
    ...r.after.errors.map(e => ["after", e])];
  if (failed.length) {
    lines.push("", "failed to score:");
    for (const [side, e] of failed) lines.push(`- ${side} #${e.index} ${mdCell(e.title)}: ${mdCell(e.error)}`);
  }
  return lines.join("\n") + "\n";
}

function compareCsv(r) {
  const head = ["change", "beforeIndex", "afterIndex", "title", "scoreBefore",
    "scoreAfter", "scoreDelta", "severityBefore", "severityAfter",
    "slaStatusBefore", "slaStatusAfter", "clusterSizeBefore",
    "clusterSizeAfter", "matchedBy", "similarity"];
  const rows = [
    ...r.added.map((q) => ["added", "", q.index, q.title, "", q.score, "",
      "", q.severity, "", q.slaStatus || "", "", q.clusterSize, "", ""]),
    ...r.gone.map((q) => ["gone", q.index, "", q.title, q.score, "", "",
      q.severity, "", q.slaStatus || "", "", q.clusterSize, "", "", ""]),
    ...r.changed.map((c) => ["changed", c.beforeIndex, c.afterIndex, c.title,
      c.scoreBefore, c.scoreAfter, c.scoreDelta, c.severityBefore,
      c.severityAfter, c.slaStatusBefore || "", c.slaStatusAfter || "",
      c.clusterSizeBefore, c.clusterSizeAfter, c.matchedBy, c.similarity]),
    ...r.unchanged.map((c) => ["unchanged", c.beforeIndex, c.afterIndex,
      c.title, c.score, c.score, 0, c.severity, c.severity, "", "",
      c.clusterSize, c.clusterSize, c.matchedBy, c.similarity]),
  ];
  return [head.join(","), ...rows.map((row) => row.map(csvCell).join(","))].join("\n") + "\n";
}

function routeMd(r) {
  const lines = [`# assignments: ${r.assigned} assigned, ${r.unassigned} unassigned`, "",
    "| # | Score | Severity | Class | Owner | Title |", "|---|---|---|---|---|---|",
    ...r.assignments.map(a => `| ${a.index} | ${a.score} | ${a.severity} | ${a.componentClass} | ${mdCell(a.owner)} | ${mdCell(a.title)} |`)];
  if (r.unassignedList.length) {
    lines.push("", "## unassigned", "",
      ...r.unassignedList.map(a => `- #${a.index} ${mdCell(a.title)}: ${mdCell(a.reason)}`));
  }
  if (r.warnings.length) lines.push("", ...r.warnings.map(w => `- warning: ${mdCell(w)}`));
  return lines.join("\n") + "\n";
}
function planMd(r) {
  const row = (q) => `| ${q.index} | ${q.score} | ${q.severity} | ${q.effort} | ${q.slaDue || "-"} | ${mdCell(q.title)} |`;
  const lines = [`# sprint plan: ${r.usedEffort}/${r.capacity} effort, ${r.selectedCount} in, ${r.deferredCount} deferred`, "",
    "## selected", "", "| # | Score | Severity | Effort | SLA due | Title |", "|---|---|---|---|---|---|",
    ...r.selected.map(row)];
  if (r.deferred.length)
    lines.push("", "## deferred", "", "| # | Score | Severity | Effort | SLA due | Title |",
      "|---|---|---|---|---|---|", ...r.deferred.map(row),
      ...(r.slaAtRisk ? ["", `${r.slaAtRisk} deferred item(s) overdue/due-soon: SLA at risk.`] : []));
  return lines.join("\n") + "\n";
}

function exceptionMd(r) {
  const lines = [`# risk acceptance: ${r.summary.covered}/${r.summary.uniqueReports} unique covered, ` +
    `${r.summary.expiringSoon} expiring soon, ${r.summary.expired} expired, ${r.summary.resurfaced} back in queue (as of ${r.asOf})`, ""];
  if (r.reminders.length) {
    lines.push("## reminders", "",
      ...r.reminders.map(x => `- ${x.status}: approved by ${mdCell(x.approvedBy)}, expires ${x.expiresAt} (${x.daysLeft}d) - ${mdCell(x.action)}`), "");
  }
  lines.push("## register", "",
    "| Status | Expires | Days left | Approved by | Report | Reason |",
    "|---|---|---|---|---|---|",
    ...r.entries.map(e => `| ${e.status} | ${e.expiresAt} | ${e.daysLeft} | ${mdCell(e.approvedBy)} | ` +
      `${mdCell(e.matches.map(m => "#" + m.index + " " + m.title).join("; ") || e.title || e.reportId || "(no match)")} | ${mdCell(e.reason)} |`));
  if (r.resurfaced.length)
    lines.push("", "## back in queue (acceptance expired)", "",
      ...r.resurfaced.map(q => `- #${q.index} ${q.score} ${q.severity} ${mdCell(q.title)}`));
  if (r.warnings.length) lines.push("", ...r.warnings.map(w => `- warning: ${mdCell(w)}`));
  if (r.errors.length) lines.push("", ...r.errors.map(e => `- invalid exception #${e.index}: ${mdCell(e.error)}`));
  return lines.join("\n") + "\n";
}

function trendMd(r) {
  const lines = [`# trend: ${r.direction} over ${r.snapshots} snapshots ` +
    `(unique ${r.overall.uniqueDelta >= 0 ? "+" : ""}${r.overall.uniqueDelta}, ` +
    `added ${r.overall.added}, gone ${r.overall.gone})`, "",
    "| Snapshot | As of | Unique | Critical | High | Overdue | Avg | 91-180d | 181+d | Unknown age |",
    "|---|---|---|---|---|---|---|---|---|---|",
    ...r.series.map(s => `| ${mdCell(s.label)} | ${s.asOf} | ${s.uniqueCount} | ` +
      `${s.severity.Critical} | ${s.severity.High} | ${s.sla.overdue} | ` +
      `${s.avgScore ?? "-"} | ${s.aging["91-180"]} | ${s.aging["181+"]} | ${s.aging.unknown} |`),
    "", "## steps", "",
    ...r.steps.map(s => `- ${mdCell(s.from)} -> ${mdCell(s.to)}: added ${s.added}, gone ${s.gone}, ` +
      `changed ${s.changed}, unique ${s.uniqueDelta >= 0 ? "+" : ""}${s.uniqueDelta}`)];
  if (r.oldest.length)
    lines.push("", "## oldest in latest snapshot", "",
      ...r.oldest.map(o => `- ${o.ageDays}d old, ${o.score} ${o.severity} #${o.index} ${mdCell(o.title)}`));
  if (r.signals.length)
    lines.push("", "signals: " + r.signals.map(s =>
      `${s.name} ${s.delta >= 0 ? "+" : ""}${s.delta} (${s.direction})`).join(", "));
  if (r.warnings.length) lines.push("", ...r.warnings.map(w => `- warning: ${mdCell(w)}`));
  return lines.join("\n") + "\n";
}

function qualityMd(r) {
  const lines = [`# report quality: avg ${r.avgQuality ?? "-"}, ${r.ready} ready, ` +
    `${r.needsInfo} needs-info, ${r.notReady} not-ready (ready line ${r.minReadyScore})`, "",
    "| # | Quality | Grade | Verdict | Missing | Title |",
    "|---|---|---|---|---|---|",
    ...r.results.map(x => `| ${x.index} | ${x.qualityScore} | ${x.grade} | ${x.verdict} | ` +
      `${mdCell(x.missing.join(", ") || "-")} | ${mdCell(x.title)} |`)];
  for (const x of r.results.filter(x => x.bounceBack))
    lines.push("", `## bounce-back for #${x.index}`, "", x.bounceBack);
  return lines.join("\n") + "\n";
}

function forecastMd(r) {
  const s = r.summary;
  const lines = [`# SLA forecast: ${s.overdue} overdue, ${s.dueWithin7} due within 7d, ` +
    `${s.dueWithinHorizon} more within ${r.horizonDays}d, ${s.beyondHorizon} beyond, ` +
    `${s.unknown} unknown (as of ${r.asOf}, horizon ${r.horizonDate})`, "",
    `if nothing gets fixed: ${s.overdueAtHorizon} overdue at the horizon. ` +
    (r.nextDue ? `next due #${r.nextDue.index} on ${r.nextDue.dueDate} (${r.nextDue.daysLeft}d).` : "nothing upcoming."),
    "", "| # | Days left | Due | Score | Severity | Bucket | Title |",
    "|---|---|---|---|---|---|---|",
    ...r.items.map(x => `| ${x.index} | ${x.daysLeft ?? "-"} | ${x.dueDate || "-"} | ${x.score} | ${x.severity} | ${x.bucket} | ${mdCell(x.title)} |`)];
  if (r.warnings.length) lines.push("", ...r.warnings.map(w => `- warning: ${mdCell(w)}`));
  return lines.join("\n") + "\n";
}

function componentRiskMd(r) {
  const lines = [`# component risk: ${r.summary.uniqueReports} unique reports on ` +
    `${r.summary.components} component(s), showing ${r.summary.shown}` +
    (r.asOf ? ` (as of ${r.asOf})` : " (overdue not judged, no --as-of)"), "",
    "| Component | Unique | Reports | Max | Avg | Overdue | Top report |",
    "|---|---|---|---|---|---|---|",
    ...r.components.map(g => `| ${mdCell(g.component)} | ${g.uniqueCount} | ${g.reports} | ` +
      `${g.maxScore} | ${g.avgScore} | ${g.overdue ?? "-"} | #${g.top.index} ${mdCell(g.top.title)} |`)];
  if (r.warnings.length) lines.push("", ...r.warnings.map(w => `- warning: ${mdCell(w)}`));
  return lines.join("\n") + "\n";
}

function exposureMd(r) {
  const lines = [`# exposure: ${r.summary.unguardedExport} unguarded export(s), ` +
    `${r.summary.openDoor} open-door, ${r.summary.exportedUnknown} exported-unknown ` +
    `of ${r.summary.uniqueReports} unique`, "",
    "| Combo | Count | Reports |", "|---|---|---|",
    ...r.combos.map(c => `| ${mdCell(c.label)} | ${c.count} | ${c.indices.map(i => "#" + i).join(", ") || "-"} |`),
    "", "## riskiest", "",
    "| # | Points | Score | Severity | Factors | Title |",
    "|---|---|---|---|---|---|",
    ...r.riskiest.map(x => `| ${x.index} | ${x.exposurePoints} | ${x.score} | ${x.severity} | ` +
      `${mdCell(x.factors.join("; ") || "-")} | ${mdCell(x.title)} |`)];
  if (r.warnings.length) lines.push("", ...r.warnings.map(w => `- warning: ${mdCell(w)}`));
  return lines.join("\n") + "\n";
}

function notifyMd(r) {
  const lines = [`# notifications: ${r.summary.notified} of ${r.summary.uniqueReports} unique ` +
    `at ${r.minSeverity}+, ${r.summary.owners} payload(s), ${r.summary.filteredOut} filtered out ` +
    `(${r.channel}${r.asOf ? ", as of " + r.asOf : ""})`, ""];
  for (const x of r.payloads)
    lines.push(`## ${mdCell(x.owner)} (${x.count})`, "", "```", x.text, "```", "");
  if (r.warnings.length) lines.push(...r.warnings.map(w => `- warning: ${mdCell(w)}`));
  return lines.join("\n") + "\n";
}

function jiraDiffMd(r) {
  const s = r.summary;
  const lines = [`# jira update diff: ${s.create} to create, ${s.update} to update, ` +
    `${s.unchanged} unchanged, ${s.notInBatch} not in batch, ` +
    `${s.duplicateExisting} possible duplicate(s)${r.asOf ? " (as of " + r.asOf + ")" : ""}`, ""];
  if (r.create.length) lines.push("## create", "",
    ...r.create.map(q => `- ${q.severity} ${q.score} ${mdCell(q.proposed.summary)} ` +
      `(priority ${q.proposed.priority}${q.proposed.assignee ? ", assignee " + mdCell(q.proposed.assignee) : ""})`), "");
  if (r.update.length) lines.push("## update", "",
    ...r.update.flatMap(q => [`- ${mdCell(q.jiraKey || "(no key)")} ${q.severity} ${q.score} ${mdCell(q.title)}`,
      ...q.changes.map(c => `  - ${c.field}: ${mdCell(Array.isArray(c.from) ? c.from.join(", ") : c.from ?? "(unset)")} -> ${mdCell(Array.isArray(c.to) ? c.to.join(", ") : c.to)}`)]), "");
  if (r.unchanged.length) lines.push("## unchanged", "",
    ...r.unchanged.map(q => `- ${mdCell(q.jiraKey || "(no key)")} ${mdCell(q.title)}`), "");
  if (r.notInBatch.length) lines.push("## not in this batch (not proof of fix)", "",
    ...r.notInBatch.map(q => `- ${mdCell(q.jiraKey || "(no key)")} ${mdCell(q.title || "(untitled)")}`), "");
  if (r.duplicateExisting.length) lines.push("## possible duplicates in Jira", "",
    ...r.duplicateExisting.map(q => `- ${mdCell(q.jiraKey || "(no key)")} ${mdCell(q.title || "(untitled)")}: ${mdCell(q.suggestion)}`), "");
  if (r.warnings.length) lines.push(...r.warnings.map(w => `- warning: ${mdCell(w)}`));
  return lines.join("\n") + "\n";
}

function mergePlanMd(r) {
  const s = r.summary;
  const lines = [`# duplicate merge plan: ${s.clusters} cluster(s), ` +
    `${s.reportsToClose} report(s) to close, ${s.singletons} singleton(s), ` +
    `${s.fieldsFilled} field(s) filled${r.asOf ? " (as of " + r.asOf + ")" : ""}`, ""];
  for (const p of r.plans) {
    lines.push(`## keep #${p.canonical.index} ${p.canonical.severity} ${p.canonical.score} ${mdCell(p.canonical.title)}` +
      (p.mergedScore !== null ? ` -> merged ${p.mergedSeverity} ${p.mergedScore} (${p.scoreDelta >= 0 ? "+" : ""}${p.scoreDelta})` : ""), "",
      ...p.members.map(m => `- ${m.canonical ? "keep" : "close"} #${m.index} ${m.severity} ${m.score} ${mdCell(m.title)}`));
    if (p.filledFrom.length)
      lines.push("", "filled from cluster mates: " +
        p.filledFrom.map(f => `${f.field} (from #${f.fromIndex})`).join(", "));
    if (p.conflicts.length)
      lines.push("", ...p.conflicts.map(c => `- conflict ${c.field}: ` +
        c.values.map(v => `${JSON.stringify(v.value)} (#${v.indices.join(", #")})`).join(" vs ") +
        `, kept ${JSON.stringify(c.kept)}`));
    if (p.closeDrafts.length)
      lines.push("", ...p.closeDrafts.map(d => `> #${d.index}: ${mdCell(d.text)}`));
    lines.push("");
  }
  if (!r.plans.length) lines.push("no duplicate clusters. nothing to merge.", "");
  if (r.warnings.length) lines.push(...r.warnings.map(w => `- warning: ${mdCell(w)}`));
  return lines.join("\n") + "\n";
}

function redactionMd(r) {
  const s = r.summary;
  const lines = [`# redaction check: ${s.byVerdict["do-not-share"]} do-not-share, ` +
    `${s.byVerdict.review} review, ${s.byVerdict.shareable} shareable ` +
    `(${s.findings} finding(s) in ${s.scanned} report(s))`, ""];
  for (const x of r.results) {
    lines.push(`## #${x.index} ${x.verdict}: ${mdCell(x.title)}`);
    for (const f of x.findings)
      lines.push(`- ${f.severity} ${f.type} in ${f.field}: ${mdCell(f.masked)} - ${mdCell(f.hint)}`);
    lines.push("");
  }
  if (r.warnings.length) lines.push(...r.warnings.map(w => `- warning: ${mdCell(w)}`));
  return lines.join("\n") + "\n";
}

function siblingMd(r) {
  const s = r.summary;
  const lines = [`# sibling patterns: ${s.groups} group(s), ` +
    `${s.reportsInGroups} of ${s.uniqueReports} unique report(s) in a group` +
    (r.asOf ? ` (as of ${r.asOf})` : ""), ""];
  for (const p of r.patterns) {
    lines.push(`## ${p.componentClass} / ${p.cwe.id} ${mdCell(p.cwe.name)} ` +
      `(${p.size} reports, ${p.distinctComponents} component(s), max ${p.maxScore})`, "",
      ...p.members.map(m => `- #${m.index} ${m.severity} ${m.score} ${mdCell(m.title)}` +
        (m.component ? ` (${mdCell(m.component)})` : "")));
    if (p.sharedConcepts.length)
      lines.push("", "shared concepts: " +
        p.sharedConcepts.map(c => `${c.concept} x${c.count}`).join(", "));
    lines.push("", mdCell(p.auditHint), "");
  }
  if (!r.patterns.length) lines.push("no pattern groups at this floor.", "");
  if (r.warnings.length) lines.push(...r.warnings.map(w => `- warning: ${mdCell(w)}`));
  return lines.join("\n") + "\n";
}

function bulkPreviewMd(r) {
  const s = r.summary;
  const lines = [`# jira bulk preview: would create ${s.wouldCreate}, ` +
    `held ${s.held} of ${s.reports} report(s)` +
    (r.projectKey ? ` in ${r.projectKey}` : " (no project key)") +
    (r.asOf ? `, as of ${r.asOf}` : ""), "", "## would create", ""];
  for (const w of r.wouldCreate)
    lines.push(`- #${w.index} ${w.severity} ${w.score} ${mdCell(w.summary)}` +
      ` [${w.priority}]` + (w.clusterSize > 1 ? ` (cluster of ${w.clusterSize})` : ""));
  if (!r.wouldCreate.length) lines.push("- nothing");
  lines.push("", "## held", "");
  for (const h of r.held)
    lines.push(`- #${h.index} ${mdCell(h.title)}: ${h.reasons.map(mdCell).join("; ")}`);
  if (!r.held.length) lines.push("- nothing");
  if (r.warnings.length) lines.push("", ...r.warnings.map(w => `- warning: ${mdCell(w)}`));
  return lines.join("\n") + "\n";
}

const [cmd, ...rest] = process.argv.slice(2);
if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
  process.stdout.write(HELP);
  process.exit(cmd ? 0 : 2);
}
if (cmd !== "batch" && cmd !== "score" && cmd !== "trend") fail(`unknown command: ${cmd}\n\n${HELP}`, 2);

let file = null, asOf, format = "json", example = false;
let compareFile = null, asOfBefore, asOfAfter, threshold, includeSuppressed = false;
let keepDuplicates = false, includeClosed = false, projectKey;
let ownersFile = null, capacity, exceptionsFile = null, quality = false;
let slaForecastFlag = false, horizonDays;
let componentRiskFlag = false, topN;
let exposureFlag = false;
let notifyFlag = false, channel, minSeverity, maxPerOwner;
let jiraDiffFile = null;
let mergePlanFlag = false;
let redactionFlag = false;
let siblingsFlag = false, minGroup;
let bulkFlag = false, existingFile = null, minQuality;
for (let i = 0; i < rest.length; i++) {
  const a = rest[i];
  if (a === "--as-of") asOf = rest[++i] ?? fail("--as-of needs a date", 2);
  else if (a === "--format") format = rest[++i] ?? fail("--format needs json|md|csv", 2);
  else if (a === "--example") example = true;
  else if (a === "--compare") compareFile = rest[++i] ?? fail("--compare needs a before file", 2);
  else if (a === "--as-of-before") asOfBefore = rest[++i] ?? fail("--as-of-before needs a date", 2);
  else if (a === "--as-of-after") asOfAfter = rest[++i] ?? fail("--as-of-after needs a date", 2);
  else if (a === "--threshold") threshold = rest[++i] ?? fail("--threshold needs a number 0-1", 2);
  else if (a === "--include-suppressed") includeSuppressed = true;
  else if (a === "--keep-duplicates") keepDuplicates = true;
  else if (a === "--include-closed") includeClosed = true;
  else if (a === "--project-key") projectKey = rest[++i] ?? fail("--project-key needs a Jira project key", 2);
  else if (a === "--owners") ownersFile = rest[++i] ?? fail("--owners needs an owners.json file", 2);
  else if (a === "--capacity") capacity = rest[++i] ?? fail("--capacity needs effort points", 2);
  else if (a === "--exceptions") exceptionsFile = rest[++i] ?? fail("--exceptions needs an exceptions.json file", 2);
  else if (a === "--quality") quality = true;
  else if (a === "--sla-forecast") slaForecastFlag = true;
  else if (a === "--horizon-days") horizonDays = rest[++i] ?? fail("--horizon-days needs a number of days", 2);
  else if (a === "--component-risk") componentRiskFlag = true;
  else if (a === "--top") topN = rest[++i] ?? fail("--top needs a number of rows", 2);
  else if (a === "--exposure") exposureFlag = true;
  else if (a === "--notify") notifyFlag = true;
  else if (a === "--channel") channel = rest[++i] ?? fail("--channel needs slack|generic", 2);
  else if (a === "--min-severity") minSeverity = rest[++i] ?? fail("--min-severity needs a severity", 2);
  else if (a === "--max-per-owner") maxPerOwner = rest[++i] ?? fail("--max-per-owner needs a number", 2);
  else if (a === "--jira-diff") jiraDiffFile = rest[++i] ?? fail("--jira-diff needs an existing.json file", 2);
  else if (a === "--merge-plan") mergePlanFlag = true;
  else if (a === "--redaction-check") redactionFlag = true;
  else if (a === "--siblings") siblingsFlag = true;
  else if (a === "--min-group") minGroup = rest[++i] ?? fail("--min-group needs a number", 2);
  else if (a === "--bulk-preview") bulkFlag = true;
  else if (a === "--existing") existingFile = rest[++i] ?? fail("--existing needs an existing.json file", 2);
  else if (a === "--min-quality") minQuality = rest[++i] ?? fail("--min-quality needs a number 0-100", 2);
  else if (a.startsWith("--")) fail(`unknown option: ${a}`, 2);
  else if (!file) file = a;
  else fail(`unexpected argument: ${a}`, 2);
}
if (example && cmd !== "batch") fail("--example only works with batch", 2);
if (example && file) fail("--example takes no file, drop one of them", 2);
if (!file && !example)
  fail(`${cmd} needs a file (or - for stdin${cmd === "batch" ? ", or --example" : ""})`, 2);
if (!["json", "md", "csv", "sarif", "jira-csv", "report"].includes(format)) fail(`invalid --format: ${format} (json|md|csv|sarif|jira-csv|report)`, 2);
if (cmd === "score" && format !== "json")
  fail("score only outputs json (batch --format sarif/jira-csv exports a batch)", 2);
if (cmd === "trend" && !["json", "md"].includes(format))
  fail("trend outputs json or md", 2);
if (cmd === "trend" && asOf)
  fail("trend snapshots carry their own asOf each, drop --as-of", 2);
if (compareFile && cmd !== "batch") fail("--compare only works with batch", 2);
if (includeSuppressed && cmd !== "batch") fail("--include-suppressed only works with batch (SARIF input)", 2);
if ((format === "sarif" || format === "jira-csv" || format === "report" || ownersFile || capacity !== undefined || exceptionsFile || quality || slaForecastFlag || componentRiskFlag || exposureFlag || notifyFlag || jiraDiffFile || mergePlanFlag || redactionFlag || siblingsFlag || bulkFlag) && compareFile)
  fail(`--format ${format} exports one batch, --compare diffs two: drop one`, 2);
if (keepDuplicates && format !== "sarif" && format !== "jira-csv")
  fail("--keep-duplicates only applies to --format sarif/jira-csv", 2);
if (includeClosed && cmd !== "batch")
  fail("--include-closed only works with batch (CSV input)", 2);
if (projectKey && format !== "jira-csv" && !bulkFlag)
  fail("--project-key only applies to --format jira-csv / --bulk-preview", 2);
if ((ownersFile || capacity !== undefined || exceptionsFile || quality || slaForecastFlag || componentRiskFlag || exposureFlag || notifyFlag || jiraDiffFile || mergePlanFlag || redactionFlag || siblingsFlag || bulkFlag) && cmd !== "batch")
  fail("--owners/--capacity/--exceptions/--quality/--sla-forecast/--component-risk/--exposure/--notify/--jira-diff/--merge-plan/--redaction-check/--siblings only work with batch", 2);
{
  const modes = [capacity !== undefined, exceptionsFile, quality,
    slaForecastFlag, componentRiskFlag, exposureFlag, notifyFlag,
    jiraDiffFile, mergePlanFlag, redactionFlag, siblingsFlag, bulkFlag].filter(Boolean).length;
  if (modes > 1 || (ownersFile && modes === 0 ? false :
      ownersFile && !notifyFlag && !jiraDiffFile && modes > 0))
    fail("--owners assigns (or groups --notify / --jira-diff), --capacity plans, --exceptions checks the register, --quality grades reports, --sla-forecast forecasts breaches, --component-risk ranks components, --exposure counts reachability, --notify builds payloads, --jira-diff diffs Jira, --merge-plan plans merges, --redaction-check scans for secrets, --siblings groups patterns: one at a time, --owners with --notify/--jira-diff excepted", 2);
}
if ((channel !== undefined || minSeverity !== undefined || maxPerOwner !== undefined) && !notifyFlag)
  fail("--channel/--min-severity/--max-per-owner only apply to --notify", 2);
if ((quality || slaForecastFlag || componentRiskFlag || exposureFlag || notifyFlag || jiraDiffFile || mergePlanFlag || redactionFlag || siblingsFlag || bulkFlag) && format === "report")
  fail("--quality/--sla-forecast/--component-risk/--exposure/--notify/--jira-diff/--merge-plan/--redaction-check/--siblings grade/forecast/rank/count/notify/diff/merge/scan/group, --format report writes the weekly: drop one", 2);
if ((ownersFile || capacity !== undefined || exceptionsFile || quality || slaForecastFlag || componentRiskFlag || exposureFlag || notifyFlag || jiraDiffFile || mergePlanFlag || redactionFlag || siblingsFlag || bulkFlag) && !["json", "md"].includes(format))
  fail("--owners/--capacity/--exceptions/--quality/--sla-forecast/--component-risk/--exposure/--notify/--jira-diff/--merge-plan/--redaction-check/--siblings output json or md", 2);
if (slaForecastFlag && !asOf)
  fail("--sla-forecast needs --as-of YYYY-MM-DD (forecast from a date you pass, not the clock)", 2);
if (existingFile && !bulkFlag)
  fail("--existing only applies to --bulk-preview (diffing is --jira-diff)", 2);
if (minQuality !== undefined && !bulkFlag)
  fail("--min-quality only applies to --bulk-preview", 2);
if (minQuality !== undefined && !(Number(minQuality) >= 0 && Number(minQuality) <= 100))
  fail(`invalid --min-quality: ${minQuality} (0-100)`, 2);
if (minGroup !== undefined && !siblingsFlag)
  fail("--min-group only applies to --siblings", 2);
if (minGroup !== undefined && !(Number(minGroup) >= 2))
  fail(`invalid --min-group: ${minGroup} (group size, >= 2)`, 2);
if (horizonDays !== undefined && !slaForecastFlag)
  fail("--horizon-days only applies to --sla-forecast", 2);
if (horizonDays !== undefined && !(Number(horizonDays) >= 0))
  fail(`invalid --horizon-days: ${horizonDays} (days, >= 0)`, 2);
if (topN !== undefined && !componentRiskFlag)
  fail("--top only applies to --component-risk", 2);
if (topN !== undefined && !(Number(topN) >= 1))
  fail(`invalid --top: ${topN} (rows, >= 1)`, 2);
if (exceptionsFile && !asOf)
  fail("--exceptions needs --as-of YYYY-MM-DD (expiry is judged against a date you pass, not the clock)", 2);
if (capacity !== undefined && !(Number(capacity) > 0))
  fail(`invalid --capacity: ${capacity} (effort points, > 0)`, 2);
if (!compareFile && cmd !== "trend" && (asOfBefore || asOfAfter || threshold !== undefined))
  fail("--as-of-before/--as-of-after/--threshold need --compare (or trend for --threshold)", 2);
if (cmd === "trend" && (asOfBefore || asOfAfter))
  fail("--as-of-before/--as-of-after are --compare options, trend snapshots carry asOf", 2);
if (threshold !== undefined && !Number.isFinite(Number(threshold)))
  fail(`invalid --threshold: ${threshold} (number 0-1)`, 2);
if (file === "-" && compareFile === "-")
  fail("stdin can only feed one side of --compare, put the other in a file", 2);

// --example 就是 demo 那 5 份乱报告。第一次用的人不用先找文件、
// 不用自己编数据，跑一遍就知道队列长啥样。
const input = example
  ? parseInput(readFileSync(new URL("../demo/reports.json", import.meta.url), "utf8"), "demo/reports.json")
  : readInput(file);
const { data, lineErrors, indexMap } = input;
// SARIF log 长这样：对象 + runs 数组。version 不对也先认成 SARIF，
// 让 importSarif 给明确的版本错误，别当普通报告打分。
const isSarif = (d) => !!d && typeof d === "object" && !Array.isArray(d) &&
  Array.isArray(d.runs) &&
  ("version" in d || "$schema" in d || !!d.runs[0]?.tool || !!d.runs[0]?.results);
try {
  if (cmd === "trend") {
    const snapshots = Array.isArray(data) ? data : data?.snapshots;
    if (!Array.isArray(snapshots))
      fail("trend input must be a JSON array of {label, asOf, reports} snapshots, or {\"snapshots\": [...]}");
    const out = trendReport({ snapshots,
      ...(threshold !== undefined ? { threshold: Number(threshold) } : {}) });
    process.stdout.write(format === "md" ? trendMd(out)
      : JSON.stringify(out, null, 2) + "\n");
    if (out.series.some(s => s.failed || s.dropped)) process.exit(1);
  } else if (cmd === "score") {
    if (isSarif(data))
      fail("that is a SARIF log, not one report: use vulntriage batch <file.sarif>");
    if (data && typeof data.csv === "string")
      fail("that is a CSV table, not one report: use vulntriage batch <file.csv>");
    if (!data || typeof data !== "object" || Array.isArray(data))
      fail("score input must be one report object (batch takes an array / JSONL)");
    const out = scoreVuln(asOf && data.asOf === undefined ? { ...data, asOf } : data);
    process.stdout.write(JSON.stringify(out, null, 2) + "\n");
  } else {
    // 一边输入归一：普通报告数组，或者 SARIF log 先导入成报告。
    // sarif 那边还留着 sources，index 能映射回原 result 位置。
    const sideOf = (d, what) => {
      if (isSarif(d)) {
        const imp = importSarif({ sarif: d, includeSuppressed });
        return { reports: imp.reports, sarif: imp, csv: null };
      }
      if (d && typeof d.csv === "string") {
        const imp = importCsv({ csv: d.csv, includeClosed });
        return { reports: imp.reports, sarif: null, csv: imp };
      }
      const reports = Array.isArray(d) ? d : d?.reports;
      if (!Array.isArray(reports))
        fail(`${what} input must be a JSON array, {"reports": [...]}, JSONL ` +
          "(one report object per line; name it .jsonl if it has just one line), " +
          "a SARIF 2.1.0 log, or a CSV table with a header row. " +
          "single report? use: vulntriage score <file>");
      return { reports, sarif: null, csv: null };
    };
    const afterSide = sideOf(data, "batch");
    const reports = afterSide.reports;
    if (compareFile) {
      // 主文件是 after（这周），--compare 指的是 before（上周）。
      // 两边都可以是 JSONL，行号映射跟 batch 一样：added/afterIndex
      // 指 after 文件的行，gone/beforeIndex 指 before 文件的行。
      const beforeInput = readInput(compareFile);
      const beforeSide = sideOf(beforeInput.data, "--compare");
      if (includeSuppressed && !beforeSide.sarif && !afterSide.sarif)
        fail("--include-suppressed only applies to SARIF input", 2);
      if (includeClosed && !beforeSide.csv && !afterSide.csv)
        fail("--include-closed only applies to CSV input", 2);
      const out = compareBatches({ before: beforeSide.reports,
        after: reports, ...(asOf ? { asOf } : {}),
        ...(asOfBefore ? { asOfBefore } : {}),
        ...(asOfAfter ? { asOfAfter } : {}),
        ...(threshold !== undefined ? { threshold: Number(threshold) } : {}) });
      const remapSide = (side, inp, imp) => {
        // CSV 那边 error index 指表格行，坏行（rowErrors）也并
        // 进 errors，failed 才对得上清单长度
        const remap = (i) => inp.indexMap?.[i] ?? imp?.sources[i]?.row ?? i;
        for (const e of side.errors) e.index = remap(e.index);
        const extra = [...inp.lineErrors,
          ...(imp?.rowErrors || []).map(e =>
            ({ index: e.row, title: "(csv row)", error: e.error }))];
        if (extra.length || inp.indexMap || imp) {
          side.errors = [...side.errors, ...extra]
            .sort((a, b) => a.index - b.index);
          side.failed = side.errors.length;
        }
      };
      remapSide(out.before, beforeInput, beforeSide.csv);
      remapSide(out.after, input, afterSide.csv);
      // SARIF 那边 index 指原 log 里的 result 位置（跳过的也算数），
      // 跟 JSONL 指行号一个道理：回去能找到那一条。
      const rb = (i) => beforeInput.indexMap?.[i] ??
        beforeSide.sarif?.sources[i]?.resultIndex ??
        beforeSide.csv?.sources[i]?.row ?? i;
      const ra = (i) => indexMap?.[i] ??
        afterSide.sarif?.sources[i]?.resultIndex ??
        afterSide.csv?.sources[i]?.row ?? i;
      for (const q of out.added) { q.index = ra(q.index); q.members = q.members.map(ra); }
      for (const q of out.gone) { q.index = rb(q.index); q.members = q.members.map(rb); }
      for (const c of [...out.changed, ...out.unchanged]) {
        c.beforeIndex = rb(c.beforeIndex); c.afterIndex = ra(c.afterIndex);
      }
      const fmtOf = (inp, side) => side.sarif ? "sarif" : side.csv ? "csv"
        : inp.indexMap ? "jsonl" : "json";
      if (fmtOf(beforeInput, beforeSide) !== "json" || fmtOf(input, afterSide) !== "json")
        out.inputFormats = { before: fmtOf(beforeInput, beforeSide),
          after: fmtOf(input, afterSide) };
      if (beforeSide.sarif || afterSide.sarif)
        out.sarifSkipped = { before: beforeSide.sarif?.skipped || null,
          after: afterSide.sarif?.skipped || null };
      if (beforeSide.csv || afterSide.csv)
        out.csvSkipped = { before: beforeSide.csv?.skipped || null,
          after: afterSide.csv?.skipped || null };
      process.stdout.write(format === "md" ? compareMd(out)
        : format === "csv" ? compareCsv(out)
        : JSON.stringify(out, null, 2) + "\n");
      const failed = out.before.failed + out.after.failed;
      const dropped = out.before.dropped + out.after.dropped;
      if (format === "csv" && (failed || dropped))
        process.stderr.write(`vulntriage: ${failed} report(s) failed to score, ` +
          `${dropped} non-report entries dropped (rerun with --format json for details)\n`);
      if (failed || dropped) process.exit(1);
    } else {
    if (includeSuppressed && !afterSide.sarif)
      fail("--include-suppressed only applies to SARIF input", 2);
    if (includeClosed && !afterSide.csv)
      fail("--include-closed only applies to CSV input", 2);
    if (format === "report" || ownersFile || capacity !== undefined || exceptionsFile || quality || slaForecastFlag || componentRiskFlag || exposureFlag || notifyFlag || jiraDiffFile || mergePlanFlag || redactionFlag || siblingsFlag || bulkFlag) {
      let owners, exceptions, existing;
      if (ownersFile) {
        try { owners = JSON.parse(readFileSync(ownersFile, "utf8")); }
        catch (e) { fail(`cannot read owners file ${ownersFile}: ${e.message}`); }
      }
      if (exceptionsFile) {
        try {
          const parsed = JSON.parse(readFileSync(exceptionsFile, "utf8"));
          exceptions = Array.isArray(parsed) ? parsed : parsed?.exceptions;
        } catch (e) { fail(`cannot read exceptions file ${exceptionsFile}: ${e.message}`); }
        if (!Array.isArray(exceptions))
          fail(`exceptions file ${exceptionsFile} must be a JSON array or {"exceptions": [...]}`);
      }
      if (jiraDiffFile || existingFile) {
        try {
          const parsed = JSON.parse(readFileSync(jiraDiffFile || existingFile, "utf8"));
          existing = Array.isArray(parsed) ? parsed : parsed?.existing;
        } catch (e) { fail(`cannot read existing file ${jiraDiffFile || existingFile}: ${e.message}`); }
        if (!Array.isArray(existing))
          fail(`existing file ${jiraDiffFile || existingFile} must be a JSON array or {"existing": [...]}`);
      }
      const out = format === "report"
        ? exportReport({ reports, ...(asOf ? { asOf } : {}) })
        : bulkFlag
          ? jiraBulkPreview({ reports, ...(existing ? { existing } : {}),
              ...(projectKey ? { projectKey } : {}),
              ...(minQuality !== undefined ? { minQuality: Number(minQuality) } : {}),
              ...(asOf ? { asOf } : {}) })
        : siblingsFlag
          ? siblingPatterns({ reports, ...(asOf ? { asOf } : {}),
              ...(minGroup !== undefined ? { minGroupSize: Number(minGroup) } : {}) })
        : redactionFlag
          ? redactionCheck({ reports })
        : mergePlanFlag
          ? duplicateMergePlan({ reports, ...(asOf ? { asOf } : {}) })
        : jiraDiffFile
          ? jiraUpdateDiff({ reports, existing,
              ...(ownersFile ? { owners } : {}), ...(asOf ? { asOf } : {}) })
        : notifyFlag
          ? notificationPayloads({ reports, ...(ownersFile ? { owners } : {}),
              ...(asOf ? { asOf } : {}), ...(channel ? { channel } : {}),
              ...(minSeverity ? { minSeverity } : {}),
              ...(maxPerOwner !== undefined ? { maxPerOwner: Number(maxPerOwner) } : {}) })
        : ownersFile
          ? routeOwners({ reports, owners, ...(asOf ? { asOf } : {}) })
          : exceptionsFile
            ? exceptionRegister({ reports, exceptions, asOf })
            : quality
              ? triageQuality({ reports })
              : slaForecastFlag
                ? slaForecast({ reports, asOf,
                    ...(horizonDays !== undefined ? { horizonDays: Number(horizonDays) } : {}) })
                : componentRiskFlag
                  ? componentRisk({ reports, ...(asOf ? { asOf } : {}),
                      ...(topN !== undefined ? { topN: Number(topN) } : {}) })
                  : exposureFlag
                    ? exposureSummary({ reports, ...(asOf ? { asOf } : {}) })
              : planFixSprint({ reports, capacity: Number(capacity), ...(asOf ? { asOf } : {}) });
      // index 指回原文件，跟队列输出一个口径（report 是整篇 markdown，
      // 里面的 # 指 batch 顺序，JSONL/CSV 输入时以 json 输出为准）
      const remap = (i) => indexMap?.[i] ??
        afterSide.sarif?.sources[i]?.resultIndex ??
        afterSide.csv?.sources[i]?.row ?? i;
      for (const list of [out.assignments, out.unassignedList, out.selected, out.deferred, out.covered, out.resurfaced, out.uncovered, out.items, out.create, out.update, out.unchanged])
        for (const q of list || []) {
          q.index = remap(q.index);
          q.duplicateIndices = (q.duplicateIndices || []).map(remap);
        }
      for (const e of out.errors || []) e.index = remap(e.index);
      if (out.nextDue) out.nextDue.index = remap(out.nextDue.index);
      for (const x of out.riskiest || []) {
        x.index = remap(x.index);
        x.duplicateIndices = (x.duplicateIndices || []).map(remap);
      }
      for (const c of out.combos || []) c.indices = c.indices.map(remap);
      for (const g of out.components || []) {
        g.indices = g.indices.map(remap);
        if (g.top) g.top.index = remap(g.top.index);
      }
      for (const x of out.results || []) x.index = remap(x.index);
      for (const x of [...(out.wouldCreate || []), ...(out.held || [])])
        x.index = remap(x.index);
      for (const x of out.payloads || []) x.indices = x.indices.map(remap);
      for (const p of out.patterns || [])
        for (const m of p.members) {
          m.index = remap(m.index);
          m.duplicateIndices = (m.duplicateIndices || []).map(remap);
        }
      for (const p of out.plans || []) {
        p.canonical.index = remap(p.canonical.index);
        for (const m of p.members) m.index = remap(m.index);
        for (const f of p.filledFrom) f.fromIndex = remap(f.fromIndex);
        for (const c of p.conflicts)
          for (const v of c.values) v.indices = v.indices.map(remap);
        for (const d of p.closeDrafts) d.index = remap(d.index);
      }
      for (const e of out.entries || [])
        for (const m of e.matches) m.index = remap(m.index);
      for (const r of out.reminders || []) r.matches = r.matches.map(remap);
      process.stdout.write(format === "report" ? out.markdown
        : format === "md" ? (bulkFlag ? bulkPreviewMd(out)
          : siblingsFlag ? siblingMd(out)
          : redactionFlag ? redactionMd(out)
          : mergePlanFlag ? mergePlanMd(out)
          : jiraDiffFile ? jiraDiffMd(out)
          : notifyFlag ? notifyMd(out)
          : ownersFile ? routeMd(out)
          : exceptionsFile ? exceptionMd(out)
          : quality ? qualityMd(out)
          : slaForecastFlag ? forecastMd(out)
          : componentRiskFlag ? componentRiskMd(out)
          : exposureFlag ? exposureMd(out)
          : notifyFlag ? notifyMd(out) : planMd(out))
        : JSON.stringify(out, null, 2) + "\n");
      const failed = (out.failed || 0) + lineErrors.length +
        (afterSide.csv?.rowErrors.length || 0);
      // quality 不打分、不失败，坏字段是它的输出不是错误
      if (failed || out.dropped) process.exit(1);
    } else if (format === "jira-csv") {
      // 表格进、Jira 表格出也行：导出的行就是队列顺序，
      // 重复折叠，失败计数走 stderr 不污染 CSV 本身
      const out = exportJiraCsv({ reports,
        ...(asOf ? { asOf } : {}), uniqueOnly: !keepDuplicates,
        ...(projectKey ? { projectKey } : {}) });
      process.stdout.write(out.csv);
      const rowFailed = afterSide.csv?.rowErrors.length || 0;
      const failed = out.failed + lineErrors.length + rowFailed;
      if (failed || out.dropped)
        process.stderr.write(`vulntriage: ${failed} report(s) failed to score, ` +
          `${out.dropped} non-report entries dropped, not in the CSV ` +
          `(rerun with --format json for details)\n`);
      if (out.duplicatesCollapsed)
        process.stderr.write(`vulntriage: ${out.duplicatesCollapsed} duplicate ` +
          `report(s) collapsed into their representative (--keep-duplicates exports all)\n`);
      if (failed || out.dropped) process.exit(1);
    } else if (format === "sarif") {
      // SARIF 进、SARIF 出时把 source 挂回 report，文件:行不许
      // 在导出时丢了。index 指回原文件：JSONL 指行号、SARIF 指
      // 原 result 位置，跟队列输出一个口径。
      const forExport = afterSide.sarif
        ? reports.map((r, i) => ({ ...r, source: afterSide.sarif.sources[i] }))
        : reports;
      const out = exportSarif({ reports: forExport,
        ...(asOf ? { asOf } : {}), uniqueOnly: !keepDuplicates });
      const remap = (i) => indexMap?.[i] ??
        afterSide.sarif?.sources[i]?.resultIndex ??
        afterSide.csv?.sources[i]?.row ?? i;
      for (const r of out.sarif.runs[0].results) {
        r.properties.index = remap(r.properties.index);
        if (r.properties.duplicateMembers)
          r.properties.duplicateMembers =
            r.properties.duplicateMembers.map(remap).sort((a, b) => a - b);
      }
      process.stdout.write(JSON.stringify(out.sarif, null, 2) + "\n");
      const failed = out.failed + lineErrors.length +
        (afterSide.csv?.rowErrors.length || 0);
      if (failed || out.dropped)
        process.stderr.write(`vulntriage: ${failed} report(s) failed to score, ` +
          `${out.dropped} non-report entries dropped, not in the SARIF log ` +
          `(rerun with --format json for details)\n`);
      if (out.duplicatesCollapsed)
        process.stderr.write(`vulntriage: ${out.duplicatesCollapsed} duplicate ` +
          `report(s) collapsed into their representative (--keep-duplicates exports all)\n`);
      if (failed || out.dropped) process.exit(1);
    } else {
    const out = afterSide.sarif
      ? importSarif({ sarif: data, includeSuppressed, ...(asOf ? { asOf } : {}) })
      : afterSide.csv
        ? importCsv({ csv: data.csv, includeClosed, ...(asOf ? { asOf } : {}) })
        : triageBatch({ reports, ...(asOf ? { asOf } : {}) });
    if (afterSide.csv) {
      // index 指表格行（表头第 1 行），回 spreadsheet 能找到；
      // 坏行并进 errors，failed 对得上清单
      const remap = (i) => out.sources[i]?.row ?? i;
      for (const q of out.queue) q.index = remap(q.index);
      for (const e of out.errors) e.index = remap(e.index);
      for (const d of out.duplicates) { d.a.index = remap(d.a.index); d.b.index = remap(d.b.index); }
      for (const c of out.clusters) {
        c.members = c.members.map(remap).sort((a, b) => a - b);
        c.representative = remap(c.representative);
      }
      out.errors = [...out.errors, ...out.rowErrors.map(e =>
        ({ index: e.row, title: "(csv row)", error: e.error }))]
        .sort((a, b) => a.index - b.index);
      out.failed = out.errors.length;
    }
    if (indexMap) {
      // JSONL 时 index 要指回原文件行号，不然报错说 #1 你回去找不到。
      // 队列/查重/簇里的下标一起映射，别只改一半。
      const remap = (i) => indexMap[i] ?? i;
      for (const q of out.queue) q.index = remap(q.index);
      for (const e of out.errors) e.index = remap(e.index);
      for (const d of out.duplicates) { d.a.index = remap(d.a.index); d.b.index = remap(d.b.index); }
      for (const c of out.clusters) {
        c.members = c.members.map(remap).sort((a, b) => a - b);
        c.representative = remap(c.representative);
      }
      out.errors = [...out.errors, ...lineErrors].sort((a, b) => a.index - b.index);
      out.failed = out.errors.length;
      out.inputFormat = "jsonl";
    }
    process.stdout.write(format === "md" ? batchMd(out)
      : format === "csv" ? batchCsv(out)
      : JSON.stringify(out, null, 2) + "\n");
    // csv 里塞不下失败清单，走 stderr 提一句，别污染表格本身
    if (format === "csv" && (out.failed || out.dropped))
      process.stderr.write(`vulntriage: ${out.failed} report(s) failed to score, ` +
        `${out.dropped} non-report entries dropped (rerun with --format json for details)\n`);
    // 有条目没打上分（或压根不是报告被丢了），退出码给 1，
    // 脚本能感知。输出照常给。
    if (out.failed || out.dropped) process.exit(1);
    }
    }
  }
} catch (e) {
  fail(String(e?.message || e));
}
