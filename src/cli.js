#!/usr/bin/env node
// 命令行入口。MCP 是给 agent 的，这个是给人用的：
// 一份 reports.json 进来，队列出去。json 给脚本，md 贴周报，
// csv 扔表格。零依赖，node 直接跑。
import { readFileSync } from "node:fs";
import { scoreVuln, triageBatch } from "./lib/triage.js";

const HELP = `vulntriage — score and rank Android vuln reports, locally

usage:
  vulntriage batch <reports.json|-> [--as-of YYYY-MM-DD] [--format json|md|csv]
  vulntriage score <report.json|-> [--as-of YYYY-MM-DD]
  vulntriage --help

reports.json is a JSON array of reports (or {"reports": [...]}).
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
    fail(`cannot read ${path}: ${e.message}`);
  }
  // 文件别太离谱。batch 上限 100 条，正常文件到不了 5MB，
  // 超了多半是拿错文件了，早报错比解析半天强。
  if (text.length > 5 * 1024 * 1024) fail("input over 5MB, wrong file?");
  try { return JSON.parse(text); }
  catch (e) { fail(`invalid JSON: ${e.message}`); }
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
    "",
    `severity: ${Object.entries(r.summary).map(([k, v]) => `${k} ${v}`).join(", ") || "none"}` +
      ` | SLA overdue ${r.slaSummary.overdue}, due soon ${r.slaSummary.dueSoon}, on track ${r.slaSummary.onTrack}, unknown ${r.slaSummary.unknown}` +
      (r.totalDuplicates ? ` | duplicate pairs ${r.totalDuplicates} in ${r.clusters.length} cluster(s)` : ""),
    "",
    "| # | score | severity | CVSS 3.1 | SLA due | status | title |",
    "|---|---|---|---|---|---|---|",
    ...r.queue.map((q) => `| ${q.index} | ${q.score} | ${q.severity} | ${q.cvss.baseScore.toFixed(1)} | ${q.sla?.dueDate || "-"} | ${q.sla?.status || "-"} | ${mdCell(q.title)} |`),
  ];
  if (r.errors.length) {
    lines.push("", "failed to score:");
    for (const e of r.errors) lines.push(`- #${e.index} ${mdCell(e.title)}: ${mdCell(e.error)}`);
  }
  return lines.join("\n") + "\n";
}

function batchCsv(r) {
  const head = ["index", "score", "severity", "cvss31", "cvss40", "componentClass",
    "slaDays", "slaDue", "slaStatus", "cwe", "title"];
  const rows = r.queue.map((q) => [q.index, q.score, q.severity,
    q.cvss.baseScore.toFixed(1), q.cvss40.baseScore.toFixed(1), q.componentClass,
    q.slaDays, q.sla?.dueDate || "", q.sla?.status || "",
    q.cwe.candidates.map((c) => c.id).join(" "), q.title].map(csvCell).join(","));
  return [head.join(","), ...rows].join("\n") + "\n";
}

const [cmd, ...rest] = process.argv.slice(2);
if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
  process.stdout.write(HELP);
  process.exit(cmd ? 0 : 2);
}
if (cmd !== "batch" && cmd !== "score") fail(`unknown command: ${cmd}\n\n${HELP}`, 2);

let file = null, asOf, format = "json";
for (let i = 0; i < rest.length; i++) {
  const a = rest[i];
  if (a === "--as-of") asOf = rest[++i] ?? fail("--as-of needs a date", 2);
  else if (a === "--format") format = rest[++i] ?? fail("--format needs json|md|csv", 2);
  else if (a.startsWith("--")) fail(`unknown option: ${a}`, 2);
  else if (!file) file = a;
  else fail(`unexpected argument: ${a}`, 2);
}
if (!file) fail(`${cmd} needs a file (or - for stdin)`, 2);
if (!["json", "md", "csv"].includes(format)) fail(`invalid --format: ${format} (json|md|csv)`, 2);
if (cmd === "score" && format !== "json") fail("score only outputs json", 2);

const data = readInput(file);
try {
  if (cmd === "score") {
    if (!data || typeof data !== "object" || Array.isArray(data))
      fail("score input must be one report object");
    const out = scoreVuln(asOf && data.asOf === undefined ? { ...data, asOf } : data);
    process.stdout.write(JSON.stringify(out, null, 2) + "\n");
  } else {
    const reports = Array.isArray(data) ? data : data?.reports;
    if (!Array.isArray(reports)) fail("batch input must be a JSON array or {\"reports\": [...]}");
    const out = triageBatch({ reports, ...(asOf ? { asOf } : {}) });
    process.stdout.write(format === "md" ? batchMd(out)
      : format === "csv" ? batchCsv(out)
      : JSON.stringify(out, null, 2) + "\n");
    // 有条目没打上分，退出码给 1，脚本能感知。输出照常给。
    if (out.failed) process.exit(1);
  }
} catch (e) {
  fail(String(e?.message || e));
}
