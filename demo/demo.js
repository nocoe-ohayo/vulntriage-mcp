import { scoreVuln, generateJiraIssue, triageBatch, findDuplicates, compareBatches, importSarif, exportSarif, importCsv, exportJiraCsv, routeOwners, planFixSprint, exportReport } from "../src/lib/triage.js";
import reports from "./reports.json" with { type: "json" };
import { readFileSync } from "node:fs";
// .sarif 扩展名 node 的 json import 不认，老实读文件 parse
const sarifLog = JSON.parse(readFileSync(new URL("./results.sarif", import.meta.url), "utf8"));

// reports.json 是编的例子，细节别当真。但写得跟真收到的差不多：
// 中英混、字段缺、有人 impact 都没填。整齐的假报告测不出啥。
console.log("inbox: 5 reports, scored in the order they arrived\n");
reports.forEach((r, i) => {
  const s = scoreVuln(r);
  console.log(`[${i}] ${r.title}`);
  if (!r.impact || !r.exploitability)
    console.log(`    ${s.severity} ${s.score}/100 (impact/exploitability not filled in, defaults kicked in)`);
  else if (s.score >= 65)
    console.log(`    ${s.severity} ${s.score}/100, SLA ${s.slaDays}d, CVSS 3.1 ${s.cvss.baseScore.toFixed(1)}  ${s.cvss.vector}`);
  else
    console.log(`    ${s.severity} ${s.score}/100, CVSS 3.1 ${s.cvss.baseScore.toFixed(1)}, class ${s.componentClass}`);
  for (const w of s.warnings) console.log(`    warning: ${w}`);
});

// 队列就一行，看顺序就行。#0 和 #3 同分，排谁前面无所谓
const batch = triageBatch({ reports });
console.log("\nqueue:", batch.queue.map(q => `#${q.index} ${q.score}`).join(" > "),
  ` (${Object.entries(batch.summary).map(([k, v]) => `${k} ${v}`).join(", ")})`);
console.log("duplicates inside the batch:", batch.duplicates.length);

// 然后通讯录那个又来了一遍，英文的。token 几乎不重叠，看概念表能不能捞回来
const again = {
  title: "unguarded exported provider leaks contacts db",
  component: "com.example.contacts.ContactsProvider",
  summary: "second report, english this time. exported provider, no permission guard, contacts readable by any installed app",
};
console.log(`\nsame contacts bug filed again: "${again.title}"`);
for (const m of findDuplicates({ report: again, candidates: reports }).matches) {
  console.log(`  -> ${m.similarity} ${m.verdict}, matches [${m.index}] ${m.title}`);
  for (const sig of m.signals) console.log(`     ${sig}`);
}

// jira 草稿只打个头，后面 cvss derivation / remediation / verification
// 是模板话，全打出来屏幕就满了。真要看 generate-jira-issue 自己调
const top = reports[batch.queue[0].index];
const issue = generateJiraIssue(top);
const lines = issue.description.split("\n");
const head = lines.slice(0, lines.indexOf("## CVSS derivation"));
console.log(`\njira draft for [${batch.queue[0].index}], head only:`);
console.log(issue.summary, "| priority:", issue.priority, "| labels:", issue.labels.join(","));
console.log(head.join("\n").trimEnd());
console.log(`... +${lines.length - head.length} more lines (cvss derivation, remediation, verification)`);

// 一周后又来一批：zip slip 那条没了，通讯录那条查出还能提权，
// 静默安装被重复报了一份，新来个蓝牙的。compare 看净变化，
// 重复报告不许把"唯一洞"数字搅浑。
const lastWeek = reports.map(r => ({ ...r, reportedAt: "2026-12-01" }));
const thisWeek = [lastWeek[0], lastWeek[1], { ...lastWeek[1] },
  { ...lastWeek[2], privilegeEscalation: true }, lastWeek[4],
  { title: "bluetooth pairing bypass, no user confirmation",
    component: "com.example.bt.PairingService", impact: "high",
    exploitability: "poc", exported: true, permissionGuard: false,
    requiresUserInteraction: false, reportedAt: "2026-12-20" }];
const diff = compareBatches({ before: lastWeek, after: thisWeek,
  asOfBefore: "2026-12-08", asOfAfter: "2026-12-23" });
console.log(`\none week later, batch compare: unique ${diff.before.uniqueCount} -> ${diff.after.uniqueCount}` +
  ` (net ${diff.net.uniqueDelta >= 0 ? "+" : ""}${diff.net.uniqueDelta}),` +
  ` added ${diff.net.added}, gone ${diff.net.gone}, changed ${diff.net.changed}, unchanged ${diff.net.unchanged}`);
for (const q of diff.added) console.log(`  + [${q.index}] ${q.severity} ${q.score} ${q.title}`);
for (const q of diff.gone) console.log(`  - [${q.index}] ${q.severity} ${q.score} ${q.title} (gone, not proof of fix)`);
for (const c of diff.changed)
  console.log(`  ~ ${c.title}: score ${c.scoreBefore} -> ${c.scoreAfter},` +
    ` SLA ${c.slaStatusBefore} -> ${c.slaStatusAfter}, duplicates ${c.clusterSizeBefore} -> ${c.clusterSizeAfter}`);

// 扫描器那边吐的是 SARIF，不是 report 形状。直接导入排队：
// 被人压掉的（suppressed）和这次没出现的（absent）跳过并计数，
// 不静默吞。impact 从 security-severity/level 来，exploitability
// SARIF 里没有，就留空吃默认，completeness 会标出来。
const imp = importSarif({ sarif: sarifLog, asOf: "2026-12-23" });
console.log(`\nsarif import (${imp.drivers.join(", ")}): ${imp.totalResults} results, ` +
  `${imp.imported} imported, skipped suppressed ${imp.skipped.suppressed}, absent ${imp.skipped.absent}`);
for (const q of imp.queue)
  console.log(`  #${q.source.resultIndex} ${q.severity} ${q.score}/100 ${q.title} ` +
    `(${q.source.uri}:${q.source.line}, ${q.source.cwe.join(" ") || "no cwe tag"})`);

// 反方向也行：人工报的这批导出成 SARIF，喂 GitHub code scanning。
// 重复的折叠成一条，fingerprint 稳定，导出去再 import 回来
// 还是同一批洞。没文件位置的报告不编路径，组件名当 logical。
const exported = exportSarif({ reports });
const expRun = exported.sarif.runs[0];
console.log(`\nsarif export: ${exported.exported} results, ` +
  `${expRun.tool.driver.rules.length} rules ` +
  `(${expRun.tool.driver.rules.map(r => r.id).join(", ")})`);
for (const r of expRun.results)
  console.log(`  ${r.level} ${r.ruleId} score ${r.properties.score} ` +
    `security-severity ${r.properties["security-severity"]} ${r.message.text.split("\n")[0]}`);
console.log(`  roundtrip import: ${importSarif({ sarif: exported.sarif }).imported} back in`);

// triage 的人手里最多的其实是表格。Jira 导出的 issue 列表
// 直接排队：Summary 是标题，Duplicate 那行跳过并计数，
// 队列 index 是表格行号，回 spreadsheet 能找到。
const jiraCsv = [
  "Issue key,Summary,Description,Status,Priority,Created,Component/s",
  'SEC-1,"Exported provider, leaks contacts","any app can read contacts",Open,High,23/Dec/26,com.example.ContactsProvider',
  "SEC-2,old duplicate,,Duplicate,Low,2026-01-01,",
  "SEC-3,silent install no signature check,,In Progress,Highest,2026-12-20,com.example.InstallService",
].join("\n");
const csvImp = importCsv({ csv: jiraCsv, asOf: "2026-12-30" });
console.log(`\ncsv import (jira export): ${csvImp.totalRows} rows, ${csvImp.imported} imported, ` +
  `skipped closed ${csvImp.skipped.closed}`);
for (const q of csvImp.queue)
  console.log(`  row ${q.source.row} ${q.severity} ${q.score}/100 ${q.title}`);

// 反方向：队列吐成 Jira CSV importer 的文件，一行一张单，
// 批量建单不用一张张 generate-jira-issue。只打表头和行数，
// description 太长不全打。
const jiraOut = exportJiraCsv({ reports, projectKey: "SEC" });
console.log(`\njira-csv export: ${jiraOut.exported} rows, ` +
  `${jiraOut.duplicatesCollapsed} duplicates collapsed`);
console.log("  " + jiraOut.csv.split("\n")[0]);
console.log(`  roundtrip import: ${importCsv({ csv: jiraOut.csv }).imported} back in`);

// 队列排完还有三件事：归谁、这周修哪些、周报怎么写。
const routed = routeOwners({ reports, asOf: "2026-12-23",
  owners: { "installer-ota": "alice", "content-provider": "bob",
    default: ["carol", "dave"] } });
console.log(`\nroute owners: ${routed.assigned} assigned, ${routed.unassigned} unassigned`);
for (const a of routed.assignments)
  console.log(`  #${a.index} ${a.severity} ${a.score} -> ${a.owner} (${a.componentClass})`);
const plan = planFixSprint({ reports, capacity: 8, asOf: "2026-12-23" });
console.log(`\nsprint plan: ${plan.usedEffort}/${plan.capacity} effort, ` +
  `${plan.selectedCount} in, ${plan.deferredCount} deferred, ${plan.slaAtRisk} SLA at risk`);
for (const q of plan.selected)
  console.log(`  in  #${q.index} ${q.severity} ${q.score} effort ${q.effort}`);
for (const q of plan.deferred)
  console.log(`  out #${q.index} ${q.severity} ${q.score} (${q.reason})`);
const report = exportReport({ reports, asOf: "2026-12-23" });
console.log(`\nmarkdown report: ${report.markdown.split("\n").length} lines, ` +
  `${report.uniqueCount} unique of ${report.count}`);
console.log(report.markdown.split("\n").slice(0, 6).join("\n"));
