// 一条命令跑完一个早上：表格导入 -> 打分去重 -> 分派 ->
// 排期 -> 周报。数据是编的 inbox，细节别当真，形状是真的：
// 中英重复、已关闭的行、字段没填满，全在里面。
// 日期写死 2026-12-23，核心不读时钟，明天跑还是这个输出。
import { readFileSync } from "node:fs";
import { importCsv, routeOwners, planFixSprint, exportReport }
  from "../src/lib/triage.js";

const AS_OF = "2026-12-23";
const CAPACITY = 8;
const csv = readFileSync(new URL("./inbox.csv", import.meta.url), "utf8");
const owners = JSON.parse(
  readFileSync(new URL("./owners.json", import.meta.url), "utf8"));

// 1. 导入。Jira/HackerOne 导出的表格长这样。Duplicate 那行
//    跳过并计数，不静默吞。
const imp = importCsv({ csv, asOf: AS_OF });
console.log(`1. import: ${imp.totalRows} rows in, ${imp.imported} imported, ` +
  `skipped closed ${imp.skipped.closed}`);

// 2. 打分 + 去重已经在导入里做完了。通讯录那个洞中文报一次、
//    英文又报一次，折叠成一个唯一洞，代表带上重复下标。
console.log(`\n2. queue: ${imp.count} scored, ${imp.uniqueCount} unique, ` +
  `SLA overdue ${imp.slaSummary.overdue}, due soon ${imp.slaSummary.dueSoon}`);
for (const q of imp.queue)
  console.log(`   row ${q.source.row} ${q.severity} ${q.score}/100 ` +
    `CVSS 3.1 ${q.cvss.baseScore.toFixed(1)} / 4.0 ${q.cvss40.baseScore.toFixed(1)} ` +
    `${q.title}`);
for (const c of imp.clusters)
  console.log(`   duplicates: rows ${c.members.map(i => imp.sources[i].row).join(", ")} ` +
    `are one bug, representative row ${imp.sources[c.representative].row}`);

// 后面三步吃同一批 reports，不另算一套分。
const reports = imp.reports;

// 3. 分派。按组件类给人，default 池子按负载分，重复只分一次。
const routed = routeOwners({ reports, owners, asOf: AS_OF });
console.log(`\n3. owners: ${routed.assigned} assigned, ${routed.unassigned} unassigned`);
for (const a of routed.assignments)
  console.log(`   ${a.severity} ${a.score} -> ${a.owner} (${a.componentClass}) ${a.title}`);

// 4. 排期。这周 8 个 effort 点，逾期先、再按分数，
//    装不下的明说，SLA 要爆的标出来。
const plan = planFixSprint({ reports, capacity: CAPACITY, asOf: AS_OF });
console.log(`\n4. sprint: ${plan.usedEffort}/${plan.capacity} effort, ` +
  `${plan.selectedCount} in, ${plan.deferredCount} deferred, ` +
  `${plan.slaAtRisk} SLA at risk`);
for (const q of plan.selected)
  console.log(`   in  ${q.severity} ${q.score} effort ${q.effort} ${q.title}`);
for (const q of plan.deferred)
  console.log(`   out ${q.severity} ${q.score} (${q.reason}) ${q.title}`);

// 5. 周报。markdown，贴 Confluence / Jira 评论都行。
//    这里只打头几行，全文 exportReport 自己拿。
const report = exportReport({ reports, asOf: AS_OF });
console.log(`\n5. weekly report: ${report.markdown.split("\n").length} lines markdown`);
console.log(report.markdown.split("\n").slice(0, 8).join("\n"));
console.log("   ...");
