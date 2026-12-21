import { scoreVuln, generateJiraIssue, triageBatch, findDuplicates } from "../src/lib/triage.js";
import reports from "./reports.json" with { type: "json" };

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
