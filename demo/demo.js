import { scoreVuln, generateJiraIssue, triageBatch, findDuplicates } from "../src/lib/triage.js";
import reports from "./reports.json" with { type: "json" };
console.log("=== VulnTriage demo (synthetic reports) ===\n");
for (const r of reports) {
  const s = scoreVuln(r);
  console.log(`${r.title}\n  -> ${s.severity} ${s.score}/100, SLA ${s.slaDays}d, class ${s.componentClass}`);
  console.log(`     CVSS 3.1 ${s.cvss.baseScore.toFixed(1)} ${s.cvss.baseSeverity}  ${s.cvss.vector}`);
}
console.log("\n=== Ranked queue ===");
const batch = triageBatch({ reports });
console.log(JSON.stringify(batch.summary));
console.log("likely duplicates in batch:", batch.duplicates.length);
console.log("\n=== Duplicate check (same bug, reworded) ===");
const reworded = {
  title: "Exported ContactsProvider without permission guard exposes contacts database",
  component: "com.example.contacts.ContactsProvider",
  summary: "Any installed app can read contacts through the unguarded exported provider.",
};
for (const m of findDuplicates({ report: reworded, candidates: reports }).matches)
  console.log(`  ${m.similarity} ${m.verdict}: ${m.title}\n    shared: ${m.sharedTerms.join(", ")}`);
console.log("\n=== Jira draft (top report) ===");
const top = [...reports].sort((a, b) => scoreVuln(b).score - scoreVuln(a).score)[0];
const issue = generateJiraIssue(top);
console.log(issue.summary, "| priority:", issue.priority, "| labels:", issue.labels.join(","));
console.log(issue.description);
