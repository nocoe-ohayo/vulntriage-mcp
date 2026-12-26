// node examples/threat-intel.js CVE-2021-44228
// 抓真的 EPSS/KEV，补到一条假 report 上再打分。没网就原样打分 + note。
import { fetchThreatIntel } from "../src/lib/threat-intel.js";
import { scoreVuln } from "../src/lib/triage.js";

const cveId = process.argv[2] || "CVE-2021-44228";
const report = { title: `${cveId} in a bundled library`,
  component: "com.example.LibraryService", impact: "medium",
  exploitability: "poc", reportedAt: "2026-12-20" };

console.log("before:", scoreVuln(report).score, scoreVuln(report).severity);
const { reports, notes } = await fetchThreatIntel([{ ...report, cveId }]);
notes.forEach(n => console.log(n));
console.log("enriched report:", reports[0]);
const after = scoreVuln(reports[0]);
console.log("after:", after.score, after.severity, "slaDays", after.slaDays);
after.reasons.forEach(r => console.log(" -", r));
