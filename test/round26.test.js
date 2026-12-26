// EPSS/KEV 威胁情报：可选字段、离线 fixture 解析、抓取降级。
// fixture 形状照 FIRST/CISA 真实返回抄的，数值是编的测试值，
// 别拿去当真情报引用。
import { test } from "node:test";
import assert from "node:assert/strict";
import { scoreVuln, triageBatch } from "../src/lib/triage.js";
import { parseEpssResponse, parseKevCatalog, mergeThreatIntel,
  fetchThreatIntel } from "../src/lib/threat-intel.js";

const BASE = { title: "bundled library RCE", component: "com.example.LibraryService",
  impact: "medium", exploitability: "poc", reportedAt: "2026-12-20" };

test("no threat-intel fields: output unchanged, no threatIntel key", () => {
  const out = scoreVuln(BASE);
  assert.equal(out.score, 35);
  assert.equal(out.severity, "Low");
  assert.equal(out.slaDays, 180);
  assert.ok(!("threatIntel" in out));
  assert.deepEqual(out.reasons,
    ["impact medium: +20", "exploitability poc: +15.0"]);
});

test("KEV listed: score floored at 65, SLA capped at 14 days", () => {
  const out = scoreVuln({ ...BASE, cveId: "CVE-2021-44228", inKev: true });
  assert.equal(out.score, 65);
  assert.equal(out.severity, "High");
  assert.equal(out.slaDays, 14);
  assert.ok(out.reasons.some(r => r.includes("floored at 65")));
  assert.ok(out.reasons.some(r => r.includes("SLA capped at 14")));
  assert.equal(out.threatIntel.inKev, true);
});

test("KEV + ransomware: +10, floor 75, SLA capped at 7", () => {
  const out = scoreVuln({ ...BASE, inKev: true, knownRansomwareUse: true });
  assert.equal(out.score, 75);
  assert.equal(out.slaDays, 7);
  assert.ok(out.reasons.some(r => r.includes("ransomware")));
});

test("kevDueDate earlier than SLA due date wins", () => {
  const out = scoreVuln({ ...BASE, inKev: true, kevDueDate: "2026-12-25" });
  assert.equal(out.sla.dueDate, "2026-12-25");
  const later = scoreVuln({ ...BASE, inKev: true, kevDueDate: "2027-06-01" });
  assert.equal(later.sla.dueDate, "2027-01-03"); // reportedAt + 14d
});

test("EPSS boost is tiered and bounded at +10", () => {
  const at = (epssScore) => scoreVuln({ ...BASE, epssScore }).score;
  assert.equal(at(0), 35);
  assert.equal(at(0.005), 35);
  assert.equal(at(0.01), 37);
  assert.equal(at(0.1), 39);
  assert.equal(at(0.5), 42);
  assert.equal(at(0.9), 45);
  assert.equal(at(1), 45);
  const out = scoreVuln({ ...BASE, epssScore: 0.95, epssPercentile: 0.99 });
  assert.ok(out.reasons.some(r => r === "EPSS 0.95 (percentile 0.99): +10"));
});

test("invalid threat-intel values ignored/clamped, never crash", () => {
  const out = scoreVuln({ ...BASE, cveId: "not-a-cve", epssScore: "banana",
    epssPercentile: [0.5], inKev: "maybe", kevDueDate: "soon",
    knownRansomwareUse: {} });
  assert.equal(out.score, 35);
  assert.ok(!("threatIntel" in out));
  assert.equal(out.warnings.filter(w => w.includes("ignored")).length, 6);
  const clamped = scoreVuln({ ...BASE, epssScore: 1.7 });
  assert.equal(clamped.threatIntel.epssScore, 1);
  assert.ok(clamped.warnings.some(w => w.includes("clamped")));
  assert.equal(scoreVuln({ ...BASE, epssScore: -2 }).threatIntel.epssScore, 0);
  // 字符串数字和 "true" 这种 agent 常见传法照认
  const strung = scoreVuln({ ...BASE, epssScore: "0.95", inKev: "true" });
  assert.equal(strung.score, 65);
});

test("batch path picks up threat intel per report", () => {
  const out = triageBatch({ reports: [BASE, { ...BASE, inKev: true }] });
  const scores = out.queue.map(q => q.score).sort((a, b) => a - b);
  assert.deepEqual(scores, [35, 65]);
});

const EPSS_FIXTURE = { status: "OK", total: 2, data: [
  { cve: "CVE-2021-44228", epss: "0.99999", percentile: "1.00000",
    date: "2026-12-25" },
  { cve: "CVE-2020-0001", epss: "0.00042", percentile: "0.12345",
    date: "2026-12-25" },
  { cve: "garbage", epss: "0.5", percentile: "0.5" },
  { cve: "CVE-2019-9999", epss: "not-a-number", percentile: "0.5" },
] };
const KEV_FIXTURE = { title: "CISA Catalog", vulnerabilities: [
  { cveID: "CVE-2021-44228", dueDate: "2021-12-24",
    knownRansomwareCampaignUse: "Known" },
  { cveID: "CVE-2020-0002", dueDate: "2022-05-03",
    knownRansomwareCampaignUse: "Unknown" },
  { cveID: "nope", dueDate: "2022-01-01" },
] };

test("offline fixture parsing: EPSS strings become numbers, junk dropped", () => {
  const epss = parseEpssResponse(EPSS_FIXTURE);
  assert.equal(epss.size, 2);
  assert.deepEqual(epss.get("CVE-2021-44228"),
    { epssScore: 0.99999, epssPercentile: 1, epssDate: "2026-12-25" });
  assert.equal(parseEpssResponse(null).size, 0);
  assert.equal(parseEpssResponse({}).size, 0);
});

test("offline fixture parsing: KEV catalog", () => {
  const kev = parseKevCatalog(KEV_FIXTURE);
  assert.equal(kev.size, 2);
  assert.deepEqual(kev.get("CVE-2021-44228"),
    { inKev: true, kevDueDate: "2021-12-24", knownRansomwareUse: true });
  assert.equal(kev.get("CVE-2020-0002").knownRansomwareUse, false);
  assert.equal(parseKevCatalog(undefined).size, 0);
});

test("merge: fills fields, inKev false only when catalog was fetched", () => {
  const epss = parseEpssResponse(EPSS_FIXTURE);
  const kev = parseKevCatalog(KEV_FIXTURE);
  const [hit, miss, noCve] = mergeThreatIntel([
    { title: "a", cveId: "cve-2021-44228" },
    { title: "b", cveId: "CVE-2020-0001" },
    { title: "c" },
  ], { epss, kev, kevFetched: true });
  assert.equal(hit.cveId, "CVE-2021-44228");
  assert.equal(hit.epssScore, 0.99999);
  assert.equal(hit.inKev, true);
  assert.equal(hit.knownRansomwareUse, true);
  assert.equal(miss.inKev, false);
  assert.equal(miss.epssScore, 0.00042);
  assert.deepEqual(noCve, { title: "c" });
  const [unfetched] = mergeThreatIntel(
    [{ title: "b", cveId: "CVE-2020-0001" }], { epss, kev });
  assert.ok(!("inKev" in unfetched));
});

test("fetch: both sources down -> reports unchanged + notes, no fake data", async () => {
  const down = async () => { throw new Error("network unreachable"); };
  const reports = [{ title: "a", cveId: "CVE-2021-44228" }];
  const out = await fetchThreatIntel(reports, { fetchImpl: down });
  assert.deepEqual(out.reports, reports);
  assert.equal(out.notes.length, 2);
  assert.ok(out.notes.every(n => n.includes("failed")));
});

test("fetch: one source down, the other still lands", async () => {
  const fetchImpl = async (url) => {
    if (url.includes("first.org"))
      return { ok: true, json: async () => EPSS_FIXTURE };
    return { ok: false, status: 503, json: async () => ({}) };
  };
  const out = await fetchThreatIntel(
    [{ title: "a", cveId: "CVE-2021-44228" }], { fetchImpl });
  assert.equal(out.reports[0].epssScore, 0.99999);
  assert.ok(!("inKev" in out.reports[0]));
  assert.ok(out.notes.some(n => n.includes("KEV lookup failed (HTTP 503)")));
});

test("fetch: no CVE ids, no network touched", async () => {
  let called = false;
  const out = await fetchThreatIntel([{ title: "a" }],
    { fetchImpl: async () => { called = true; } });
  assert.equal(called, false);
  assert.ok(out.notes[0].includes("no CVE ids"));
});
