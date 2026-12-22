import { test } from "node:test";
import assert from "node:assert/strict";
import { scoreVuln, classifyComponent, suggestRemediation, generateJiraIssue, triageBatch, exportCvss, parseCvssVector, findDuplicates, reportSimilarity } from "../src/lib/triage.js";
import { spawnSync } from "node:child_process";

test("critical silent-install scores Critical", () => {
  const s = scoreVuln({ component: "ExternalApiService installer", impact: "critical", exploitability: "functional", exported: true, permissionGuard: false, requiresUserInteraction: false, privilegeEscalation: true });
  assert.equal(s.severity, "Critical"); assert.ok(s.score >= 85); assert.equal(s.slaDays, 7);
});
test("low theoretical log leak scores Low or below", () => {
  const s = scoreVuln({ impact: "low", exploitability: "theoretical" });
  assert.ok(["Low", "Informational"].includes(s.severity));
});
test("permission guard reduces score", () => {
  const a = scoreVuln({ impact: "high", exported: true, permissionGuard: false });
  const b = scoreVuln({ impact: "high", exported: true, permissionGuard: true });
  assert.ok(a.score > b.score);
});
test("classify provider / deeplink / native", () => {
  assert.equal(classifyComponent({ component: "ContactsProvider" }).class, "content-provider");
  assert.equal(classifyComponent({ component: "DeepLinkActivity" }).class, "activity-deeplink");
  assert.equal(classifyComponent({ component: "libfoo native HAL" }).class, "native");
});
test("remediation has steps + verification", () => {
  const r = suggestRemediation({ component: "ContactsProvider" });
  assert.ok(r.steps.length >= 3 && r.verification.length >= 2);
});
test("jira issue draft shape", () => {
  const i = generateJiraIssue({ title: "X", component: "ContactsProvider", impact: "high" });
  assert.match(i.summary, /^\[(Critical|High|Medium|Low|Informational)\] X/);
  assert.ok(i.labels.includes("android-security")); assert.ok(i.description.includes("Remediation"));
});
test("batch ranks descending and summarizes", () => {
  const b = triageBatch({ reports: [{ title: "a", impact: "low" }, { title: "b", impact: "critical", exported: true, requiresUserInteraction: false }] });
  assert.equal(b.count, 2); assert.equal(b.queue[0].title, "b");
});
test("empty input: core scoring tolerates, batch needs reports", () => {
  assert.ok(scoreVuln().score >= 0);
  assert.throws(() => triageBatch(), /reports must be an array/);
  assert.equal(triageBatch({ reports: [] }).count, 0);
});

// ---------------------------------------------------------- CVSS 3.1 export
test("cvss: known FIRST vectors score exactly", () => {
  // Reference values from the official CVSS 3.1 calculator.
  const cases = [
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1],
    ["CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0],
    ["CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0],
  ];
  for (const [vector, expected] of cases) {
    const r = exportCvss({ vector });
    assert.equal(r.baseScore, expected, vector);
    assert.equal(r.vector, vector);
  }
});
test("cvss: severity bands", () => {
  assert.equal(exportCvss({ vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }).baseSeverity, "Critical");
  assert.equal(exportCvss({ vector: "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N" }).baseSeverity, "None");
});
test("cvss: invalid vectors are rejected", () => {
  assert.throws(() => parseCvssVector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"));
  assert.throws(() => parseCvssVector("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"));
  assert.throws(() => parseCvssVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H"));
  assert.throws(() => parseCvssVector("CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"));
  assert.throws(() => exportCvss({ attackVector: "Z" }));
});
test("cvss: silent-install derives local/scope-changed critical", () => {
  const r = exportCvss({ component: "com.example.market.ExternalApiService", impact: "critical",
    exploitability: "functional", exported: true, permissionGuard: false,
    requiresUserInteraction: false, privilegeEscalation: true });
  assert.equal(r.vector, "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H");
  assert.ok(r.baseScore >= 9, String(r.baseScore));
  assert.equal(r.rationale.length, 8);
});
test("cvss: derivation mapping by class and guards", () => {
  assert.match(exportCvss({ component: "DeepLinkActivity", impact: "medium" }).vector, /AV:N/);
  assert.match(exportCvss({ component: "BluetoothGattService", impact: "medium" }).vector, /AV:A/);
  assert.match(exportCvss({ component: "ContactsProvider", exported: true, permissionGuard: true }).vector, /PR:L/);
  assert.match(exportCvss({ exploitability: "theoretical" }).vector, /AC:H/);
  assert.match(exportCvss({ requiresUserInteraction: true }).vector, /UI:R/);
});
test("cvss: explicit metric overrides win over derivation", () => {
  const r = exportCvss({ impact: "low", attackVector: "N", confidentiality: "high", scope: "C" });
  assert.match(r.vector, /AV:N/); assert.match(r.vector, /S:C/); assert.match(r.vector, /C:H/);
  assert.ok(r.rationale.some(x => x.includes("caller override")));
});
test("score-vuln embeds cvss; jira draft carries vector + label", () => {
  const s = scoreVuln({ component: "ContactsProvider", impact: "high", exported: true });
  assert.match(s.cvss.vector, /^CVSS:3\.1\//);
  const i = generateJiraIssue({ title: "X", component: "ContactsProvider", impact: "high", exported: true });
  assert.ok(i.description.includes(s.cvss.vector));
  assert.ok(i.labels.some(l => l.startsWith("cvss-")));
});

// ------------------------------------------------------- duplicate detection
const providerReport = { title: "Unguarded exported provider leaks contacts DB",
  component: "com.example.contacts.ContactsProvider",
  summary: "Any app can query the exported provider without permission and read contacts." };
test("duplicates: reworded same bug is flagged with shared terms", () => {
  const reworded = { title: "Exported ContactsProvider without permission guard exposes contacts database",
    component: "com.example.contacts.ContactsProvider",
    summary: "Any installed app can read contacts through the unguarded exported provider." };
  const sim = reportSimilarity(providerReport, reworded);
  assert.ok(sim.similarity >= 0.4, String(sim.similarity));
  assert.ok(["duplicate", "likely-duplicate"].includes(sim.verdict));
  assert.ok(sim.sharedTerms.includes("contacts"));
  assert.ok(sim.signals.some(x => x.includes("same component")));
});
test("duplicates: unrelated reports stay distinct", () => {
  const other = { title: "Zip slip in file manager extract",
    component: "com.example.files.CompressPreviewActivity",
    summary: "Archive entry path writes outside target directory." };
  const sim = reportSimilarity(providerReport, other);
  assert.equal(sim.verdict, "distinct");
  assert.ok(sim.similarity < 0.25, String(sim.similarity));
});
test("duplicates: identical report is a duplicate", () => {
  const sim = reportSimilarity(providerReport, { ...providerReport });
  assert.equal(sim.similarity, 1); assert.equal(sim.verdict, "duplicate");
});
test("duplicates: findDuplicates ranks matches and honours threshold", () => {
  const candidates = [
    { title: "Verbose log leaks session token", component: "SyncService", summary: "Debug log prints bearer token." },
    { ...providerReport },
  ];
  const r = findDuplicates({ report: providerReport, candidates });
  assert.equal(r.checked, 2); assert.equal(r.matches.length, 1);
  assert.equal(r.matches[0].index, 1);
  assert.equal(findDuplicates({ report: providerReport, candidates, threshold: 1 }).matches.length, 1); // identical = 1.0
});
test("duplicates: pair mode finds pairs inside a batch", () => {
  const r = findDuplicates({ reports: [providerReport, { ...providerReport, title: "Contacts provider leak" },
    { title: "Bluetooth pairing bypass", component: "BluetoothService", summary: "Unpaired device reads characteristics." }] });
  assert.ok(r.pairs.length >= 1);
  assert.equal(r.pairs[0].a.index, 0);
});
test("batch flags likely duplicates and keeps queue shape", () => {
  const b = triageBatch({ reports: [providerReport, { ...providerReport }] });
  assert.equal(b.count, 2); assert.equal(b.duplicates.length, 1);
  assert.equal(b.duplicates[0].verdict, "duplicate");
  assert.ok(b.queue[0].cvss.vector.startsWith("CVSS:3.1/"));
});

// ------------------------------------------------------------- robustness
test("deterministic: same input, identical output", () => {
  const input = { title: "X", component: "ContactsProvider", impact: "high", exported: true, requiresUserInteraction: false };
  assert.deepEqual(scoreVuln(input), scoreVuln(input));
  assert.deepEqual(findDuplicates({ report: providerReport, candidates: [providerReport] }),
    findDuplicates({ report: providerReport, candidates: [providerReport] }));
});
test("score stays within 0-100 across the input grid", () => {
  for (const impact of ["none", "low", "medium", "high", "critical"])
    for (const exploitability of ["theoretical", "poc", "functional", "weaponized"])
      for (const exported of [true, false]) {
        const s = scoreVuln({ impact, exploitability, exported, permissionGuard: !exported,
          requiresUserInteraction: false, privilegeEscalation: true, persistent: true, affectedVersions: 9 });
        assert.ok(s.score >= 0 && s.score <= 100);
        assert.ok(s.cvss.baseScore >= 0 && s.cvss.baseScore <= 10);
      }
});
test("classify covers every attack-surface class", () => {
  const cases = {
    "PackageInstaller": "installer-ota", "ContactsProvider": "content-provider",
    "SyncService": "service", "BootReceiver broadcast": "broadcast-receiver",
    "DeepLinkActivity": "activity-deeplink", "libhal native driver": "native",
    "Keystore tee": "tee-security", "ImsService telecom": "telecom",
    "BluetoothGatt": "wireless", "PermissionManager appops": "permission",
    "SettingsFragment": "app-logic",
  };
  for (const [component, cls] of Object.entries(cases))
    assert.equal(classifyComponent({ component }).class, cls, component);
});
test("remediation exists for every class", () => {
  for (const component of ["PackageInstaller", "ContactsProvider", "SyncService", "DeepLinkActivity",
    "libhal native", "Keystore tee", "BluetoothGatt", "SettingsFragment"]) {
    const r = suggestRemediation({ component, impact: "high" });
    assert.ok(r.steps.length >= 3 && r.verification.length >= 2, component);
    assert.ok(r.cvss.baseScore > 0, component);
  }
});
test("local MCP server lists 24 tools and answers calls", () => {
  const input = [
    { jsonrpc: "2.0", id: 1, method: "initialize" },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    { jsonrpc: "2.0", id: 3, method: "tools/call",
      params: { name: "export_cvss", arguments: { vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } } },
    { jsonrpc: "2.0", id: 4, method: "tools/call",
      params: { name: "export_cvss", arguments: { vector: "nonsense" } } },
  ].map(x => JSON.stringify(x)).join("\n") + "\n";
  const res = spawnSync(process.execPath, ["src/mcp-local.js"], { input, encoding: "utf8", timeout: 10000 });
  assert.equal(res.status, 0, res.stderr);
  const replies = res.stdout.trim().split("\n").map(l => JSON.parse(l));
  assert.equal(replies[1].result.tools.length, 24);
  assert.ok(replies[2].result.content[0].text.includes("9.8"));
  assert.equal(replies[3].result.isError, true);
});

test("flags string expands like old booleans, summary lands in jira draft", () => {
  const a = scoreVuln({ title:"x", component:"com.example.InstallService", componentType:"service", impact:"critical", exploitability:"functional", flags:"exported,no-ui,privesc,persistent", affectedVersions:5 });
  const b = scoreVuln({ title:"x", component:"com.example.InstallService", componentType:"service", impact:"critical", exploitability:"functional", exported:true, permissionGuard:false, requiresUserInteraction:false, privilegeEscalation:true, persistent:true, affectedVersions:5 });
  assert.equal(a.score, b.score);
  const j = generateJiraIssue({ title:"Silent install", summary:"PoC: exported service installs apk, no prompt", component:"com.example.InstallService", componentType:"service", impact:"critical", exploitability:"functional", flags:"exported,no-ui,privesc" });
  assert.match(JSON.stringify(j), /PoC: exported service installs apk/);
  assert.throws(() => scoreVuln({ flags:"bogus" }), /unknown flag/);
});
