// csv 两头：表格进队列、队列出 Jira 批量导入 csv
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { importCsv, exportJiraCsv } from "../src/lib/triage.js";
import { importCsvAction, exportJiraCsvAction } from "../src/handlers.js";

const JIRA = [
  "Issue key,Summary,Description,Status,Priority,Created,Component/s,Assignee",
  'SEC-1,"Exported provider, leaks contacts","any app can read contacts",Open,High,23/Dec/26 10:00 AM,com.example.ContactsProvider,nocoe',
  "SEC-2,old duplicate,,Duplicate,Low,2026-01-01,,nocoe",
  "SEC-3,silent install no signature check,,In Progress,Highest,2026-12-20,com.example.InstallService,nocoe",
].join("\n") + "\n";

test("csv: jira export maps Summary=title, closed skipped, row kept", () => {
  const r = importCsv({ csv: JIRA, asOf: "2026-12-30" });
  assert.equal(r.format, "csv");
  assert.equal(r.mapping.Summary, "title");
  assert.equal(r.mapping.Description, "summary");
  assert.deepEqual(r.ignoredColumns, ["Assignee"]);
  assert.equal(r.skipped.closed, 1);
  assert.equal(r.imported, 2);
  const q = r.queue.find(x => x.title.startsWith("Exported"));
  assert.equal(q.source.row, 2);
  assert.equal(q.source.id, "SEC-1");
  assert.equal(q.sla.reportedAt, "2026-12-23"); // 23/Dec/26 认得
  // priority Highest -> impact critical 那条排前面
  assert.equal(r.queue[0].title, "silent install no signature check");
  const all = importCsv({ csv: JIRA, includeClosed: true });
  assert.equal(all.imported, 3);
});

test("csv: quoted newline, escaped quotes, BOM, CRLF", () => {
  const csv = "\uFEFFtitle,summary,impact\r\n" +
    '"deeplink ""open"" redirect","line one\nline two, with comma",high\r\n';
  const r = importCsv({ csv });
  assert.equal(r.imported, 1);
  assert.equal(r.reports[0].title, 'deeplink "open" redirect');
  assert.match(r.reports[0].summary, /line two, with comma/);
  assert.equal(r.sources[0].row, 2);
});

test("csv: semicolon and tab delimiters sniffed, explicit wins", () => {
  const semi = "title;impact;exported\nprovider leaks contacts;high;yes\n";
  const r = importCsv({ csv: semi });
  assert.equal(r.delimiter, ";");
  assert.equal(r.reports[0].exported, true);
  const tab = "title\timpact\nprovider leaks\tlow\n";
  assert.equal(importCsv({ csv: tab }).delimiter, "tab");
  // 表头里逗号比真实分隔符多时嗅探会错，显式传能救
  const tricky = "title;note, with comma\nonly title here;x\n";
  assert.equal(importCsv({ csv: tricky, delimiter: ";" }).imported, 1);
  assert.throws(() => importCsv({ csv: semi, delimiter: "x" }), /invalid delimiter/);
});

test("csv: hackerone-ish severity/state/date columns", () => {
  const csv = "title,severity_rating,state,created_at\n" +
    "exported provider leaks sms,critical,triaged,2026-12-01T09:00:00Z\n" +
    "spammy thing,low,spam,2026-12-02\n" +
    "p1 style,high,new,2026-12-03\n";
  const r = importCsv({ csv });
  assert.equal(r.skipped.closed, 1);
  assert.equal(r.reports[0].impact, "critical");
  assert.equal(r.reports[0].reportedAt, "2026-12-01");
  const p = importCsv({ csv: "title,severity\nbug a,P1\nbug b,P4\n" });
  assert.deepEqual(p.reports.map(x => x.impact), ["critical", "low"]);
});

test("csv: impact precedence impact > severity > priority > cvss band", () => {
  const r = importCsv({ csv:
    "title,impact,severity,priority,cvss\n" +
    "a,low,critical,Highest,9.8\n" +
    "b,,medium,Highest,9.8\n" +
    "c,,,High,9.8\n" +
    "d,,,,9.8\n" +
    "e,,,,0.0\n" });
  assert.deepEqual(r.reports.map(x => x.impact),
    ["low", "medium", "high", "critical", "none"]);
});

test("csv: booleans yes/no/是/无, bad boolean fails that row only", () => {
  const r = importCsv({ csv:
    "title,impact,exported,permissionGuard,requiresUserInteraction\n" +
    "a,high,是,无,none\n" +
    "b,high,maybe,no,required\n" +
    "c,low,no,yes,required\n" });
  assert.equal(r.reports[0].exported, true);
  assert.equal(r.reports[0].permissionGuard, false);
  assert.equal(r.reports[0].requiresUserInteraction, false);
  assert.equal(r.count, 2);
  assert.equal(r.failed, 1);
  assert.match(r.errors[0].error, /invalid exported/);
  assert.equal(r.errors[0].source.row, 3);
});

test("csv: ragged row and empty title are rowErrors, empty lines counted", () => {
  const r = importCsv({ csv:
    "title,impact\n" +
    "good one,high\n" +
    "bad, row, extra, fields\n" +
    ",low\n" +
    "\n" +
    "another good,medium\n" });
  assert.equal(r.imported, 2);
  assert.equal(r.skipped.malformed, 2);
  assert.equal(r.skipped.empty, 1);
  assert.deepEqual(r.rowErrors.map(e => e.row), [3, 4]);
  assert.match(r.rowErrors[0].error, /unquoted/);
});

test("csv: no title column and unterminated quote error clearly", () => {
  assert.throws(() => importCsv({ csv: "foo,bar\n1,2\n" }), /no title column/);
  assert.throws(() => importCsv({ csv: 'title,impact\n"never closed,high\n' }),
    /unterminated quote.*row 2/);
  assert.throws(() => importCsv({}), /missing required field: csv/);
  assert.throws(() => importCsv({ csv: "  \n" }), /missing required field: csv/);
});

test("csv: ambiguous date left unset with warning, ISO kept", () => {
  const r = importCsv({ csv:
    "title,impact,created\n" +
    "a,high,03/04/2026\n" +
    "b,high,2026/12/23\n" });
  assert.equal(r.reports[0].reportedAt, undefined);
  assert.equal(r.reports[1].reportedAt, "2026-12-23");
  assert.equal(r.warnings.length, 1);
  assert.match(r.warnings[0].warning, /unrecognised date/);
});

test("csv: cwe column rides in source, duplicate header first wins", () => {
  const r = importCsv({ csv:
    "title,title,impact,cwe\n" +
    "provider leak,second title ignored,high,CWE-926; 200\n" });
  assert.equal(r.reports[0].title, "provider leak");
  assert.deepEqual(r.ignoredColumns, ["title"]);
  assert.deepEqual(r.reports[0].source.cwe, ["CWE-926", "CWE-200"]);
});

test("csv: over 100 rows keeps highest scored, counts the rest", () => {
  const rows = ["title,impact,exploitability"];
  for (let i = 0; i < 105; i++)
    rows.push(`bug ${i},${i < 5 ? "critical" : "low"},${i < 5 ? "weaponized" : "theoretical"}`);
  const r = importCsv({ csv: rows.join("\n") });
  assert.equal(r.imported, 100);
  assert.equal(r.skipped.overLimit, 5);
  assert.equal(r.queue.filter(q => q.score === 65).length, 5); // critical+weaponized=65，留下的就是这 5 条
});

test("csv: deterministic, same text same queue", () => {
  const a = importCsv({ csv: JIRA, asOf: "2026-12-30" });
  const b = importCsv({ csv: JIRA, asOf: "2026-12-30" });
  assert.deepEqual(a.queue, b.queue);
});

const REPORTS = [
  { title: "exported ContactsProvider leaks contacts", component: "com.example.ContactsProvider",
    impact: "high", exploitability: "functional", exported: true, permissionGuard: false,
    requiresUserInteraction: false, reportedAt: "2026-12-20" },
  { title: "unguarded exported provider leaks contacts db", component: "com.example.ContactsProvider",
    summary: "second report, same bug. exported provider, no permission guard, contacts readable by any app",
    impact: "high", exploitability: "functional", exported: true, permissionGuard: false,
    requiresUserInteraction: false },
  { title: "=cmd|' /C calc'!A0 formula title", impact: "low" },
  { title: "broken one", impact: "critcal" },
];

test("jira-csv: importer columns, duplicates collapsed, failed counted", () => {
  const r = exportJiraCsv({ reports: REPORTS, projectKey: "SEC" });
  const lines = r.csv.trimEnd().split("\n");
  assert.equal(lines[0],
    "Project Key,Summary,Description,Issue Type,Priority,Labels,Component/s");
  assert.equal(r.exported, 2); // 重复折叠 1 + 公式标题 1，坏的没导
  assert.equal(r.duplicatesCollapsed, 1);
  assert.equal(r.failed, 1);
  assert.match(r.csv, /SEC,\[High\] exported ContactsProvider/);
  assert.match(r.csv, /android-security;content-provider;high;cvss-/);
  assert.match(r.csv, /Duplicate reports collapsed into this issue: 1/);
  const all = exportJiraCsv({ reports: REPORTS.slice(0, 2), uniqueOnly: false });
  assert.equal(all.exported, 2);
  assert.ok(!all.csv.startsWith("Project Key"));
});

test("jira-csv: formula-injection title is neutralised", () => {
  const r = exportJiraCsv({ reports: [REPORTS[2]] });
  // Summary 带 [Low] 前缀本来就安全，Component/s 等裸字段也要挡
  assert.ok(!/(^|,)=cmd/m.test(r.csv));
  const evil = exportJiraCsv({ reports: [{ title: "x", impact: "low",
    component: "=HYPERLINK(\"http://evil\")" }] });
  assert.match(evil.csv, /'=HYPERLINK/);
});

test("jira-csv: bad projectKey and missing reports error", () => {
  assert.throws(() => exportJiraCsv({ reports: [], projectKey: "sec" }),
    /invalid projectKey/);
  assert.throws(() => exportJiraCsv({}), /missing required field: reports/);
  const empty = exportJiraCsv({ reports: [] });
  assert.equal(empty.exported, 0);
  assert.match(empty.csv, /^Summary,Description/);
});

test("csv roundtrip: jira-csv export re-imports as the same queue", () => {
  const out = exportJiraCsv({ reports: REPORTS.slice(0, 2) });
  const back = importCsv({ csv: out.csv });
  assert.equal(back.imported, 1);
  assert.match(back.reports[0].title, /exported ContactsProvider leaks contacts/);
  assert.equal(back.reports[0].impact, "high"); // Priority High -> impact
  assert.equal(back.reports[0].component, "com.example.ContactsProvider");
});

test("handler: import-csv / export-jira-csv required fields", async () => {
  assert.match((await importCsvAction({})).error, /missing required field: csv/);
  const ok = await importCsvAction({ csv: JIRA });
  assert.equal(ok.imported, 2);
  assert.match((await exportJiraCsvAction({})).error, /missing required field: reports/);
  const fromString = await exportJiraCsvAction(
    { reports: JSON.stringify(REPORTS.slice(0, 1)) });
  assert.equal(fromString.exported, 1);
  assert.match((await exportJiraCsvAction({ reports: "not json{" })).error,
    /invalid JSON in reports/);
});

test("manifest: csv tools wired, inputs <=10 with descriptions", () => {
  const manifest = readFileSync(new URL("../manifest.yml", import.meta.url), "utf8");
  const index = readFileSync(new URL("../src/index.js", import.meta.url), "utf8");
  for (const name of ["importCsvAction", "exportJiraCsvAction"]) {
    assert.ok(manifest.includes(`index.${name}`), `manifest missing ${name}`);
    assert.ok(index.includes(name), `index.js missing ${name}`);
  }
  const blocks = manifest.split(/- key: /);
  for (const key of ["import-csv", "export-jira-csv"]) {
    const block = blocks.find(b => b.startsWith(key + "\n"));
    assert.ok(block, `no action block ${key}`);
    const inputs = block.split("inputs:")[1] || "";
    const fields = inputs.match(/^ {8}\w+: \{/gm) || [];
    assert.ok(fields.length >= 1 && fields.length <= 10,
      `${key} has ${fields.length} inputs`);
    for (const f of fields)
      assert.ok(inputs.includes("description:"), `${key} input missing description`);
  }
  assert.ok(manifest.includes("- import-csv\n"));
  assert.ok(manifest.includes("- export-jira-csv\n"));
});

function cli(args, input) {
  const dir = mkdtempSync(join(tmpdir(), "vt-csv-"));
  const file = join(dir, "in.csv");
  writeFileSync(file, JIRA);
  const r = spawnSync("node",
    [new URL("../src/cli.js", import.meta.url).pathname,
      ...args.map(a => a === "@FILE" ? file : a)],
    { encoding: "utf8", input });
  return { code: r.status, stdout: r.stdout || "", stderr: r.stderr || "" };
}

test("cli: batch .csv md shows row index and skipped closed", () => {
  const r = cli(["batch", "@FILE", "--format", "md", "--as-of", "2026-12-30"]);
  assert.equal(r.code, 0);
  assert.match(r.stdout, /csv: 3 rows, 2 imported, skipped closed 1/);
  assert.match(r.stdout, /\| 2 \|/); // 表格行号当 index
  const closed = cli(["batch", "@FILE", "--format", "md", "--include-closed"]);
  assert.match(closed.stdout, /3 imported/);
});

test("cli: csv via stdin sniffed, jira-csv format out", () => {
  const r = cli(["batch", "-", "--format", "jira-csv", "--project-key", "SEC"], JIRA);
  assert.equal(r.code, 0);
  assert.match(r.stdout, /^Project Key,Summary,Description/);
  assert.equal(r.stdout.trimEnd().split("\n").filter(l => l.startsWith("SEC,")).length, 2);
  const bad = cli(["batch", "@FILE", "--include-suppressed"]);
  assert.equal(bad.code, 2);
  assert.match(bad.stderr, /--include-suppressed only applies to SARIF/);
});

test("cli: compare csv vs csv matches by issue key", () => {
  const dir = mkdtempSync(join(tmpdir(), "vt-csv-"));
  const before = join(dir, "before.csv"), after = join(dir, "after.csv");
  writeFileSync(before, JIRA);
  writeFileSync(after, JIRA.replace("Exported provider, leaks contacts",
    "renamed completely different title"));
  const r = cli(["batch", after, "--compare", before, "--format", "json"]);
  const out = JSON.parse(r.stdout);
  assert.equal(out.inputFormats.after, "csv");
  assert.equal(out.csvSkipped.before.closed, 1);
  // SEC-1 改了标题但 Issue key 一样，还是同一个洞
  assert.equal(out.net.added, 0);
  assert.equal(out.net.gone, 0);
});
