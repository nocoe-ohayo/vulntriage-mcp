// 报告质量：写得够不够 triage，缺啥打回问啥
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { triageQuality } from "../src/lib/triage.js";
import { triageQualityAction } from "../src/handlers.js";

const GOOD = { title: "silent install ExternalApiService no signature check",
  summary: "PoC attached: exported ExternalApiService installs any apk " +
    "a third-party app hands it, no user confirmation, no signature " +
    "verification. Reproduced on build 2026.12 with adb, logcat included.",
  component: "com.example.InstallService", impact: "critical",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, privilegeEscalation: true,
  reportedAt: "2026-12-01", affectedVersions: 4 };
const THIN = { title: "bug" };
const MID = { title: "ContactsProvider exported, contacts readable",
  summary: "any app can read contacts, no permission needed",
  component: "com.example.ContactsProvider", impact: "high" };

test("quality: complete report scores 100 and is ready", () => {
  const r = triageQuality({ reports: [GOOD] });
  assert.equal(r.results[0].qualityScore, 100);
  assert.equal(r.results[0].grade, "A");
  assert.equal(r.results[0].verdict, "ready");
  assert.equal(r.results[0].bounceBack, null);
  assert.equal(r.ready, 1);
  assert.equal(r.avgQuality, 100);
});

test("quality: thin report bounces with exact asks, worst first", () => {
  const r = triageQuality({ reports: [GOOD, THIN, MID] });
  assert.equal(r.results[0].index, 1); // 最差的排前面，先打回它
  assert.equal(r.results[0].verdict, "not-ready");
  assert.ok(r.results[0].qualityScore < 45);
  assert.match(r.results[0].bounceBack, /can you add:/);
  assert.match(r.results[0].bounceBack, /reproduction steps/);
  assert.match(r.results[0].bounceBack, /which component/);
  assert.ok(r.missingTally.some(m => m.field === "repro" && m.count >= 2));
  const mid = r.results.find(x => x.index === 2);
  assert.equal(mid.verdict, "needs-info");
  assert.ok(mid.missing.includes("exploitability"));
  assert.match(r.note, /not whether the bug is real/);
});

test("quality: invalid values flagged, not crashed on", () => {
  const r = triageQuality({ reports: [
    { ...GOOD, impact: "critcal", exported: "yes",
      reportedAt: "last tuesday", affectedVersions: "many" },
    null, "junk",
  ] });
  assert.equal(r.count, 1);
  assert.equal(r.dropped, 2);
  const x = r.results[0];
  assert.equal(x.checks.impact, 0);
  assert.ok(x.issues.some(i => /invalid impact: critcal/.test(i.problem)));
  assert.ok(x.issues.some(i => i.field === "exported"));
  assert.ok(x.issues.some(i => i.field === "reportedAt"));
  assert.ok(x.issues.some(i => i.field === "affectedVersions"));
  assert.ok(x.qualityScore < 100);
});

test("quality: flags count as reachability, minReadyScore moves line", () => {
  const flagged = { ...GOOD, exported: undefined, permissionGuard: undefined,
    requiresUserInteraction: undefined, privilegeEscalation: undefined,
    flags: "exported,no-ui,privesc" };
  const r = triageQuality({ reports: [flagged] });
  assert.equal(r.results[0].checks.reachability, 7.5); // 3/4，guard 没说
  const strict = triageQuality({ reports: [MID], minReadyScore: 40 });
  assert.equal(strict.results[0].verdict, "ready");
  assert.equal(strict.results[0].bounceBack, null);
  assert.throws(() => triageQuality({ reports: [], minReadyScore: 101 }),
    /minReadyScore/);
  assert.throws(() => triageQuality({}), /reports/);
  const empty = triageQuality({ reports: [] });
  assert.equal(empty.avgQuality, null);
  assert.equal(empty.count, 0);
});

test("handler: JSON string reports parsed", async () => {
  assert.match((await triageQualityAction({})).error, /reports/);
  const ok = await triageQualityAction({
    reports: JSON.stringify([GOOD, THIN]) });
  assert.equal(ok.ready, 1);
  assert.equal(ok.notReady, 1);
});

test("manifest: triage-quality wired, inputs <=10 with descriptions", () => {
  const yml = readFileSync(new URL("../manifest.yml", import.meta.url), "utf8");
  assert.ok(yml.includes("- triage-quality"));
  assert.ok(yml.includes("handler: index.triageQualityAction"));
  const block = yml.split("- key: triage-quality")[1]
    .split("\n  function:")[0];
  const inputs = block.split("inputs:")[1]
    .split("\n").filter(l => /^ {8}\w+:/.test(l));
  assert.ok(inputs.length <= 10, `${inputs.length} inputs`);
  for (const l of inputs) assert.ok(l.includes("description:"), l);
});

test("cli: --quality json/md, conflicts rejected", () => {
  const dir = mkdtempSync(join(tmpdir(), "vt-"));
  const file = join(dir, "reports.json");
  writeFileSync(file, JSON.stringify([GOOD, THIN]));
  const run = (args) => spawnSync(process.execPath,
    ["src/cli.js", ...args], { encoding: "utf8", timeout: 10000 });
  const ok = run(["batch", file, "--quality"]);
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout).notReady, 1);
  const md = run(["batch", file, "--quality", "--format", "md"]);
  assert.equal(md.status, 0, md.stderr);
  assert.match(md.stdout, /# report quality:/);
  assert.match(md.stdout, /bounce-back for #1/);
  assert.equal(run(["batch", file, "--quality", "--capacity", "5"]).status, 2);
  assert.equal(run(["batch", file, "--quality",
    "--format", "report"]).status, 2);
});

test("local MCP: triage_quality listed and callable", () => {
  const input = [
    { jsonrpc: "2.0", id: 1, method: "tools/list" },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: {
      name: "triage_quality", arguments: { reports: [GOOD, THIN] } } },
  ].map(x => JSON.stringify(x)).join("\n") + "\n";
  const res = spawnSync(process.execPath, ["src/mcp-local.js"],
    { input, encoding: "utf8", timeout: 10000 });
  assert.equal(res.status, 0, res.stderr);
  const replies = res.stdout.trim().split("\n").map(l => JSON.parse(l));
  const names = replies[0].result.tools.map(t => t.name);
  assert.equal(names.length, 26);
  assert.ok(names.includes("triage_quality"));
  assert.match(replies[1].result.content[0].text, /"notReady": 1/);
});
