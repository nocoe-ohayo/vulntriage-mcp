// round8: 两批对比。盯住三件事：去重后净变化不骗人、同 id 改标题
// 还认得、SLA 随时间恶化算 changed。gone 只是"新批里没了"，
// 不是"修好了"，note 里得写明。
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { compareBatches, triageBatch } from "../src/lib/triage.js";
import { compareBatchesAction } from "../src/handlers.js";

const INSTALL = { title: "silent install, no signature check",
  component: "com.example.InstallService", impact: "critical",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, privilegeEscalation: true,
  reportedAt: "2026-12-01" };
const CONTACTS = { title: "exported ContactsProvider leaks contacts, no permission",
  component: "com.example.ContactsProvider", impact: "high",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, reportedAt: "2026-12-01" };
const LOGCAT = { title: "logcat has a token in plain text", impact: "low",
  exploitability: "poc", reportedAt: "2026-12-01" };
const BT = { title: "bluetooth pairing bypass, no user confirmation",
  component: "com.example.bt.PairingService", impact: "high",
  exploitability: "poc", exported: true, permissionGuard: false,
  requiresUserInteraction: false, reportedAt: "2026-12-20" };

test("compare: added/gone/changed/unchanged and net adds up", () => {
  const r = compareBatches({
    before: [INSTALL, CONTACTS, LOGCAT],
    after: [INSTALL, { ...CONTACTS, privilegeEscalation: true }, BT],
    asOf: "2026-12-23" });
  assert.deepEqual(r.added.map(x => x.title), [BT.title]);
  assert.deepEqual(r.gone.map(x => x.title), [LOGCAT.title]);
  assert.equal(r.unchanged.length, 1);
  assert.equal(r.changed.length, 1);
  const c = r.changed[0];
  assert.equal(c.title, CONTACTS.title);
  assert.ok(c.scoreDelta > 0 && c.cvss31Delta > 0);
  assert.equal(r.net.uniqueDelta, r.net.added - r.net.gone);
  assert.equal(r.net.severityDelta.High, 1); // 蓝牙进来，logcat(Low) 走
  assert.equal(r.net.severityDelta.Low, -1);
  assert.match(r.note, /not proof it was fixed/);
});

test("compare: duplicate reports coming/going do not move the unique total", () => {
  // 上周同一个洞报了 3 份，这周 1 份：不是修了 2 个
  const r = compareBatches({ before: [INSTALL, INSTALL, INSTALL, LOGCAT],
    after: [INSTALL, LOGCAT] });
  assert.equal(r.before.count, 4);
  assert.equal(r.before.uniqueCount, 2);
  assert.equal(r.after.uniqueCount, 2);
  assert.equal(r.net.uniqueDelta, 0);
  assert.equal(r.gone.length, 0);
  const c = r.changed.find(x => x.title === INSTALL.title);
  assert.equal(c.clusterSizeBefore, 3);
  assert.equal(c.clusterSizeAfter, 1);
  assert.equal(c.scoreDelta, 0);
  // 反过来：重复报告涌进来也不算新增
  const r2 = compareBatches({ before: [INSTALL],
    after: [INSTALL, INSTALL, INSTALL] });
  assert.equal(r2.added.length, 0);
  assert.equal(r2.net.uniqueDelta, 0);
});

test("compare: same id matches even when the title was rewritten", () => {
  const r = compareBatches({
    before: [{ id: "SEC-41", title: "provider thing broken maybe",
      impact: "medium", exploitability: "poc" }],
    after: [{ jiraKey: "SEC-41", title: "completely different words now",
      impact: "high", exploitability: "functional" }] });
  assert.equal(r.added.length + r.gone.length, 0);
  assert.equal(r.changed[0].matchedBy, "id");
  assert.equal(r.changed[0].beforeTitle, "provider thing broken maybe");
  assert.ok(r.changed[0].scoreDelta > 0);
});

test("compare: identical component-only reports still match themselves", () => {
  // 只有 component 的报告相似度封顶 0.39，低于默认阈值 0.4；
  // 内容全同必须认，不然自己跟自己比出一个 added 一个 gone
  const only = { component: "com.example.FooService", impact: "low" };
  const r = compareBatches({ before: [only], after: [{ ...only }] });
  assert.equal(r.unchanged.length, 1);
  assert.equal(r.unchanged[0].matchedBy, "identical");
});

test("compare: SLA ageing alone counts as changed, bad dates rejected", () => {
  const r = compareBatches({ before: [INSTALL], after: [INSTALL],
    asOfBefore: "2026-12-05", asOfAfter: "2026-12-23" });
  assert.equal(r.changed.length, 1);
  assert.equal(r.changed[0].scoreDelta, 0);
  assert.equal(r.changed[0].slaStatusBefore, "due-soon");
  assert.equal(r.changed[0].slaStatusAfter, "overdue");
  assert.equal(r.net.slaDelta.overdue, 1);
  assert.throws(() => compareBatches({ before: [], after: [],
    asOfAfter: "2026-02-31" }), /invalid asOfAfter/);
});

test("compare: threshold, empty batches, bad shapes", () => {
  // 改写过的同一洞相似度 0.383：默认 0.4 线下认不出（added+gone），
  // 阈值降到 0.25 就认回来。id/全同匹配不受阈值影响（上面测了）
  const zipA = { title: "zip slip in archive extraction writes outside app dir",
    summary: "crafted zip entry escapes target folder during extraction",
    impact: "medium", exploitability: "poc" };
  const zipB = { title: "archive extraction path traversal via crafted zip entry",
    summary: "zip entry name escapes the extraction folder, user must open the file first",
    impact: "medium", exploitability: "poc", requiresUserInteraction: true };
  const strict = compareBatches({ before: [zipA], after: [zipB] });
  assert.equal(strict.added.length, 1);
  assert.equal(strict.gone.length, 1);
  const loose = compareBatches({ before: [zipA], after: [zipB], threshold: 0.25 });
  assert.equal(loose.added.length + loose.gone.length, 0);
  assert.equal(loose.unchanged[0].matchedBy, "similarity");
  const empty = compareBatches({ before: [], after: [] });
  assert.equal(empty.net.uniqueDelta, 0);
  assert.equal(empty.before.avgScore, null);
  assert.equal(empty.net.avgScoreDelta, null);
  assert.throws(() => compareBatches({ after: [] }), /missing required field: before/);
  assert.throws(() => compareBatches({ before: [], after: "x" }), /after must be an array/);
  assert.throws(() => compareBatches({ before: Array(101).fill(LOGCAT), after: [] }),
    /before has 101 entries, max is 100/);
});

test("compare: failed reports counted, uniqueCount never inflates", () => {
  const bad = { title: "same broken report twice", impact: "bogus" };
  // 两条打分失败的重复报告成簇时，uniqueCount 以前能算出 1（比 scored 还大）
  assert.equal(triageBatch({ reports: [bad, bad] }).uniqueCount, 0);
  const r = compareBatches({ before: [INSTALL, bad, null],
    after: [INSTALL] });
  assert.equal(r.before.failed, 1);
  assert.equal(r.before.dropped, 1);
  assert.equal(r.before.uniqueCount, 1);
  assert.equal(r.net.uniqueDelta, 0);
  assert.equal(r.before.errors[0].index, 1);
});

test("compare handler: JSON strings in, clear errors out", async () => {
  const ok = await compareBatchesAction({
    before: JSON.stringify([LOGCAT]), after: JSON.stringify([LOGCAT, BT]) });
  assert.equal(ok.net.added, 1);
  assert.match((await compareBatchesAction({ before: [] })).error,
    /missing required field: after/);
  assert.match((await compareBatchesAction({ before: "[bad", after: [] })).error,
    /invalid JSON in before/);
  assert.match((await compareBatchesAction({ before: "{}", after: [] })).error,
    /before must be a JSON array/);
});

test("manifest: compare-batches wired, inputs described and <= 10", () => {
  const manifest = readFileSync(new URL("../manifest.yml", import.meta.url), "utf8");
  assert.ok(manifest.includes("- compare-batches"));
  assert.ok(manifest.includes("handler: index.compareBatchesAction"));
  const block = manifest.split(/- key: /)
    .find(b => b.startsWith("compare-batches\n"));
  assert.ok(block);
  const inputs = block.split("\n").filter(l => /^ {8}\w+: \{/.test(l));
  assert.ok(inputs.length >= 2 && inputs.length <= 10, `${inputs.length} inputs`);
  assert.ok(inputs.every(l => l.includes("description:")));
});

test("local MCP: compare_batches listed and callable", () => {
  const input = [
    { jsonrpc: "2.0", id: 1, method: "tools/list" },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: {
      name: "compare_batches",
      arguments: { before: [LOGCAT], after: [LOGCAT, BT] } } },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: {
      name: "compare_batches", arguments: { before: [] } } },
  ].map(x => JSON.stringify(x)).join("\n") + "\n";
  const res = spawnSync(process.execPath, ["src/mcp-local.js"],
    { input, encoding: "utf8", timeout: 10000 });
  assert.equal(res.status, 0, res.stderr);
  const replies = res.stdout.trim().split("\n").map(l => JSON.parse(l));
  const tool = replies[0].result.tools.find(t => t.name === "compare_batches");
  assert.ok(tool);
  assert.deepEqual(tool.inputSchema.required, ["before", "after"]);
  const out = JSON.parse(replies[1].result.content[0].text);
  assert.equal(out.net.added, 1);
  assert.equal(replies[2].result.isError, true);
  assert.match(replies[2].result.content[0].text, /missing required field: after/);
});

// ---- CLI ----
const CLI = new URL("../src/cli.js", import.meta.url).pathname;
const dir = mkdtempSync(join(tmpdir(), "vulntriage8-"));
const write = (name, text) => {
  const p = join(dir, name);
  writeFileSync(p, text);
  return p;
};
const run = (args, input) => spawnSync("node", [CLI, ...args],
  { encoding: "utf8", input });

test("cli --compare: md/csv/json, exit 0 when only the bugs changed", () => {
  const before = write("before.json", JSON.stringify([INSTALL, CONTACTS, LOGCAT]));
  const after = write("after.json",
    JSON.stringify([INSTALL, { ...CONTACTS, privilegeEscalation: true }, BT]));
  const md = run(["batch", after, "--compare", before,
    "--as-of-before", "2026-12-05", "--as-of-after", "2026-12-23",
    "--format", "md"]);
  assert.equal(md.status, 0, md.stderr);
  assert.match(md.stdout, /unique 3 -> 3 \(net 0\), added 1, gone 1/);
  assert.match(md.stdout, /## added \(1\)/);
  assert.match(md.stdout, /gone \(not in newer batch, not proof of fix\)/);
  assert.match(md.stdout, /due-soon -> overdue/); // 静默安装 SLA 老化
  const csv = run(["batch", after, "--compare", before, "--format", "csv"]);
  assert.equal(csv.status, 0);
  assert.match(csv.stdout, /^change,beforeIndex,afterIndex,/m);
  assert.match(csv.stdout, /^added,,2,/m);
  assert.match(csv.stdout, /^gone,2,,/m);
  assert.match(csv.stdout, /^changed,1,1,/m);
  const json = JSON.parse(run(["batch", after, "--compare", before]).stdout);
  assert.equal(json.net.uniqueDelta, 0);
  // 一模一样的两批：md 明说没变化，不摆空表
  const same = run(["batch", before, "--compare", before, "--format", "md"]);
  assert.match(same.stdout, /no changes/);
});

test("cli --compare: JSONL both sides, indexes are line numbers, bad line exits 1", () => {
  const before = write("before.jsonl",
    ["{broken", JSON.stringify(LOGCAT), JSON.stringify(INSTALL)].join("\n"));
  const after = write("after.jsonl",
    [JSON.stringify(INSTALL), "", JSON.stringify(BT)].join("\n"));
  const r = run(["batch", after, "--compare", before]);
  assert.equal(r.status, 1); // before 有坏行，脚本要能感知
  const out = JSON.parse(r.stdout);
  assert.deepEqual(out.inputFormats, { before: "jsonl", after: "jsonl" });
  assert.equal(out.before.failed, 1);
  assert.equal(out.before.errors[0].index, 0);
  assert.deepEqual(out.gone.map(x => x.index), [1]);   // logcat 在 before 第 2 行
  assert.deepEqual(out.added.map(x => x.index), [2]);  // 蓝牙在 after 第 3 行
  assert.equal(out.unchanged[0].beforeIndex, 2);
  assert.equal(out.unchanged[0].afterIndex, 0);
});

test("cli --compare: usage errors stay usage errors", () => {
  const f = write("one.json", JSON.stringify([LOGCAT]));
  assert.equal(run(["score", f, "--compare", f]).status, 2);
  assert.equal(run(["batch", f, "--threshold", "0.5"]).status, 2);
  assert.equal(run(["batch", f, "--compare", f, "--threshold", "abc"]).status, 2);
  assert.equal(run(["batch", "-", "--compare", "-"], "[]").status, 2);
  assert.equal(run(["batch", f, "--compare"]).status, 2);
  // stdin 喂 after 一侧没问题
  const viaStdin = run(["batch", "-", "--compare", f],
    JSON.stringify([LOGCAT, BT]));
  assert.equal(viaStdin.status, 0, viaStdin.stderr);
  assert.equal(JSON.parse(viaStdin.stdout).net.added, 1);
});
