// round7: CLI 吃 JSONL + --example。扫描器导出来一行一条是常态，
// 以前一行坏整批陪葬，这轮盯住"坏行只坏自己"。
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const CLI = new URL("../src/cli.js", import.meta.url).pathname;
const dir = mkdtempSync(join(tmpdir(), "vulntriage7-"));
const write = (name, text) => {
  const p = join(dir, name);
  writeFileSync(p, text);
  return p;
};
const run = (args, input) => spawnSync("node", [CLI, ...args],
  { encoding: "utf8", input });

const GOOD = { title: "silent install, no signature check",
  component: "com.example.InstallService", impact: "critical",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, privilegeEscalation: true };
const GOOD2 = { title: "logcat has a token in plain text", impact: "low",
  exploitability: "poc" };

test("jsonl: bad lines fail alone, good lines still queue, indexes are line numbers", () => {
  const f = write("inbox.jsonl", [
    JSON.stringify(GOOD),
    "{broken json",
    "42",
    "", // 空行跳过，但后面的行号不能跟着错位
    JSON.stringify(GOOD2),
  ].join("\n") + "\n");
  const r = run(["batch", f]);
  assert.equal(r.status, 1); // 有失败，脚本要能感知
  const out = JSON.parse(r.stdout);
  assert.equal(out.inputFormat, "jsonl");
  assert.equal(out.count, 2);
  assert.equal(out.failed, 2);
  assert.deepEqual(out.queue.map((q) => q.index).sort(), [0, 4]);
  assert.deepEqual(out.errors.map((e) => e.index), [1, 2]);
  assert.match(out.errors[0].error, /line 2/);
  assert.match(out.errors[1].error, /line 3 is not a report object/);
});

test("jsonl via stdin, and .ndjson single line is a batch of one", () => {
  const viaStdin = run(["batch", "-"],
    JSON.stringify(GOOD) + "\n" + JSON.stringify(GOOD2) + "\n");
  assert.equal(viaStdin.status, 0);
  assert.equal(JSON.parse(viaStdin.stdout).count, 2);

  const one = run(["batch", write("one.ndjson", JSON.stringify(GOOD) + "\n")]);
  assert.equal(one.status, 0);
  assert.equal(JSON.parse(one.stdout).count, 1);
});

test("jsonl duplicate indexes point at original lines, not compacted positions", () => {
  const dup = { title: "exported ContactsProvider leaks contacts, no permission",
    component: "com.example.ContactsProvider", impact: "high",
    exploitability: "functional", exported: true, permissionGuard: false };
  const f = write("dup.jsonl",
    ["{nope", JSON.stringify(dup), JSON.stringify(dup)].join("\n"));
  const out = JSON.parse(run(["batch", f]).stdout);
  assert.equal(out.totalDuplicates, 1);
  assert.deepEqual(
    [out.duplicates[0].a.index, out.duplicates[0].b.index].sort(), [1, 2]);
  assert.deepEqual(out.clusters[0].members, [1, 2]);
});

test("garbage file: error says what shapes are accepted, not just parse noise", () => {
  const r = run(["batch", write("junk.json", "hello, not json at all {{{")]);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /JSONL \(one report object per line\)/);
  // 单个报告喂给 batch，要指去 score，别只说不行
  const single = run(["batch", write("single.json", JSON.stringify(GOOD))]);
  assert.equal(single.status, 1);
  assert.match(single.stderr, /vulntriage score/);
  // 路径打错给 --example 兜底提示
  const missing = run(["batch", join(dir, "nope.json")]);
  assert.equal(missing.status, 1);
  assert.match(missing.stderr, /--example/);
});

test("--example runs the bundled demo reports, no file needed", () => {
  const r = run(["batch", "--example", "--format", "md"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /triage queue: 5 reports/);
  assert.match(r.stdout, /96/); // 静默安装那条，demo 的招牌分
  const json = JSON.parse(run(["batch", "--example"]).stdout);
  assert.equal(json.count, 5);
  assert.equal(json.queue[0].score, 96);
  // --example 又给文件是用法错误；score 不吃 --example
  assert.equal(run(["batch", "--example", "x.json"]).status, 2);
  assert.equal(run(["score", "--example"]).status, 2);
});

test("dropped non-report entries: exit 1 and md/csv say so", () => {
  const f = write("mixed.json", JSON.stringify([GOOD, null, "oops", GOOD2]));
  const r = run(["batch", f, "--format", "md"]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /dropped 2 non-report entries/);
  const csv = run(["batch", f, "--format", "csv"]);
  assert.equal(csv.status, 1);
  assert.match(csv.stderr, /2 non-report entries dropped/);
  assert.ok(!csv.stdout.includes("dropped")); // 表格本身不许被污染
});
