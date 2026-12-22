// round6: CLI + SLA status + completeness + 一轮模糊输入。
// 模糊用固定种子，挂了能复现，别用 Math.random。
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scoreVuln, triageBatch } from "../src/lib/triage.js";
import * as handlers from "../src/handlers.js";

const CLI = new URL("../src/cli.js", import.meta.url).pathname;
const dir = mkdtempSync(join(tmpdir(), "vulntriage-"));
const write = (name, obj) => {
  const p = join(dir, name);
  writeFileSync(p, typeof obj === "string" ? obj : JSON.stringify(obj));
  return p;
};
const run = (args, input) => spawnSync("node", [CLI, ...args],
  { encoding: "utf8", input });

const REPORTS = [
  { title: "silent install, no signature check", component: "com.example.InstallService",
    impact: "critical", exploitability: "functional", exported: true,
    permissionGuard: false, requiresUserInteraction: false,
    privilegeEscalation: true, reportedAt: "2026-12-01" },
  { title: "logcat has a bearer token, plain text", impact: "low",
    exploitability: "poc", reportedAt: "2026-12-20" },
];

test("sla status: overdue / due-soon / on-track from asOf, no clock read", () => {
  const base = { title: "x", impact: "critical", exploitability: "functional",
    exported: true, requiresUserInteraction: false, privilegeEscalation: true,
    reportedAt: "2026-12-01" };
  assert.equal(scoreVuln(base).sla.status, undefined); // 没 asOf 不猜今天
  assert.equal(scoreVuln({ ...base, asOf: "2026-12-20" }).sla.status, "overdue");
  assert.equal(scoreVuln({ ...base, asOf: "2026-12-05" }).sla.status, "due-soon");
  assert.equal(scoreVuln({ ...base, asOf: "2026-12-01" }).sla.daysRemaining, 7);
  assert.throws(() => scoreVuln({ ...base, asOf: "2026-02-31" }), /invalid asOf/);
  assert.throws(() => scoreVuln({ title: "x", reportedAt: "2026-02-31" }), /invalid reportedAt/);
});

test("completeness says which key fields ate defaults", () => {
  const bare = scoreVuln({ title: "something broke" });
  assert.equal(bare.completeness.provided, 0);
  assert.ok(bare.completeness.missing.includes("impact"));
  const full = scoreVuln({ title: "x", impact: "high", exploitability: "poc",
    component: "com.example.FooService", exported: true, permissionGuard: false,
    requiresUserInteraction: false, privilegeEscalation: true });
  assert.deepEqual(full.completeness, { provided: 7, total: 7, missing: [] });
  // flags 展开的也算给了
  const flagged = scoreVuln({ title: "x", flags: "exported,no-ui,privesc" });
  assert.ok(!flagged.completeness.missing.includes("exported"));
});

test("batch: asOf rolls into slaSummary, ties break by due date", () => {
  const r = triageBatch({ reports: REPORTS, asOf: "2026-12-23" });
  assert.equal(r.slaSummary.overdue, 1);
  assert.equal(r.queue[0].sla.status, "overdue");
  assert.equal(r.count, 2);
});

test("cli batch: json/md/csv, stdin, escaping, exit codes", () => {
  const f = write("reports.json", [...REPORTS,
    { title: 'weird, "quoted" | title\nsecond line', impact: "medium" }]);
  const json = JSON.parse(execFileSync("node",
    [CLI, "batch", f, "--as-of", "2026-12-23"], { encoding: "utf8" }));
  assert.equal(json.count, 3);
  assert.equal(json.slaSummary.overdue, 1);

  const md = execFileSync("node", [CLI, "batch", f, "--format", "md"],
    { encoding: "utf8" });
  assert.match(md, /triage queue: 3 reports/);
  assert.ok(!md.includes("| title\nsecond")); // 换行和 | 都转义了

  const csv = execFileSync("node", [CLI, "batch", f, "--format", "csv"],
    { encoding: "utf8" });
  assert.match(csv, /"weird, ""quoted"" \| title\nsecond line"/);

  const viaStdin = run(["batch", "-"], JSON.stringify(REPORTS));
  assert.equal(viaStdin.status, 0);
  assert.equal(JSON.parse(viaStdin.stdout).count, 2);

  assert.equal(run(["batch", write("bad.json", "{nope")]).status, 1);
  assert.equal(run(["batch", join(dir, "missing.json")]).status, 1);
  assert.equal(run(["nope"]).status, 2);
  assert.equal(run(["--help"]).status, 0);
  // 一条脏数据: 输出照给, 退出码 1
  const dirty = run(["batch", write("dirty.json",
    [{ title: "ok", impact: "high" }, { title: "bad", impact: "critcal" }])]);
  assert.equal(dirty.status, 1);
  assert.equal(JSON.parse(dirty.stdout).failed, 1);
});

test("cli score: one report in, json out", () => {
  const f = write("one.json", REPORTS[0]);
  const out = JSON.parse(execFileSync("node",
    [CLI, "score", f, "--as-of", "2026-12-23"], { encoding: "utf8" }));
  assert.equal(out.severity, "Critical");
  assert.equal(out.sla.status, "overdue");
});

// 固定种子 LCG，输入形状随便造：handler 不许抛，只许回 {error} 或结果
test("fuzz: handlers never throw on garbage shapes", async () => {
  let seed = 20261223;
  const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  const junk = [null, undefined, 0, 1, -1, 1e9, NaN, true, false, "", "x",
    "2026-13-40", "critical", "constructor", "__proto__", [], [null, {}],
    {}, { title: 42 }, { title: "x", impact: [] }, { reports: "[]" },
    { reports: [null, 7, { title: "ok" }] }, "🚀".repeat(300)];
  const pick = () => junk[Math.floor(rnd() * junk.length)];
  const actions = [handlers.scoreVulnAction, handlers.classifyComponentAction,
    handlers.suggestRemediationAction, handlers.triageBatchAction,
    handlers.exportCvssAction, handlers.findDuplicatesAction,
    handlers.mapCweAction, handlers.generateJiraIssueAction];
  for (let i = 0; i < 400; i++) {
    const payload = {};
    for (const k of ["title", "summary", "component", "impact", "exploitability",
      "exported", "flags", "reports", "report", "candidates", "threshold",
      "vector", "cvssVersion", "reportedAt", "asOf", "affectedVersions",
      "projectKey", "create", "issuetype"])
      if (rnd() < 0.4) payload[k] = pick();
    for (const fn of actions) {
      const out = await fn(payload, async () => ({ ok: false, status: 400,
        json: async () => ({ errorMessages: ["nope"] }) }));
      assert.ok(out && typeof out === "object", `non-object result: ${JSON.stringify(payload)}`);
      if (out.score !== undefined)
        assert.ok(out.score >= 0 && out.score <= 100);
    }
  }
});

test("score is monotonic in impact, all else equal", () => {
  const order = ["none", "low", "medium", "high", "critical"];
  const scores = order.map((impact) => scoreVuln({ title: "x", impact,
    exploitability: "functional", exported: true,
    requiresUserInteraction: false }).score);
  for (let i = 1; i < scores.length; i++)
    assert.ok(scores[i] >= scores[i - 1], `${order[i]} < ${order[i - 1]}`);
});
