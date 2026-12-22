// examples/ 一条命令：导入 -> 打分去重 -> 分派 -> 排期 -> 周报
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

const run = () => spawnSync(process.execPath, ["examples/pipeline.js"],
  { encoding: "utf8", timeout: 10000 });

test("example: whole morning in one command, real numbers", () => {
  const r = run();
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /1\. import: 7 rows in, 6 imported, skipped closed 1/);
  assert.match(r.stdout, /2\. queue: 6 scored, 5 unique/);
  // 静默安装还是那个数，别被例子数据带偏
  assert.match(r.stdout, /Critical 96\/100 CVSS 3\.1 9\.3 \/ 4\.0 9\.4/);
  assert.match(r.stdout, /duplicates: rows 3, 4 are one bug/);
  assert.match(r.stdout, /3\. owners: 5 assigned, 0 unassigned/);
  assert.match(r.stdout, /Critical 96 -> alice \(installer-ota\)/);
  assert.match(r.stdout, /High 78 -> bob \(content-provider\)/);
  assert.match(r.stdout, /4\. sprint: 8\/8 effort, 2 in, 3 deferred/);
  assert.match(r.stdout, /5\. weekly report: \d+ lines markdown/);
  assert.match(r.stdout, /6 reports scored, 5 unique/);
});

test("example: deterministic, same output twice", () => {
  assert.equal(run().stdout, run().stdout);
});

test("example: npm script wired, inbox/owners files ship", () => {
  const pkg = JSON.parse(readFileSync(
    new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(pkg.scripts.example, "node examples/pipeline.js");
  const inbox = readFileSync(
    new URL("../examples/inbox.csv", import.meta.url), "utf8");
  assert.match(inbox, /SEC-101/);
  assert.match(inbox, /Duplicate/);
  const owners = JSON.parse(readFileSync(
    new URL("../examples/owners.json", import.meta.url), "utf8"));
  assert.equal(owners["installer-ota"], "alice");
});
