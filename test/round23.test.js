// redaction-check: 发出去之前先扫密钥/PII，值不回显
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { redactionCheck, scoreVuln } from "../src/lib/triage.js";
import { redactionCheckAction } from "../src/handlers.js";

test("redaction: secrets flagged, masked, title cleaned", () => {
  const r = redactionCheck({ reports: [
    { title: "leak api_key=abcd1234efgh5678 in logcat",
      summary: "mail bob@example.com, host 10.0.0.5, " +
        "see https://user:pass1234@internal.example/x" },
    { title: "clean deeplink report", summary: "version 3.2.1, no data" },
  ] });
  assert.equal(r.summary.byVerdict["do-not-share"], 1);
  assert.equal(r.summary.byVerdict.shareable, 1);
  const hit = r.results[0];
  assert.equal(hit.index, 0);
  assert.ok(hit.findings.some(f => f.type === "named-secret"));
  assert.ok(hit.findings.some(f => f.type === "email"));
  assert.ok(hit.findings.some(f => f.type === "ipv4"));
  assert.ok(hit.findings.some(f => f.type === "url-credentials"));
  // 原文一个字都不许出现在结果里
  const out = JSON.stringify(r);
  for (const secret of ["abcd1234efgh5678", "bob@example.com", "pass1234"])
    assert.ok(!out.includes(secret), secret);
  assert.match(hit.title, /\[redacted:named-secret\]/);
  assert.match(r.note, /not proof/);
});

test("redaction: key material and tokens are critical/high", () => {
  const r = redactionCheck({ reports: [
    { title: "dump", summary: "-----BEGIN RSA PRIVATE KEY----- MII..." },
    { title: "auth", summary: "Authorization: Bearer abcdef1234567890" },
    { title: "aws", summary: "key AKIAIOSFODNN7EXAMPLE in prefs" },
    { title: "jwt", summary: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart" },
  ] });
  assert.equal(r.summary.byVerdict["do-not-share"], 4);
  assert.equal(r.summary.byType["private-key"], 1);
  assert.equal(r.summary.byType["aws-access-key"], 1);
  assert.equal(r.summary.byType.jwt, 1);
  assert.ok(r.warnings.some(w => /rotate/.test(w)));
});

test("redaction: already-redacted and version numbers stay clean", () => {
  const r = redactionCheck({ reports: [
    { title: "logcat 里有 bearer <redacted> 明文??",
      summary: "token 全打出来了，版本 3.2.1 复现，build 999.999.999.999" },
  ] });
  assert.equal(r.summary.findings, 0);
  assert.equal(r.results[0].verdict, "shareable");
});

test("redaction: bad reports still scanned, junk dropped", () => {
  const r = redactionCheck({ reports: [
    { title: "x", impact: "critcal", summary: "password=hunter2hunter" },
    null, "junk",
  ] });
  assert.equal(r.summary.scanned, 1);
  assert.equal(r.summary.dropped, 2);
  assert.equal(r.results[0].verdict, "do-not-share");
  assert.throws(() => redactionCheck({}), /missing required field: reports/);
});

test("redaction: handler JSON string + manifest wiring", async () => {
  const ok = await redactionCheckAction(
    { reports: JSON.stringify([{ title: "a", summary: "b" }]) });
  assert.equal(ok.summary.shareable ?? ok.summary.byVerdict.shareable, 1);
  assert.match((await redactionCheckAction({})).error,
    /missing required field: reports/);
  const manifest = readFileSync(new URL("../manifest.yml", import.meta.url), "utf8");
  assert.ok(manifest.includes("- redaction-check"));
  assert.ok(manifest.includes("handler: index.redactionCheckAction"));
  const block = manifest.split(/    - key: /)
    .find(b => b.startsWith("redaction-check\n"));
  const inputs = block.split("inputs:")[1]
    .split("\n").filter(l => /^        \w+:/.test(l));
  assert.ok(inputs.length >= 1 && inputs.length <= 10);
  for (const l of inputs) assert.ok(l.includes("description:"), l);
});

test("redaction: cli --redaction-check md, mode conflict exits 2", () => {
  const dir = mkdtempSync(join(tmpdir(), "vt-redact-"));
  const file = join(dir, "reports.json");
  writeFileSync(file, JSON.stringify([
    { title: "leak", summary: "api_key=abcd1234efgh5678" },
    { title: "clean", summary: "nothing" }]));
  const md = spawnSync(process.execPath,
    ["src/cli.js", "batch", file, "--redaction-check", "--format", "md"],
    { encoding: "utf8" });
  assert.equal(md.status, 0, md.stderr);
  assert.match(md.stdout, /1 do-not-share/);
  assert.ok(!md.stdout.includes("abcd1234efgh5678"));
  const both = spawnSync(process.execPath,
    ["src/cli.js", "batch", file, "--redaction-check", "--merge-plan"],
    { encoding: "utf8" });
  assert.equal(both.status, 2);
});

test("regression: silent install still Critical 96, CVSS 9.3/9.4", () => {
  const s = scoreVuln({ title: "静默安装 ExternalApiService 没验签",
    summary: "第三方 app 直接 startService 就能装包，没弹窗没确认。",
    component: "com.example.market.ExternalApiService",
    impact: "critical", exploitability: "functional", exported: true,
    permissionGuard: false, requiresUserInteraction: false,
    privilegeEscalation: true });
  assert.equal(s.score, 96);
  assert.equal(s.severity, "Critical");
  assert.equal(s.cvss.baseScore, 9.3);
  assert.equal(s.cvss40.baseScore, 9.4);
});
