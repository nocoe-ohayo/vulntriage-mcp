// 通知 payload：按人分组、只生成不发送、标题不许 ping 全频道
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { notificationPayloads, scoreVuln } from "../src/lib/triage.js";
import { notificationPayloadsAction } from "../src/handlers.js";

const SILENT = { title: "silent install <!channel> ExternalApiService",
  component: "com.example.market.ExternalApiService", impact: "critical",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, privilegeEscalation: true,
  reportedAt: "2026-12-01" };
const CONTACTS = { title: "ContactsProvider exported, contacts readable",
  component: "com.example.contacts.ContactsProvider", impact: "high",
  exploitability: "functional", exported: true, permissionGuard: false,
  requiresUserInteraction: false, reportedAt: "2026-12-19" };
const QUIET = { title: "bearer in logcat plaintext",
  component: "com.example.app.SyncService", impact: "low",
  exploitability: "poc", exported: false, permissionGuard: true };
const ALL = [SILENT, CONTACTS, QUIET];
const OWNERS = { "installer-ota": "alice", "content-provider": "bob",
  default: "carol" };

test("notify: grouped by owner, High+ only, filtered counted", () => {
  const r = notificationPayloads({ reports: ALL, owners: OWNERS,
    asOf: "2026-12-23" });
  assert.equal(r.summary.uniqueReports, 3);
  assert.equal(r.summary.notified, 2);
  assert.equal(r.summary.filteredOut, 1);
  assert.equal(r.summary.overdue, 1);
  assert.deepEqual(r.payloads.map(p => p.owner), ["alice", "bob"]);
  assert.match(r.payloads[0].text, /Critical 96\/100/);
  assert.match(r.payloads[0].text, /overdue/);
  assert.match(r.note, /nothing is sent/);
});

test("notify: slack title escaped, no channel ping", () => {
  const r = notificationPayloads({ reports: ALL, owners: OWNERS });
  const blocks = JSON.stringify(r.payloads[0].payload.blocks);
  assert.ok(blocks.includes("&lt;!channel&gt;"));
  assert.ok(!blocks.includes("<!channel>"));
  assert.equal(r.payloads[0].payload.blocks[0].type, "header");
});

test("notify: no owners = unassigned, generic = plain text", () => {
  const r = notificationPayloads({ reports: ALL, channel: "generic",
    minSeverity: "low" });
  assert.equal(r.payloads.length, 1);
  assert.equal(r.payloads[0].owner, "unassigned");
  assert.equal(r.payloads[0].count, 3);
  assert.equal(r.payloads[0].payload.text, r.payloads[0].text);
  assert.equal(r.summary.filteredOut, 0);
});

test("notify: cap per owner truncates and counts the rest", () => {
  const many = [
    ["bluetooth pairing bypass no confirmation", "com.example.bt.PairingService"],
    ["deeplink webview javascript bridge exposed", "com.example.app.DeepLinkActivity"],
    ["zip slip archive extraction path traversal", "com.example.files.PreviewActivity"],
    ["sms provider exported messages readable", "com.example.sms.SmsProvider"],
    ["location service leaks gps to any app", "com.example.loc.LocationService"],
    ["camera preview stream no permission check", "com.example.cam.CameraService"],
    ["keystore key exportable without authentication", "com.example.sec.KeystoreService"],
  ].map(([title, component]) => ({ title, component, impact: "high",
    exploitability: "functional", exported: true, permissionGuard: false,
    requiresUserInteraction: false }));
  const r = notificationPayloads({ reports: many, maxPerOwner: 3 });
  assert.equal(r.payloads[0].shown, 3);
  assert.equal(r.payloads[0].truncated, 4);
  assert.match(r.payloads[0].text, /and 4 more/);
});

test("notify: bad channel/severity/cap rejected, silent still 96", () => {
  assert.throws(() => notificationPayloads({ reports: ALL,
    channel: "email" }), /channel/);
  assert.throws(() => notificationPayloads({ reports: ALL,
    minSeverity: "urgent" }), /minSeverity/);
  assert.throws(() => notificationPayloads({ reports: ALL,
    maxPerOwner: 0 }), /maxPerOwner/);
  assert.throws(() => notificationPayloads({}), /reports/);
  const s = scoreVuln(SILENT);
  assert.equal(s.score, 96);
  assert.equal(s.cvss.baseScore, 9.3);
  assert.equal(s.cvss40.baseScore, 9.4);
});

test("handler + manifest: notification-payloads wired", async () => {
  assert.match((await notificationPayloadsAction({})).error, /reports/);
  const ok = await notificationPayloadsAction({
    reports: JSON.stringify(ALL), owners: JSON.stringify(OWNERS) });
  assert.equal(ok.summary.notified, 2);
  const yml = readFileSync(new URL("../manifest.yml", import.meta.url), "utf8");
  assert.ok(yml.includes("- notification-payloads"));
  assert.ok(yml.includes("handler: index.notificationPayloadsAction"));
  const block = yml.split("- key: notification-payloads")[1]
    .split("\n    - key: jira-update-diff")[0];
  const inputs = block.split("inputs:")[1]
    .split("\n").filter(l => /^ {8}\w+:/.test(l));
  assert.ok(inputs.length <= 10, `${inputs.length} inputs`);
  for (const l of inputs) assert.ok(l.includes("description:"), l);
});

test("cli + local MCP: --notify with owners, conflicts rejected", () => {
  const dir = mkdtempSync(join(tmpdir(), "vt-"));
  const file = join(dir, "reports.json");
  const ownersFile = join(dir, "owners.json");
  writeFileSync(file, JSON.stringify(ALL));
  writeFileSync(ownersFile, JSON.stringify(OWNERS));
  const run = (args) => spawnSync(process.execPath,
    ["src/cli.js", ...args], { encoding: "utf8", timeout: 10000 });
  const ok = run(["batch", file, "--notify", "--owners", ownersFile,
    "--as-of", "2026-12-23"]);
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout).payloads[0].owner, "alice");
  const md = run(["batch", file, "--notify", "--owners", ownersFile,
    "--format", "md"]);
  assert.match(md.stdout, /# notifications: 2 of 3 unique/);
  assert.equal(run(["batch", file, "--notify", "--quality"]).status, 2);
  assert.equal(run(["batch", file, "--channel", "slack"]).status, 2);
  const input = [
    { jsonrpc: "2.0", id: 1, method: "tools/list" },
    { jsonrpc: "2.0", id: 2, method: "tools/call", params: {
      name: "notification_payloads",
      arguments: { reports: ALL, owners: OWNERS } } },
  ].map(x => JSON.stringify(x)).join("\n") + "\n";
  const res = spawnSync(process.execPath, ["src/mcp-local.js"],
    { input, encoding: "utf8", timeout: 10000 });
  const replies = res.stdout.trim().split("\n").map(l => JSON.parse(l));
  assert.ok(replies[0].result.tools.some(t => t.name === "notification_payloads"));
  assert.match(replies[1].result.content[0].text, /"notified": 2/);
});
