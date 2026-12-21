// triage 核心就放这一个文件了，纯函数不碰 I/O。
// Forge action、本地 MCP、demo、test 都 import 它，省得改一处漏一处。
// 分数必须可复现：同样的输入进来，结果不能飘。

const IMPACT = { none: 0, low: 2, medium: 5, high: 8, critical: 10 };
const EXPLOITABILITY = { theoretical: 0.3, poc: 0.6, functional: 0.85, weaponized: 1 };

// 上限都是被真实输入打过才加的：batch 没上限时 2000 条两两比对
// 跑 22 秒，Forge 256MB 直接挂。100 条 pairs 也就 4950 对，够用了。
export const MAX_BATCH = 100;
const MAX_TITLE = 255;      // Jira summary 上限就是 255
const MAX_SUMMARY = 5000;   // description 里 summary 段的截断
const MAX_COMPONENT = 500;

// 入口先把输入收拾成普通对象。null / 数组 / 字符串混进来别直接崩，
// agent 传参什么形状都可能有。
function asObject(x) {
  return x && typeof x === "object" && !Array.isArray(x) ? x : {};
}
function truncate(s, max) {
  const str = s == null ? "" : String(s);
  return str.length > max ? str.slice(0, max - 1) + "…" : str;
}
// 枚举校验：以前 impact:"critcal" 静默变 medium，triage 场景这是漏报。
// 原型键也要挡，impact:"constructor" 以前能把 CIA 表查出构造函数来崩。
function enumValue(table, raw, fallback, field) {
  if (raw === undefined || raw === null || raw === "") return fallback;
  const key = String(raw).trim().toLowerCase();
  if (!Object.hasOwn(table, key))
    throw new Error(`invalid ${field}: ${raw} (expected one of ${Object.keys(table).join("/")})`);
  return key;
}
// Rovo 偶尔把布尔传成字符串，"false" 以前被当 true 加分，离谱。
// 只认 true/false（大小写不敏感）和 1/0，其余报错别猜。
function parseBool(raw, field) {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw === "boolean") return raw;
  if (typeof raw === "string") {
    const v = raw.trim().toLowerCase();
    if (v === "true") return true;
    if (v === "false") return false;
  }
  if (raw === 1) return true;
  if (raw === 0) return false;
  throw new Error(`invalid ${field}: expected boolean, got ${JSON.stringify(raw)}`);
}
function parseCount(raw, field) {
  if (raw === undefined || raw === null || raw === "") return undefined;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) throw new Error(`invalid ${field}: ${raw}`);
  return n;
}
// 批量入口共用：过滤 null/非对象条目（保留原 index 方便对号），超限直接报错
function cleanReports(raw, field = "reports") {
  if (!Array.isArray(raw)) return { items: [], dropped: 0 };
  if (raw.length > MAX_BATCH)
    throw new Error(`${field} has ${raw.length} entries, max is ${MAX_BATCH} per call`);
  const items = [];
  let dropped = 0;
  raw.forEach((r, index) => {
    if (r && typeof r === "object" && !Array.isArray(r)) items.push({ report: r, index });
    else dropped++;
  });
  return { items, dropped };
}

export function classifyComponent(rawInput = {}) {
  const input = asObject(rawInput);
  const name = truncate(input.component, MAX_COMPONENT).toLowerCase();
  const type = truncate(input.componentType, MAX_COMPONENT).toLowerCase();
  // 顺序别乱动。之前 service 放太靠前，ImsService 直接被吞成普通
  // service，telecom 那条永远轮不到；BluetoothGattService 同理。
  // 所以具体的先匹配，service 这种大词垫底。
  const rules = [
    [/package|installer|ota|update|externalapi/, "installer-ota", "Silent install / update integrity surface"],
    [/provider|contentprovider/, "content-provider", "Data exposure / SQL injection surface"],
    [/tee|keystore|keymaster|gatekeeper|biometric/, "tee-security", "Trusted execution / credential surface"],
    [/telecom|ims|ril|baseband|modem/, "telecom", "Telephony stack surface"],
    [/bluetooth|wifi|nfc|uwb/, "wireless", "Proximity attack surface"],
    [/native|jni|\.so|hal|kernel|driver/, "native", "Memory corruption surface"],
    [/permission|appops|accessibility/, "permission", "Permission model surface"],
    [/receiver|broadcast/, "broadcast-receiver", "Intent spoofing surface"],
    [/activity|deeplink|deep link|webview/, "activity-deeplink", "Deeplink / WebView bridge surface"],
    [/service/, "service", "Background execution / privilege boundary"],
  ];
  for (const [re, cls, note] of rules) {
    if (re.test(name) || re.test(type)) return { class: cls, note, component: input.component ? truncate(input.component, MAX_COMPONENT) : null };
  }
  return { class: "app-logic", note: "General application logic surface", component: input.component ? truncate(input.component, MAX_COMPONENT) : null };
}

// CVSS 3.1 这块照 FIRST 官方公式抄的，别自己“优化”。
// 尤其是 round-up，第一次我用普通四舍五入，9.8 算成了 9.7，
// 跟官方计算器对不上才发现。test 里留了几个官方向量盯着。

const CVSS_VALUES = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  // PR 的权重看 S，这个表拆两层就是因为这个
  PR: { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } },
  UI: { N: 0.85, R: 0.62 },
  C: { H: 0.56, L: 0.22, N: 0 },
  I: { H: 0.56, L: 0.22, N: 0 },
  A: { H: 0.56, L: 0.22, N: 0 },
};
const CVSS_ORDER = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"];
const CVSS_ALLOWED = { AV: "NALP", AC: "LH", PR: "NLH", UI: "NR", S: "UC", C: "HLN", I: "HLN", A: "HLN" };

function cvssRoundUp(x) {
  const intInput = Math.round(x * 100000);
  if (intInput % 10000 === 0) return intInput / 100000;
  return (Math.floor(intInput / 10000) + 1) / 10;
}

export function cvssBaseScore(m) {
  const c = CVSS_VALUES.C[m.C], i = CVSS_VALUES.I[m.I], a = CVSS_VALUES.A[m.A];
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = m.S === "U"
    ? 6.42 * iss
    : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const exploitability = 8.22 * CVSS_VALUES.AV[m.AV] * CVSS_VALUES.AC[m.AC]
    * CVSS_VALUES.PR[m.S][m.PR] * CVSS_VALUES.UI[m.UI];
  if (impact <= 0) return 0;
  return m.S === "U"
    ? cvssRoundUp(Math.min(impact + exploitability, 10))
    : cvssRoundUp(Math.min(1.08 * (impact + exploitability), 10));
}

function cvssSeverity(score) {
  return score === 0 ? "None" : score < 4 ? "Low" : score < 7 ? "Medium"
    : score < 9 ? "High" : "Critical";
}

export function parseCvssVector(vector) {
  // 严格解析：以前 AV:N:extra 能蒙混过关（split 后第三段被丢），
  // 尾斜杠、小写也各行其是。vector 是给人对账的，宁可报错。
  const parts = String(vector || "").trim().split("/");
  if (parts[0] !== "CVSS:3.1") throw new Error("vector must start with CVSS:3.1");
  if (parts.length !== CVSS_ORDER.length + 1)
    throw new Error(`vector must have exactly ${CVSS_ORDER.length} metrics`);
  const metrics = {};
  for (const part of parts.slice(1)) {
    const seg = part.split(":");
    if (seg.length !== 2) throw new Error(`invalid CVSS metric: ${part}`);
    const [key, value] = seg;
    if (!CVSS_ORDER.includes(key) || value.length !== 1 || !CVSS_ALLOWED[key].includes(value))
      throw new Error(`invalid CVSS metric: ${part}`);
    if (Object.hasOwn(metrics, key)) throw new Error(`duplicate CVSS metric: ${key}`);
    metrics[key] = value;
  }
  for (const key of CVSS_ORDER)
    if (!Object.hasOwn(metrics, key)) throw new Error(`missing CVSS metric: ${key}`);
  return metrics;
}

const CIA_BY_IMPACT = {
  none: ["N", "N", "N"], low: ["L", "N", "N"], medium: ["L", "L", "N"],
  high: ["H", "L", "L"], critical: ["H", "H", "H"],
};
const CIA_WORD = { none: "N", low: "L", high: "H" };

// 两种用法：直接给 vector 就只算分；不给就从 triage 字段推。
// 推导理由都塞进 rationale，评委/同事问“AV 为啥是 L”能直接看。
// 单项也能 override（attackVector 这些），override 优先。
// override 规范化：小写 "n" 以前直接抛错、"medium" 这种非法 CIA 值
// 以前静默忽略还谎称 derived。现在统一转大写/认全词，非法就报错。
function metricOverride(raw, key, field) {
  if (raw === undefined || raw === null || raw === "") return undefined;
  const v = String(raw).trim().toUpperCase();
  if (v.length !== 1 || !CVSS_ALLOWED[key].includes(v))
    throw new Error(`invalid ${field}: ${raw} (expected one of ${CVSS_ALLOWED[key].split("").join("/")})`);
  return v;
}
function ciaOverride(raw, field) {
  if (raw === undefined || raw === null || raw === "") return undefined;
  const v = String(raw).trim().toLowerCase();
  if (Object.hasOwn(CIA_WORD, v)) return CIA_WORD[v];
  if (["n", "l", "h"].includes(v)) return v.toUpperCase();
  throw new Error(`invalid ${field}: ${raw} (expected none/low/high)`);
}
function scopeOverride(raw) {
  if (raw === undefined || raw === null || raw === "") return undefined;
  const v = String(raw).trim().toLowerCase();
  if (v === "u" || v === "unchanged") return "U";
  if (v === "c" || v === "changed") return "C";
  throw new Error(`invalid scope: ${raw} (expected U/C)`);
}

export function exportCvss(rawInput = {}) {
  const input = asObject(rawInput);
  if (input.vector) {
    const metrics = parseCvssVector(input.vector);
    const baseScore = cvssBaseScore(metrics);
    return { vector: `CVSS:3.1/${CVSS_ORDER.map(k => `${k}:${metrics[k]}`).join("/")}`,
      baseScore, baseSeverity: cvssSeverity(baseScore), metrics,
      rationale: ["vector supplied by caller; scored with the FIRST CVSS 3.1 base formula"] };
  }
  const why = []; // rationale 太长了，内部就叫 why
  const cls = classifyComponent(input).class;
  const pick = (explicit, derived, note) => {
    if (explicit) { why.push(note.replace("derived", "caller override")); return explicit; }
    why.push(note); return derived;
  };
  const exported = parseBool(input.exported, "exported");
  const permissionGuard = parseBool(input.permissionGuard, "permissionGuard");
  const requiresUI = parseBool(input.requiresUserInteraction, "requiresUserInteraction");
  const privEsc = parseBool(input.privilegeEscalation, "privilegeEscalation");
  const impactKey = enumValue(IMPACT, input.impact, "medium", "impact");
  const exploitKey = enumValue(EXPLOITABILITY, input.exploitability, "poc", "exploitability");
  const AV = pick(metricOverride(input.attackVector, "AV", "attackVector"),
    /deeplink|deep link|webview/i.test(truncate(input.component, MAX_COMPONENT)) ? "N"
      : cls === "wireless" || cls === "telecom" ? "A" : "L",
    `AV derived from component class ${cls} (deeplink/WebView=Network, wireless/telecom=Adjacent, else Local app)`);
  const AC = pick(metricOverride(input.attackComplexity, "AC", "attackComplexity"),
    exploitKey === "theoretical" ? "H" : "L",
    "AC derived from exploitability (theoretical=High, else Low)");
  const PR = pick(metricOverride(input.privilegesRequired, "PR", "privilegesRequired"),
    exported && !permissionGuard ? "N" : "L",
    "PR derived from exported/permission state (unguarded export=None, else Low)");
  const UI = pick(metricOverride(input.userInteraction, "UI", "userInteraction"),
    requiresUI === false ? "N" : "R",
    "UI derived from requiresUserInteraction");
  const S = pick(scopeOverride(input.scope), privEsc ? "C" : "U",
    "S derived from privilegeEscalation (escalation=Changed)");
  const [dc, di, da] = CIA_BY_IMPACT[impactKey];
  const C = pick(ciaOverride(input.confidentiality, "confidentiality"), dc,
    `C derived from impact ${impactKey}`);
  const I = pick(ciaOverride(input.integrity, "integrity"), di,
    `I derived from impact ${impactKey}`);
  const A = pick(ciaOverride(input.availability, "availability"), da,
    `A derived from impact ${impactKey}`);
  const metrics = { AV, AC, PR, UI, S, C, I, A };
  const baseScore = cvssBaseScore(metrics);
  return { vector: `CVSS:3.1/${CVSS_ORDER.map(k => `${k}:${metrics[k]}`).join("/")}`,
    baseScore, baseSeverity: cvssSeverity(baseScore), metrics, rationale: why };
}

// 打分权重是我按平时 triage 习惯拍的，不是 CVSS 换算，两个分并排看

export function scoreVuln(rawInput = {}) {
  const input = asObject(rawInput);
  const reasons = []; // 给人看的加分流水
  let score = 0;
  const impactKey = enumValue(IMPACT, input.impact, "medium", "impact");
  const impact = IMPACT[impactKey];
  score += impact * 4; reasons.push(`impact ${impactKey}: +${impact * 4}`);
  const exploitKey = enumValue(EXPLOITABILITY, input.exploitability, "poc", "exploitability");
  const exp = EXPLOITABILITY[exploitKey];
  score += exp * 25; reasons.push(`exploitability ${exploitKey}: +${(exp * 25).toFixed(1)}`);
  const exported = parseBool(input.exported, "exported");
  const permissionGuard = parseBool(input.permissionGuard, "permissionGuard");
  if (exported && !permissionGuard) { score += 15; reasons.push("exported without permission guard: +15"); }
  else if (exported) { score += 5; reasons.push("exported with permission guard: +5"); }
  if (parseBool(input.requiresUserInteraction, "requiresUserInteraction") === false) { score += 10; reasons.push("no user interaction: +10"); }
  if (parseBool(input.privilegeEscalation, "privilegeEscalation")) { score += 10; reasons.push("privilege escalation: +10"); }
  if (parseBool(input.persistent, "persistent")) { score += 5; reasons.push("persistence: +5"); }
  const versions = parseCount(input.affectedVersions, "affectedVersions");
  if (versions !== undefined && versions >= 3) { score += 5; reasons.push("wide version range: +5"); }
  score = Math.max(0, Math.min(100, Math.round(score)));
  // impact=none 还能靠布尔字段堆到 High 是刷分口子，CVSS 那边是 0 分，
  // 两个分并排自相矛盾。封顶 Informational，理由写明。
  if (impactKey === "none" && score > 19) {
    reasons.push(`impact none: score capped at 19 (was ${score})`);
    score = 19;
  }
  const sev = score >= 85 ? "Critical" : score >= 65 ? "High" : score >= 40 ? "Medium" : score >= 20 ? "Low" : "Informational";
  const slaDays = { Critical: 7, High: 30, Medium: 90, Low: 180, Informational: 365 }[sev];
  const bountyBandUSD = { Critical: "3800-12000", High: "450-3800", Medium: "90-450", Low: "7-30", Informational: "0" }[sev]; // 只是量级参考，各厂商表差很多
  return { score, severity: sev, slaDays, bountyBandUSD, reasons,
    componentClass: classifyComponent(input).class, cvss: exportCvss(input) };
}

const REMEDIATION = {
  // provider 是我平时报得最多的，写细一点；其余先给能落地的几条
  "content-provider": ["Set android:exported=false unless sharing is required", "Enforce signature-level read/write permissions", "Parameterize all SQL; validate projection/selection arguments", "Canonicalize file paths and reject ../ traversal in openFile"],
  "service": ["Export only with signature permission", "Validate caller UID/package on every bind/start", "Never trust intent extras for privileged actions"],
  "broadcast-receiver": ["Use explicit intents and signature permissions", "Validate sender for sensitive actions", "Set android:exported=false for internal receivers"],
  "activity-deeplink": ["Allowlist deeplink hosts/paths; validate all parameters", "Do not expose JavaScript bridges to untrusted origins", "Require user confirmation before privileged actions from deeplinks"],
  "native": ["Bounds-check all lengths from IPC", "Enable ASAN/fuzzing in CI (libFuzzer/AFL)", "Use safe languages or checked wrappers at trust boundaries"],
  "tee-security": ["Bind keys to user authentication where required", "Rate-limit and audit sensitive operations", "Keep secrets out of normal-world logs"],
  "telecom": ["Validate IMS/RIL message fields before use", "Require privileged permission for telephony actions", "Fuzz modem-facing parsers with malformed PDUs"],
  "wireless": ["Require pairing/bonding for sensitive characteristics", "Validate lengths in GATT/profile parsers", "Rate-limit connection attempts and require user confirmation for new bonds"],
  "installer-ota": ["Verify package signature and installer source", "Require user confirmation for installs", "Sign OTA payloads and enforce anti-rollback"],
  "permission": ["Check permission at use site, not only at entry", "Avoid confused-deputy flows; clear identity when acting for callers"],
  "app-logic": ["Validate all external input", "Apply least privilege", "Add regression tests for the reported case"],
};

export function suggestRemediation(rawInput = {}) {
  const input = asObject(rawInput);
  const cls = classifyComponent(input).class;
  const scored = scoreVuln(input);
  return { componentClass: cls, severity: scored.severity, slaDays: scored.slaDays,
    cvss: scored.cvss,
    steps: REMEDIATION[cls] || REMEDIATION["app-logic"],
    verification: ["Reproduce with PoC on a patched build (must fail)", "Run component's unit/instrumentation tests", "Confirm no sibling components share the pattern"] };
}

export function generateJiraIssue(rawInput = {}) {
  const input = asObject(rawInput);
  const s = scoreVuln(input);
  const r = suggestRemediation(input);
  // Jira summary 硬上限 255，title 再长也得截，不然建单 400
  const title = truncate(
    `[${s.severity}] ${truncate(input.title, MAX_TITLE) || "Android vulnerability"} (${truncate(input.component, MAX_COMPONENT) || "unknown component"})`,
    MAX_TITLE);
  const description = [
    `Severity: ${s.severity} (${s.score}/100), SLA ${s.slaDays} days, indicative bounty band $${s.bountyBandUSD}`,
    `CVSS 3.1: ${s.cvss.baseScore.toFixed(1)} ${s.cvss.baseSeverity} (${s.cvss.vector})`,
    `Component class: ${s.componentClass}`,
    "", "## Summary", truncate(input.summary, MAX_SUMMARY) || "(no summary provided)",
    "", "## Scoring rationale", ...s.reasons.map(x => `- ${x}`),
    "", "## CVSS derivation", ...s.cvss.rationale.map(x => `- ${x}`),
    "", "## Remediation", ...r.steps.map((x, i) => `${i + 1}. ${x}`),
    "", "## Verification", ...r.verification.map(x => `- ${x}`),
  ].join("\n");
  return { summary: title, description, priority: { Critical: "Highest", High: "High", Medium: "Medium", Low: "Low", Informational: "Lowest" }[s.severity],
    labels: ["android-security", s.componentClass, s.severity.toLowerCase(), `cvss-${s.cvss.baseScore.toFixed(1)}`],
    issuetype: "Bug", score: s };
}

// 去重没上 embedding，一是 Forge 里不想塞模型，二是 triage 的人
// 需要看到底哪几个词撞了。Jaccard + 同组件加权，够用了。
// stopwords 是拿几份旧报告试出来的，com/android 这种不去掉，
// 随便两个报告相似度都虚高。

const STOPWORDS = new Set(("the a an and or of to in on via with without for from by at is are can be " +
  "this that it its as into when then than app android vulnerability issue bug report com org net www").split(" "));

export function reportTokens(rawReport = {}) {
  const report = asObject(rawReport);
  // 先截断再分词，10 万字 title 不该把 token 化拖成 DoS
  const text = [truncate(report.title, MAX_TITLE), truncate(report.summary, MAX_SUMMARY),
    truncate(report.component, MAX_COMPONENT)]
    .filter(Boolean).join(" ")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase();
  return new Set(text.split(/[^a-z0-9]+/)
    .filter(t => t.length > 2 && !STOPWORDS.has(t)));
}

function componentLeaf(report = {}) {
  return truncate(report.component, MAX_COMPONENT).split(/[.\s/]/).filter(Boolean).pop()?.toLowerCase() || "";
}

// token/leaf/class 每份报告只算一次。以前两两比对时每对都重算，
// 2000 条就是近 200 万次重复 token 化，纯浪费。
function prepare(report) {
  const r = asObject(report);
  return { report: r, tokens: reportTokens(r), leaf: componentLeaf(r),
    cls: classifyComponent(r).class };
}

function similarityPrepared(a, b) {
  const shared = [...a.tokens].filter(t => b.tokens.has(t)).sort();
  const union = new Set([...a.tokens, ...b.tokens]).size;
  let similarity = union ? shared.length / union : 0;
  const signals = [`token Jaccard ${similarity.toFixed(3)} (${shared.length}/${union} terms)`];
  if (a.leaf && a.leaf === b.leaf) {
    similarity += 0.15; signals.push("same component: +0.15");
  }
  if (a.cls === b.cls && a.cls !== "app-logic") {
    similarity += 0.05; signals.push(`same component class (${a.cls}): +0.05`);
  }
  similarity = Math.min(1, Math.round(similarity * 1000) / 1000);
  const verdict = similarity >= 0.6 ? "duplicate"
    : similarity >= 0.4 ? "likely-duplicate"
    : similarity >= 0.25 ? "possible-duplicate" : "distinct";
  return { similarity, verdict, sharedTerms: shared.slice(0, 12), signals };
}

export function reportSimilarity(a = {}, b = {}) {
  return similarityPrepared(prepare(a), prepare(b));
}

function parseThreshold(raw) {
  if (raw === undefined || raw === null || raw === "") return 0.25;
  const n = Number(raw);
  if (!Number.isFinite(n)) throw new Error(`invalid threshold: ${raw} (expected a number 0-1)`);
  // 钳到 [0,1]：负数以前把 distinct 全报出来，>1 全吞，都不是调用方本意
  return Math.min(1, Math.max(0, n));
}

// 给 report 就跟 candidates 比；不给就整批两两比。
// threshold 默认 0.25，再低误报就多了。
export function findDuplicates(rawInput = {}) {
  const input = asObject(rawInput);
  const threshold = parseThreshold(input.threshold);
  if (Object.hasOwn(input, "report") && input.report !== undefined &&
      (asObject(input.report) === input.report || Array.isArray(input.candidates))) {
    const { items, dropped } = cleanReports(input.candidates, "candidates");
    const base = prepare(input.report);
    const matches = items
      .map(({ report: c, index }) => ({ index,
        title: truncate(c.title, MAX_TITLE) || "(untitled)",
        component: c.component ? truncate(c.component, MAX_COMPONENT) : null,
        ...similarityPrepared(base, prepare(c)) }))
      .filter(m => m.similarity >= threshold)
      .sort((x, y) => y.similarity - x.similarity);
    return { threshold, checked: items.length, dropped, matches };
  }
  const { items, dropped } = cleanReports(input.reports);
  const prepared = items.map(({ report, index }) => ({ ...prepare(report), index }));
  const pairs = [];
  for (let i = 0; i < prepared.length; i++)
    for (let j = i + 1; j < prepared.length; j++) {
      const sim = similarityPrepared(prepared[i], prepared[j]);
      if (sim.similarity >= threshold)
        pairs.push({ a: { index: prepared[i].index, title: truncate(prepared[i].report.title, MAX_TITLE) || "(untitled)" },
          b: { index: prepared[j].index, title: truncate(prepared[j].report.title, MAX_TITLE) || "(untitled)" }, ...sim });
    }
  pairs.sort((x, y) => y.similarity - x.similarity);
  return { threshold, checked: items.length, dropped, pairs };
}

export function triageBatch(rawInput = {}) {
  const input = asObject(rawInput);
  const { items, dropped } = cleanReports(input.reports);
  const reports = items.map(x => x.report);
  const scored = reports.map(r => ({ title: truncate(r.title, MAX_TITLE) || "(untitled)", ...scoreVuln(r) }))
    .sort((a, b) => b.score - a.score);
  return { count: scored.length, dropped, queue: scored,
    summary: scored.reduce((acc, x) => (acc[x.severity] = (acc[x.severity] || 0) + 1, acc), {}),
    // 队列里顺手标一下重复，免得同一个洞开两张单
    duplicates: findDuplicates({ reports, threshold: 0.4 }).pairs };
}
