// triage 核心就放这一个文件了，纯函数不碰 I/O。
// Forge action、本地 MCP、demo、test 都 import 它，省得改一处漏一处。
// 分数必须可复现：同样的输入进来，结果不能飘。

const IMPACT = { none: 0, low: 2, medium: 5, high: 8, critical: 10 };
const EXPLOITABILITY = { theoretical: 0.3, poc: 0.6, functional: 0.85, weaponized: 1 };

export function classifyComponent(input = {}) {
  const name = String(input.component || "").toLowerCase();
  const type = String(input.componentType || "").toLowerCase();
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
    if (re.test(name) || re.test(type)) return { class: cls, note, component: input.component || null };
  }
  return { class: "app-logic", note: "General application logic surface", component: input.component || null };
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
  const parts = String(vector || "").trim().split("/");
  if (parts[0] !== "CVSS:3.1") throw new Error("vector must start with CVSS:3.1");
  const metrics = {};
  for (const part of parts.slice(1)) {
    const [key, value] = part.split(":");
    if (!CVSS_ORDER.includes(key) || !CVSS_ALLOWED[key].includes(value || ""))
      throw new Error(`invalid CVSS metric: ${part}`);
    if (metrics[key]) throw new Error(`duplicate CVSS metric: ${key}`);
    metrics[key] = value;
  }
  for (const key of CVSS_ORDER)
    if (!metrics[key]) throw new Error(`missing CVSS metric: ${key}`);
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
export function exportCvss(input = {}) {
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
  const AV = pick(input.attackVector,
    /deeplink|deep link|webview/i.test(String(input.component || "")) ? "N"
      : cls === "wireless" || cls === "telecom" ? "A" : "L",
    `AV derived from component class ${cls} (deeplink/WebView=Network, wireless/telecom=Adjacent, else Local app)`);
  const AC = pick(input.attackComplexity,
    String(input.exploitability || "poc").toLowerCase() === "theoretical" ? "H" : "L",
    "AC derived from exploitability (theoretical=High, else Low)");
  const PR = pick(input.privilegesRequired,
    input.exported && !input.permissionGuard ? "N" : "L",
    "PR derived from exported/permission state (unguarded export=None, else Low)");
  const UI = pick(input.userInteraction,
    input.requiresUserInteraction === false ? "N" : "R",
    "UI derived from requiresUserInteraction");
  const S = pick(input.scope, input.privilegeEscalation ? "C" : "U",
    "S derived from privilegeEscalation (escalation=Changed)");
  const impactKey = String(input.impact || "medium").toLowerCase();
  const [dc, di, da] = CIA_BY_IMPACT[impactKey] || CIA_BY_IMPACT.medium;
  const C = pick(CIA_WORD[String(input.confidentiality || "").toLowerCase()], dc,
    `C derived from impact ${impactKey}`);
  const I = pick(CIA_WORD[String(input.integrity || "").toLowerCase()], di,
    `I derived from impact ${impactKey}`);
  const A = pick(CIA_WORD[String(input.availability || "").toLowerCase()], da,
    `A derived from impact ${impactKey}`);
  const metrics = { AV, AC, PR, UI, S, C, I, A };
  for (const key of CVSS_ORDER)
    if (!CVSS_ALLOWED[key].includes(metrics[key]))
      throw new Error(`invalid value for ${key}: ${metrics[key]}`);
  const baseScore = cvssBaseScore(metrics);
  return { vector: `CVSS:3.1/${CVSS_ORDER.map(k => `${k}:${metrics[k]}`).join("/")}`,
    baseScore, baseSeverity: cvssSeverity(baseScore), metrics, rationale: why };
}

// 打分权重是我按平时 triage 习惯拍的，不是 CVSS 换算，两个分并排看

export function scoreVuln(input = {}) {
  const reasons = []; // 给人看的加分流水
  let score = 0;
  const impact = IMPACT[String(input.impact || "medium").toLowerCase()] ?? 5;
  score += impact * 4; reasons.push(`impact ${input.impact || "medium"}: +${impact * 4}`);
  const exp = EXPLOITABILITY[String(input.exploitability || "poc").toLowerCase()] ?? 0.6;
  score += exp * 25; reasons.push(`exploitability ${input.exploitability || "poc"}: +${(exp * 25).toFixed(1)}`);
  if (input.exported && !input.permissionGuard) { score += 15; reasons.push("exported without permission guard: +15"); }
  else if (input.exported) { score += 5; reasons.push("exported with permission guard: +5"); }
  if (input.requiresUserInteraction === false) { score += 10; reasons.push("no user interaction: +10"); }
  if (input.privilegeEscalation) { score += 10; reasons.push("privilege escalation: +10"); }
  if (input.persistent) { score += 5; reasons.push("persistence: +5"); }
  if (input.affectedVersions && Number(input.affectedVersions) >= 3) { score += 5; reasons.push("wide version range: +5"); }
  score = Math.max(0, Math.min(100, Math.round(score)));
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

export function suggestRemediation(input = {}) {
  const cls = classifyComponent(input).class;
  const scored = scoreVuln(input);
  return { componentClass: cls, severity: scored.severity, slaDays: scored.slaDays,
    cvss: scored.cvss,
    steps: REMEDIATION[cls] || REMEDIATION["app-logic"],
    verification: ["Reproduce with PoC on a patched build (must fail)", "Run component's unit/instrumentation tests", "Confirm no sibling components share the pattern"] };
}

export function generateJiraIssue(input = {}) {
  const s = scoreVuln(input);
  const r = suggestRemediation(input);
  const title = `[${s.severity}] ${input.title || "Android vulnerability"} (${input.component || "unknown component"})`;
  const description = [
    `Severity: ${s.severity} (${s.score}/100), SLA ${s.slaDays} days, indicative bounty band $${s.bountyBandUSD}`,
    `CVSS 3.1: ${s.cvss.baseScore.toFixed(1)} ${s.cvss.baseSeverity} (${s.cvss.vector})`,
    `Component class: ${s.componentClass}`,
    "", "## Summary", input.summary || "(no summary provided)",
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

export function reportTokens(report = {}) {
  const text = [report.title, report.summary, report.component]
    .filter(Boolean).join(" ")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase();
  return new Set(text.split(/[^a-z0-9]+/)
    .filter(t => t.length > 2 && !STOPWORDS.has(t)));
}

function componentLeaf(report = {}) {
  return String(report.component || "").split(/[.\s/]/).filter(Boolean).pop()?.toLowerCase() || "";
}

export function reportSimilarity(a = {}, b = {}) {
  const ta = reportTokens(a), tb = reportTokens(b);
  const shared = [...ta].filter(t => tb.has(t)).sort();
  const union = new Set([...ta, ...tb]).size;
  let similarity = union ? shared.length / union : 0;
  const signals = [`token Jaccard ${similarity.toFixed(3)} (${shared.length}/${union} terms)`];
  if (componentLeaf(a) && componentLeaf(a) === componentLeaf(b)) {
    similarity += 0.15; signals.push("same component: +0.15");
  }
  const classA = classifyComponent(a).class, classB = classifyComponent(b).class;
  if (classA === classB && classA !== "app-logic") {
    similarity += 0.05; signals.push(`same component class (${classA}): +0.05`);
  }
  similarity = Math.min(1, Math.round(similarity * 1000) / 1000);
  const verdict = similarity >= 0.6 ? "duplicate"
    : similarity >= 0.4 ? "likely-duplicate"
    : similarity >= 0.25 ? "possible-duplicate" : "distinct";
  return { similarity, verdict, sharedTerms: shared.slice(0, 12), signals };
}

// 给 report 就跟 candidates 比；不给就整批两两比。
// threshold 默认 0.25，再低误报就多了。
export function findDuplicates(input = {}) {
  const threshold = Number.isFinite(Number(input.threshold)) && input.threshold !== undefined
    ? Number(input.threshold) : 0.25;
  if (input.report) {
    const candidates = Array.isArray(input.candidates) ? input.candidates : [];
    const matches = candidates
      .map((c, index) => ({ index, title: c.title || "(untitled)",
        component: c.component || null, ...reportSimilarity(input.report, c) }))
      .filter(m => m.similarity >= threshold)
      .sort((x, y) => y.similarity - x.similarity);
    return { threshold, checked: candidates.length, matches };
  }
  const reports = Array.isArray(input.reports) ? input.reports : [];
  const pairs = [];
  for (let i = 0; i < reports.length; i++)
    for (let j = i + 1; j < reports.length; j++) {
      const sim = reportSimilarity(reports[i], reports[j]);
      if (sim.similarity >= threshold)
        pairs.push({ a: { index: i, title: reports[i].title || "(untitled)" },
          b: { index: j, title: reports[j].title || "(untitled)" }, ...sim });
    }
  pairs.sort((x, y) => y.similarity - x.similarity);
  return { threshold, checked: reports.length, pairs };
}

export function triageBatch(input = {}) {
  const items = Array.isArray(input.reports) ? input.reports : [];
  const scored = items.map(r => ({ title: r.title || "(untitled)", ...scoreVuln(r) }))
    .sort((a, b) => b.score - a.score);
  return { count: scored.length, queue: scored,
    summary: scored.reduce((acc, x) => (acc[x.severity] = (acc[x.severity] || 0) + 1, acc), {}),
    // 队列里顺手标一下重复，免得同一个洞开两张单
    duplicates: findDuplicates({ reports: items, threshold: 0.4 }).pairs };
}
