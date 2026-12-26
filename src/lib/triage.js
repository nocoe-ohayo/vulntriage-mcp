// triage 核心就放这一个文件了，纯函数不碰 I/O。
// Forge action、本地 MCP、demo、test 都 import 它，省得改一处漏一处。
// 分数必须可复现：同样的输入进来，结果不能飘。

const IMPACT = { none: 0, low: 2, medium: 5, high: 8, critical: 10 };
const EXPLOITABILITY = { theoretical: 0.3, poc: 0.6, functional: 0.85, weaponized: 1 };

// 上限都是被真实输入打过才加的：batch 没上限时 2000 条两两比对
// 跑 22 秒，Forge 256MB 直接挂。100 条 pairs 也就 4950 对，够用了。
export const MAX_BATCH = 100;
// SARIF driver / MCP serverInfo 报的版本，跟 package.json 一起 bump，
// test 里盯着两边对齐，别只改一边。
export const VERSION = "3.25.0";
const MAX_OUT = 50; // pairs/matches 最多回 50 条，100 条全同就是 4950 对，全塞回去 agent 上下文先爆了
const MAX_TITLE = 255;      // Jira summary 上限就是 255
const MAX_SUMMARY = 5000;   // description 里 summary 段的截断
const MAX_COMPONENT = 500;

// 入口先把输入收拾成普通对象。null / 数组 / 字符串混进来别直接崩，
// agent 传参什么形状都可能有。
function asObject(x) {
  return x && typeof x === "object" && !Array.isArray(x) ? x : {};
}

// manifest 每工具最多 10 个 input，布尔字段挤不下，合成 flags 字符串
// 例: "exported,no-ui,privesc" 旧布尔字段照样认，flags 只补没给的
function expandFlags(raw) {
  const input = { ...asObject(raw) };
  if (input.flags === undefined || input.flags === null || input.flags === "") return input;
  const toks = String(input.flags).toLowerCase().split(/[\s,;|]+/).filter(Boolean);
  const set = (k,v)=>{ if (input[k]===undefined) input[k]=v; };
  for (const t of toks) {
    if (t==="exported") set("exported",true);
    else if (t==="guarded"||t==="permissionguard") set("permissionGuard",true);
    else if (t==="unguarded"||t==="no-guard") set("permissionGuard",false);
    else if (t==="no-ui"||t==="noui") set("requiresUserInteraction",false);
    else if (t==="ui") set("requiresUserInteraction",true);
    else if (t==="privesc"||t==="privilegeescalation") set("privilegeEscalation",true);
    else if (t==="persistent") set("persistent",true);
    else throw new Error(`unknown flag: ${t} (use exported,guarded,no-ui,ui,privesc,persistent)`);
  }
  return input;
}

function truncate(s, max) {
  const str = s == null ? "" : String(s);
  if (str.length <= max) return str;
  // 按码点切，UTF-16 slice 会切出孤立代理字符，Jira 可能拒收
  return [...str].slice(0, max - 1).join("") + "…";
}
// 错误信息别原样回显超长输入，不然一个 10 万字字段把 error 撑爆
const echo = (raw) => truncate(raw, 80);
// 枚举校验：以前 impact:"critcal" 静默变 medium，triage 场景这是漏报。
// 原型键也要挡，impact:"constructor" 以前能把 CIA 表查出构造函数来崩。
function enumValue(table, raw, fallback, field) {
  if (raw === undefined || raw === null || raw === "") return fallback;
  const key = String(raw).trim().toLowerCase();
  if (!Object.hasOwn(table, key))
    throw new Error(`invalid ${field}: ${echo(raw)} (expected one of ${Object.keys(table).join("/")})`);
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
  throw new Error(`invalid ${field}: expected boolean, got ${echo(JSON.stringify(raw))}`);
}
function parseCount(raw, field) {
  if (raw === undefined || raw === null || raw === "") return undefined;
  // Number(true)=1、Number([5])=5 这种强转以前都蒙混过关，只认数字/数字串
  if (typeof raw !== "number" && typeof raw !== "string")
    throw new Error(`invalid ${field}: ${echo(raw)}`);
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) throw new Error(`invalid ${field}: ${echo(raw)}`);
  return n;
}
// 批量入口共用：过滤 null/非对象条目（保留原 index 方便对号），超限直接报错
function cleanReports(raw, field = "reports") {
  // 不是数组就报错。以前静默当空批，调用方还以为"查过了没重复"
  if (!Array.isArray(raw)) throw new Error(`${field} must be an array`);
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

// 词边界匹配。以前是裸子串：RotationActivity 命中 ota、
// com.example.sims 命中 ims、AprilService 命中 ril、Challenge 命中
// hal，日常真实名字就误报，分类错了连带 CVSS AV 和 remediation 一起错。
// 现在先切词：驼峰拆分 + 非字母数字分隔 + 相邻词拼接（deep+link），
// 关键词必须等于一个完整词。长关键词允许做全小写连写名的前后缀
// （keystoreservice），短的（ota/ims/ril/hal/tee）绝不许。
function componentWords(text) {
  const words = new Set();
  for (const chunk of String(text || "").split(/[^A-Za-z0-9]+/).filter(Boolean)) {
    words.add(chunk.toLowerCase());
    const parts = chunk
      .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
      .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
      .toLowerCase().split(" ").filter(Boolean);
    parts.forEach((w, i) => {
      words.add(w);
      if (i + 1 < parts.length) words.add(w + parts[i + 1]);
    });
  }
  return words;
}
function hasKeyword(words, keywords) {
  for (const kw of keywords) {
    if (words.has(kw)) return true;
    if (kw.length >= 7)
      for (const w of words)
        if (w.length > kw.length && (w.startsWith(kw) || w.endsWith(kw))) return true;
  }
  return false;
}

export function classifyComponent(rawInput = {}) {
  const input = asObject(rawInput);
  const words = new Set([
    ...componentWords(truncate(input.component, MAX_COMPONENT)),
    ...componentWords(truncate(input.componentType, MAX_COMPONENT)),
  ]);
  // 顺序别乱动。之前 service 放太靠前，ImsService 直接被吞成普通
  // service，telecom 那条永远轮不到；BluetoothGattService 同理。
  // 所以具体的先匹配，service 这种大词垫底。
  // 具体的领域词排前面，provider/service/activity 这种组件形态词垫底。
  // 以前 provider 在 tee 前面，KeystoreProvider 被判成普通 provider，
  // remediation 给的全是 SQL 那套，完全跑偏。zip/archive 同理，
  // ZipSlipService 以前就是个普通 service。
  const rules = [
    [["package", "installer", "install", "ota", "update", "externalapi"], "installer-ota", "Silent install / update integrity surface"],
    [["tee", "keystore", "keymaster", "gatekeeper", "biometric"], "tee-security", "Trusted execution / credential surface"],
    [["telecom", "ims", "ril", "baseband", "modem"], "telecom", "Telephony stack surface"],
    [["bluetooth", "wifi", "nfc", "uwb"], "wireless", "Proximity attack surface"],
    [["zip", "archive", "unzip", "extractor", "extraction", "traversal"], "archive-extraction", "Archive extraction / path traversal surface"],
    [["native", "jni", "so", "hal", "kernel", "driver"], "native", "Memory corruption surface"],
    [["permission", "appops", "accessibility"], "permission", "Permission model surface"],
    [["provider", "contentprovider"], "content-provider", "Data exposure / SQL injection surface"],
    [["receiver", "broadcast"], "broadcast-receiver", "Intent spoofing surface"],
    [["activity", "deeplink", "webview"], "activity-deeplink", "Deeplink / WebView bridge surface"],
    [["service"], "service", "Background execution / privilege boundary"],
  ];
  const component = input.component ? truncate(input.component, MAX_COMPONENT) : null;
  let hit = null;
  for (const [keywords, cls, note] of rules)
    if (hasKeyword(words, keywords)) { hit = { class: cls, note, component }; break; }
  // 组件名只有形态词（CompressPreviewActivity 这种）或者啥也看不
  // 出来时，瞄一眼标题/摘要有没有 zip-slip 强信号，不然
  // remediation 只能给 activity 的通用话。只认这一个模式，
  // 别的词不从正文猜，免得标题提一嘴蓝牙就误判。
  if (!hit || hit.class === "activity-deeplink" || hit.class === "service") {
    const text = `${truncate(input.title, MAX_TITLE)} ${truncate(input.summary, MAX_SUMMARY)}`.toLowerCase();
    if (/zip[\s-]?slip|path traversal|directory traversal|archive extraction/.test(text))
      return { class: "archive-extraction", note: "Archive extraction / path traversal surface", component };
  }
  return hit || { class: "app-logic", note: "General application logic surface", component };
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
// temporal 三件套，以前带 E:P/RL:O/RC:C 的向量直接被拒，人家 FIRST
// 计算器导出来的就长这样。权重照规范 Table 16。
const CVSS_TEMPORAL = { E: { X: 1, U: 0.91, P: 0.94, F: 0.97, H: 1 },
  RL: { X: 1, O: 0.95, T: 0.96, W: 0.97, U: 1 },
  RC: { X: 1, U: 0.92, R: 0.96, C: 1 } };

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
  // NaN 以前一路比下去全是 false，最后落到 Critical，吓死人
  if (!Number.isFinite(score)) throw new Error(`invalid CVSS score: ${score}`);
  return score === 0 ? "None" : score < 4 ? "Low" : score < 7 ? "Medium"
    : score < 9 ? "High" : "Critical";
}

export function parseCvssVector(vector) {
  // 严格解析：以前 AV:N:extra 能蒙混过关（split 后第三段被丢），
  // 尾斜杠、小写也各行其是。vector 是给人对账的，宁可报错。
  const parts = String(vector || "").trim().split("/");
  if (parts[0] !== "CVSS:3.1") throw new Error("vector must start with CVSS:3.1");
  const metrics = {};
  for (const part of parts.slice(1)) {
    const seg = part.split(":");
    if (seg.length !== 2) throw new Error(`invalid CVSS metric: ${echo(part)}`);
    const [key, value] = seg;
    const ok = CVSS_ORDER.includes(key)
      ? value.length === 1 && CVSS_ALLOWED[key].includes(value)
      : Object.hasOwn(CVSS_TEMPORAL, key) && Object.hasOwn(CVSS_TEMPORAL[key], value);
    if (!ok) throw new Error(`invalid CVSS metric: ${echo(part)} (supported: base + temporal E/RL/RC)`);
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
    throw new Error(`invalid ${field}: ${echo(raw)} (expected one of ${CVSS_ALLOWED[key].split("").join("/")})`);
  return v;
}
function ciaOverride(raw, field) {
  if (raw === undefined || raw === null || raw === "") return undefined;
  const v = String(raw).trim().toLowerCase();
  if (Object.hasOwn(CIA_WORD, v)) return CIA_WORD[v];
  if (["n", "l", "h"].includes(v)) return v.toUpperCase();
  throw new Error(`invalid ${field}: ${echo(raw)} (expected none/low/high)`);
}
function scopeOverride(raw) {
  if (raw === undefined || raw === null || raw === "") return undefined;
  const v = String(raw).trim().toLowerCase();
  if (v === "u" || v === "unchanged") return "U";
  if (v === "c" || v === "changed") return "C";
  throw new Error(`invalid scope: ${echo(raw)} (expected U/C)`);
}

// 跨版本字段别静默吞：3.1 传 attackRequirements、4.0 传 scope，
// 以前直接忽略，调用方还以为生效了。报错说清是哪版的。
const ONLY40 = ["attackRequirements", "exploitMaturity",
  "subsequentConfidentiality", "subsequentIntegrity", "subsequentAvailability"];
const OVERRIDE_FIELDS = ["attackVector", "attackComplexity", "privilegesRequired",
  "userInteraction", "scope", "confidentiality", "integrity", "availability", ...ONLY40];
const given = (input, f) => input[f] !== undefined && input[f] !== null && input[f] !== "";
function rejectCrossVersion(input, version) {
  if (version === "3.1") {
    const bad = ONLY40.find(f => given(input, f));
    if (bad) throw new Error(`${bad} is CVSS 4.0 only; drop it or pass cvssVersion:"4.0"`);
  } else if (given(input, "scope")) {
    throw new Error('scope is CVSS 3.1 only; 4.0 uses subsequentConfidentiality/Integrity/Availability');
  }
  // 给了 vector 又给 override，以前 override 被默默丢掉
  if (input.vector) {
    const bad = OVERRIDE_FIELDS.find(f => given(input, f));
    if (bad) throw new Error(`${bad} override conflicts with supplied vector; pass one or the other`);
  }
}
// AV 推导看哪儿：组件名、componentType、标题、摘要都算。
// 以前只看组件名，componentType:"deeplink" 和标题里写的 deeplink
// 全被忽略，AV 给 L，明明是网络可达。deep link / web view 分开写也认。
function networkFacing(input) {
  const text = [input.component, input.componentType, input.title, input.summary]
    .map(x => truncate(x, MAX_SUMMARY)).join(" ");
  return hasKeyword(componentWords(text), ["deeplink", "webview"]) ||
    /deep[\s-]?link|web[\s-]?view/i.test(text);
}

function exportCvss31(rawInput = {}) {
  const input = asObject(rawInput);
  rejectCrossVersion(input, "3.1");
  if (input.vector) {
    const metrics = parseCvssVector(input.vector);
    const baseScore = cvssBaseScore(metrics);
    const tKeys = Object.keys(CVSS_TEMPORAL).filter(k => metrics[k]);
    const out = { version: "3.1",
      vector: `CVSS:3.1/${[...CVSS_ORDER, ...tKeys].map(k => `${k}:${metrics[k]}`).join("/")}`,
      baseScore, baseSeverity: cvssSeverity(baseScore), metrics, warnings: [],
      rationale: ["vector supplied by caller; scored with the FIRST CVSS 3.1 base formula"] };
    if (tKeys.length) {
      // temporal 分 = roundUp(base × E × RL × RC)，没给的按 X=1
      const f = tKeys.reduce((a, k) => a * CVSS_TEMPORAL[k][metrics[k]], 1);
      out.temporalScore = cvssRoundUp(baseScore * f);
      out.temporalSeverity = cvssSeverity(out.temporalScore);
      out.rationale.push("temporal metrics (E/RL/RC) applied on top of base score");
    }
    return out;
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
    networkFacing(input) ? "N"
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
  // 字段自相矛盾时别装没看见，标出来让 triage 的人自己判断
  const warnings = [];
  if (permissionGuard && PR === "N")
    warnings.push("permissionGuard=true but PR=None: a guarded export should require privileges");
  if (exported === false && permissionGuard)
    warnings.push("permissionGuard=true but exported=false: guard is moot on a non-exported component");
  if (S === "C" && privEsc !== true)
    warnings.push("scope=Changed but privilegeEscalation is not set");
  if ((impactKey === "none" || impactKey === "low") && [C, I, A].includes("H"))
    warnings.push(`impact=${impactKey} but a CIA metric is High: impact tier and CVSS disagree`);
  return { version: "3.1", vector: `CVSS:3.1/${CVSS_ORDER.map(k => `${k}:${metrics[k]}`).join("/")}`,
    baseScore, baseSeverity: cvssSeverity(baseScore), metrics, rationale: why, warnings };
}


// ---- CVSS 4.0 ----
// 4.0 没有公式：FIRST 把所有向量分成 270 个 MacroVector（EQ1-EQ6
// 等价类），查表拿天花板分，再按与类内最高严重向量的距离插值扣分。
// lookup 表抄自 FIRST 官方参考实现 cvss_lookup.js（BSD-2-Clause），
// EQ 定义/距离/深度按规范 Tables 24-30。别自己改表里的数字。

const CVSS40_LOOKUP = {
  "000000":10,"000001":9.9,"000010":9.8,"000011":9.5,"000020":9.5,"000021":9.2,"000100":10,"000101":9.6,"000110":9.3,"000111":8.7,"000120":9.1,"000121":8.1,"000200":9.3,"000201":9,"000210":8.9,"000211":8,"000220":8.1,"000221":6.8,
  "001000":9.8,"001001":9.5,"001010":9.5,"001011":9.2,"001020":9,"001021":8.4,"001100":9.3,"001101":9.2,"001110":8.9,"001111":8.1,"001120":8.1,"001121":6.5,"001200":8.8,"001201":8,"001210":7.8,"001211":7,"001220":6.9,"001221":4.8,
  "002001":9.2,"002011":8.2,"002021":7.2,"002101":7.9,"002111":6.9,"002121":5,"002201":6.9,"002211":5.5,"002221":2.7,
  "010000":9.9,"010001":9.7,"010010":9.5,"010011":9.2,"010020":9.2,"010021":8.5,"010100":9.5,"010101":9.1,"010110":9,"010111":8.3,"010120":8.4,"010121":7.1,"010200":9.2,"010201":8.1,"010210":8.2,"010211":7.1,"010220":7.2,"010221":5.3,
  "011000":9.5,"011001":9.3,"011010":9.2,"011011":8.5,"011020":8.5,"011021":7.3,"011100":9.2,"011101":8.2,"011110":8,"011111":7.2,"011120":7,"011121":5.9,"011200":8.4,"011201":7,"011210":7.1,"011211":5.2,"011220":5,"011221":3,
  "012001":8.6,"012011":7.5,"012021":5.2,"012101":7.1,"012111":5.2,"012121":2.9,"012201":6.3,"012211":2.9,"012221":1.7,
  "100000":9.8,"100001":9.5,"100010":9.4,"100011":8.7,"100020":9.1,"100021":8.1,"100100":9.4,"100101":8.9,"100110":8.6,"100111":7.4,"100120":7.7,"100121":6.4,"100200":8.7,"100201":7.5,"100210":7.4,"100211":6.3,"100220":6.3,"100221":4.9,
  "101000":9.4,"101001":8.9,"101010":8.8,"101011":7.7,"101020":7.6,"101021":6.7,"101100":8.6,"101101":7.6,"101110":7.4,"101111":5.8,"101120":5.9,"101121":5,"101200":7.2,"101201":5.7,"101210":5.7,"101211":5.2,"101220":5.2,"101221":2.5,
  "102001":8.3,"102011":7,"102021":5.4,"102101":6.5,"102111":5.8,"102121":2.6,"102201":5.3,"102211":2.1,"102221":1.3,
  "110000":9.5,"110001":9,"110010":8.8,"110011":7.6,"110020":7.6,"110021":7,"110100":9,"110101":7.7,"110110":7.5,"110111":6.2,"110120":6.1,"110121":5.3,"110200":7.7,"110201":6.6,"110210":6.8,"110211":5.9,"110220":5.2,"110221":3,
  "111000":8.9,"111001":7.8,"111010":7.6,"111011":6.7,"111020":6.2,"111021":5.8,"111100":7.4,"111101":5.9,"111110":5.7,"111111":5.7,"111120":4.7,"111121":2.3,"111200":6.1,"111201":5.2,"111210":5.7,"111211":2.9,"111220":2.4,"111221":1.6,
  "112001":7.1,"112011":5.9,"112021":3,"112101":5.8,"112111":2.6,"112121":1.5,"112201":2.3,"112211":1.3,"112221":0.6,
  "200000":9.3,"200001":8.7,"200010":8.6,"200011":7.2,"200020":7.5,"200021":5.8,"200100":8.6,"200101":7.4,"200110":7.4,"200111":6.1,"200120":5.6,"200121":3.4,"200200":7,"200201":5.4,"200210":5.2,"200211":4,"200220":4,"200221":2.2,
  "201000":8.5,"201001":7.5,"201010":7.4,"201011":5.5,"201020":6.2,"201021":5.1,"201100":7.2,"201101":5.7,"201110":5.5,"201111":4.1,"201120":4.6,"201121":1.9,"201200":5.3,"201201":3.6,"201210":3.4,"201211":1.9,"201220":1.9,"201221":0.8,
  "202001":6.4,"202011":5.1,"202021":2,"202101":4.7,"202111":2.1,"202121":1.1,"202201":2.4,"202211":0.9,"202221":0.4,
  "210000":8.8,"210001":7.5,"210010":7.3,"210011":5.3,"210020":6,"210021":5,"210100":7.3,"210101":5.5,"210110":5.9,"210111":4,"210120":4.1,"210121":2,"210200":5.4,"210201":4.3,"210210":4.5,"210211":2.2,"210220":2,"210221":1.1,
  "211000":7.5,"211001":5.5,"211010":5.8,"211011":4.5,"211020":4,"211021":2.1,"211100":6.1,"211101":5.1,"211110":4.8,"211111":1.8,"211120":2,"211121":0.9,"211200":4.6,"211201":1.8,"211210":1.7,"211211":0.7,"211220":0.8,"211221":0.2,
  "212001":5.3,"212011":2.4,"212021":1.4,"212101":2.4,"212111":1.2,"212121":0.5,"212201":1,"212211":0.3,"212221":0.1,
};

// 每步严重度距离（0.1/步）和各类最高严重向量的 composed 值、深度。
// 深度比"最大距离"多 0.1，是参考实现的口径，改了分数就跟官方对不上
// （拿 FIRST Examples 的向量验过：8.6/8.7/7.3/4.6 都对得上）。
const CVSS40_SEVERITY = {
  eq1: { AV: { N: 0, A: 0.1, L: 0.2, P: 0.3 }, PR: { N: 0, L: 0.1, H: 0.2 }, UI: { N: 0, P: 0.1, A: 0.2 } },
  eq2: { AC: { L: 0, H: 0.1 }, AT: { N: 0, P: 0.1 } },
  eq3eq6: { VC: { H: 0, L: 0.1, N: 0.2 }, VI: { H: 0, L: 0.1, N: 0.2 }, VA: { H: 0, L: 0.1, N: 0.2 },
            CR: { H: 0, M: 0.1, L: 0.2 }, IR: { H: 0, M: 0.1, L: 0.2 }, AR: { H: 0, M: 0.1, L: 0.2 } },
  eq4: { SC: { H: 0.1, L: 0.2, N: 0.3 }, SI: { S: 0, H: 0.1, L: 0.2, N: 0.3 }, SA: { S: 0, H: 0.1, L: 0.2, N: 0.3 } },
  eq5: { E: { A: 0, P: 0.1, U: 0.2 } },
};
const CVSS40_MAX_COMPOSED = {
  eq1: [0, 0.1, 0.3], eq2: [0, 0.1],
  eq3eq6: { "00": 0, "01": 0.3, "10": 0.1, "11": 0.3, "21": 0.3 },
  eq4: [0.1, 0.3, 0.6], eq5: [0, 0.1, 0.2],
};
const CVSS40_DEPTH = {
  eq1: [0.1, 0.4, 0.5], eq2: [0.1, 0.2],
  eq3eq6: { "00": 0.7, "01": 0.6, "10": 0.8, "11": 0.8, "21": 1.0 },
  eq4: [0.6, 0.5, 0.4], eq5: [0.1, 0.1, 0.1],
};
const CVSS40_ORDER = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"];
const CVSS40_ALLOWED = { AV: "NALP", AC: "LH", AT: "NP", PR: "NLH", UI: "NPA",
  VC: "HLN", VI: "HLN", VA: "HLN", SC: "HLN", SI: "HLN", SA: "HLN",
  E: "APUX", CR: "HMLX", IR: "HMLX", AR: "HMLX", MSI: "SHLNX", MSA: "SHLNX",
  // supplemental：不影响分数，但向量里带了就得认、得原样保留，
  // 以前 S:P/AU:Y 这种直接报错。U 的值是单词（Red/Amber...）特殊点
  S: "NPX", AU: "NYX", R: "AUIX", RE: "LMHX" };
const CVSS40_URGENCY = ["X", "Clear", "Green", "Amber", "Red"];
const CVSS40_OPTIONAL = ["E", "CR", "IR", "AR", "MSI", "MSA"];
const CVSS40_SUPPLEMENTAL = ["S", "AU", "R", "RE", "U"];

export function parseCvss40Vector(vector) {
  const parts = String(vector || "").trim().split("/");
  if (parts[0] !== "CVSS:4.0") throw new Error("vector must start with CVSS:4.0");
  const metrics = {};
  let lastIdx = -1;
  const order = [...CVSS40_ORDER, ...CVSS40_OPTIONAL, ...CVSS40_SUPPLEMENTAL];
  for (const part of parts.slice(1)) {
    const seg = part.split(":");
    if (seg.length !== 2) throw new Error(`invalid CVSS 4.0 metric: ${echo(part)}`);
    const [key, value] = seg;
    const ok = key === "U" ? CVSS40_URGENCY.includes(value)
      : Object.hasOwn(CVSS40_ALLOWED, key) && value.length === 1 && CVSS40_ALLOWED[key].includes(value);
    if (!ok)
      throw new Error(`invalid CVSS 4.0 metric: ${echo(part)} (supported: base + E/CR/IR/AR/MSI/MSA + supplemental S/AU/R/RE/U)`);
    if (Object.hasOwn(metrics, key)) throw new Error(`duplicate CVSS 4.0 metric: ${key}`);
    // 官方要求指标按固定顺序，乱序 vector 直接拒，省得对账时吵
    const idx = order.indexOf(key);
    if (idx <= lastIdx) throw new Error(`CVSS 4.0 metrics out of order: ${key}`);
    lastIdx = idx;
    metrics[key] = value;
  }
  for (const key of CVSS40_ORDER)
    if (!Object.hasOwn(metrics, key)) throw new Error(`missing CVSS 4.0 metric: ${key}`);
  return metrics;
}

// metrics: base 11 项，可带 E/CR/IR/AR/MSI/MSA。缺省按最坏情况
// （E=A、CR/IR/AR=H、MSI/MSA 跟随 SI/SA），这是规范的默认值。
export function cvss40Score(m) {
  const E = !m.E || m.E === "X" ? "A" : m.E;
  const CR = !m.CR || m.CR === "X" ? "H" : m.CR;
  const IR = !m.IR || m.IR === "X" ? "H" : m.IR;
  const AR = !m.AR || m.AR === "X" ? "H" : m.AR;
  const SI = m.MSI && m.MSI !== "X" ? m.MSI : m.SI;
  const SA = m.MSA && m.MSA !== "X" ? m.MSA : m.SA;
  const eff = { ...m, E, CR, IR, AR, SI, SA };
  if (["VC", "VI", "VA", "SC"].every(k => eff[k] === "N") && SI === "N" && SA === "N")
    return { baseScore: 0, macroVector: null };
  const eq1 = m.AV === "N" && m.PR === "N" && m.UI === "N" ? 0
    : m.AV === "P" || !(m.AV === "N" || m.PR === "N" || m.UI === "N") ? 2 : 1;
  const eq2 = m.AC === "L" && m.AT === "N" ? 0 : 1;
  const eq3 = m.VC === "H" && m.VI === "H" ? 0
    : (m.VC === "H" || m.VI === "H" || m.VA === "H") ? 1 : 2;
  const eq4 = SI === "S" || SA === "S" ? 0
    : (m.SC === "H" || SI === "H" || SA === "H") ? 1 : 2;
  const eq5 = { A: 0, P: 1, U: 2 }[E];
  const eq6 = (CR === "H" && m.VC === "H") || (IR === "H" && m.VI === "H") ||
    (AR === "H" && m.VA === "H") ? 0 : 1;
  const macro = [eq1, eq2, eq3, eq4, eq5, eq6];
  const macroVector = macro.join("");
  const lookup = CVSS40_LOOKUP[macroVector];
  const dist = (group, keys, composed, depth) => {
    const sev = keys.reduce((a, k) => a + CVSS40_SEVERITY[group][k][eff[k]], 0);
    return (sev - composed) / depth;
  };
  // 每个 EQ 的"可用距离" = 本 MacroVector 分 - 下一档 MacroVector 分；
  // 已经是最低档就没有下一档，记 NaN 不参与平均（规范口径）。
  const lowerScore = (idx, next) => {
    if (next === null) return NaN;
    const lower = [...macro]; lower[idx] = next;
    const v = CVSS40_LOOKUP[lower.join("")];
    return v === undefined ? NaN : lookup - v;
  };
  const eq3eq6Key = `${eq3}${eq6}`;
  const eq3eq6Next = { "00": [0, 1], "01": [1, 0], "10": [1, 1], "11": [2, 1], "21": null }[eq3eq6Key];
  let eq3eq6Avail = NaN;
  if (eq3eq6Next) {
    const lower = [...macro]; lower[2] = eq3eq6Next[0]; lower[5] = eq3eq6Next[1];
    const v = CVSS40_LOOKUP[lower.join("")];
    if (v !== undefined) eq3eq6Avail = lookup - v;
  }
  const proportional = [
    lowerScore(0, eq1 < 2 ? eq1 + 1 : null) *
      dist("eq1", ["AV", "PR", "UI"], CVSS40_MAX_COMPOSED.eq1[eq1], CVSS40_DEPTH.eq1[eq1]),
    lowerScore(1, eq2 < 1 ? eq2 + 1 : null) *
      dist("eq2", ["AC", "AT"], CVSS40_MAX_COMPOSED.eq2[eq2], CVSS40_DEPTH.eq2[eq2]),
    eq3eq6Avail *
      dist("eq3eq6", ["VC", "VI", "VA", "CR", "IR", "AR"],
        CVSS40_MAX_COMPOSED.eq3eq6[eq3eq6Key], CVSS40_DEPTH.eq3eq6[eq3eq6Key]),
    lowerScore(3, eq4 < 2 ? eq4 + 1 : null) *
      dist("eq4", ["SC", "SI", "SA"], CVSS40_MAX_COMPOSED.eq4[eq4], CVSS40_DEPTH.eq4[eq4]),
    lowerScore(4, eq5 < 2 ? eq5 + 1 : null) *
      dist("eq5", ["E"], CVSS40_MAX_COMPOSED.eq5[eq5], CVSS40_DEPTH.eq5[eq5]),
  ].filter(x => !Number.isNaN(x));
  // 全是最低档时 proportional 是空的（212221 这种），以前 0/0=NaN，
  // 分数 NaN、severity 还标 Critical。没下一档可扣就按查表值走。
  const mean = proportional.length
    ? proportional.reduce((a, b) => a + b, 0) / proportional.length : 0;
  const raw = Math.max(0, Math.min(10, lookup - mean));
  // 参考实现带个小 epsilon 再四舍五入，免得 8.35 这种边界飘
  return { baseScore: Math.round((raw + 1e-6) * 10) / 10, macroVector };
}

function exportCvss40(rawInput = {}) {
  const input = asObject(rawInput);
  rejectCrossVersion(input, "4.0");
  if (input.vector) {
    const metrics = parseCvss40Vector(input.vector);
    const { baseScore, macroVector } = cvss40Score(metrics);
    const hasT = metrics.E && metrics.E !== "X";
    const hasE = ["CR", "IR", "AR", "MSI", "MSA"].some(k => metrics[k] && metrics[k] !== "X");
    return { version: "4.0",
      nomenclature: `CVSS-B${hasT ? "T" : ""}${hasE ? "E" : ""}`,
      vector: `CVSS:4.0/${[...CVSS40_ORDER, ...CVSS40_OPTIONAL, ...CVSS40_SUPPLEMENTAL]
        .filter(k => metrics[k]).map(k => `${k}:${metrics[k]}`).join("/")}`,
      baseScore, baseSeverity: cvssSeverity(baseScore), metrics, macroVector, warnings: [],
      rationale: ["vector supplied by caller; scored with the FIRST CVSS 4.0 MacroVector lookup + interpolation",
        ...(CVSS40_SUPPLEMENTAL.some(k => metrics[k])
          ? ["supplemental metrics (S/AU/R/RE/U) preserved; they do not affect the score"] : [])] };
  }
  const why = [];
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
  const ovr = (raw, allowed, field) => {
    if (raw === undefined || raw === null || raw === "") return undefined;
    const v = String(raw).trim().toUpperCase();
    if (v.length !== 1 || !allowed.includes(v))
      throw new Error(`invalid ${field}: ${echo(raw)} (expected one of ${allowed.split("").join("/")})`);
    return v;
  };
  const AV = pick(ovr(input.attackVector, "NALP", "attackVector"),
    networkFacing(input) ? "N"
      : cls === "wireless" || cls === "telecom" ? "A" : "L",
    `AV derived from component class ${cls} (deeplink/WebView=Network, wireless/telecom=Adjacent, else Local app)`);
  const AC = pick(ovr(input.attackComplexity, "LH", "attackComplexity"),
    exploitKey === "theoretical" ? "H" : "L",
    "AC derived from exploitability (theoretical=High, else Low)");
  const AT = pick(ovr(input.attackRequirements, "NP", "attackRequirements"), "N",
    "AT derived as None (no specific target configuration assumed)");
  const PR = pick(ovr(input.privilegesRequired, "NLH", "privilegesRequired"),
    exported && !permissionGuard ? "N" : "L",
    "PR derived from exported/permission state (unguarded export=None, else Low)");
  const UI = pick(ovr(input.userInteraction, "NPA", "userInteraction"),
    requiresUI === false ? "N" : "P",
    "UI derived from requiresUserInteraction (interaction=Passive)");
  const [dc, di, da] = CIA_BY_IMPACT[impactKey];
  const VC = pick(ciaOverride(input.confidentiality, "confidentiality"), dc, `VC derived from impact ${impactKey}`);
  const VI = pick(ciaOverride(input.integrity, "integrity"), di, `VI derived from impact ${impactKey}`);
  const VA = pick(ciaOverride(input.availability, "availability"), da, `VA derived from impact ${impactKey}`);
  // 4.0 把 3.1 的 Scope 拆成 subsequent system 影响：提权才有后续影响，
  // 量级跟 vulnerable system 同档，没提权就是 N/N/N。
  const [sc0, si0, sa0] = privEsc ? CIA_BY_IMPACT[impactKey] : ["N", "N", "N"];
  const SC = pick(ciaOverride(input.subsequentConfidentiality, "subsequentConfidentiality"), sc0,
    "SC derived from privilegeEscalation (escalation mirrors impact tier, else None)");
  const SI = pick(ciaOverride(input.subsequentIntegrity, "subsequentIntegrity"), si0,
    "SI derived from privilegeEscalation");
  const SA = pick(ciaOverride(input.subsequentAvailability, "subsequentAvailability"), sa0,
    "SA derived from privilegeEscalation");
  const metrics = { AV, AC, AT, PR, UI, VC, VI, VA, SC, SI, SA };
  const E = ovr(input.exploitMaturity, "APUX", "exploitMaturity");
  if (E && E !== "X") { metrics.E = E; why.push("E caller override (threat metric, CVSS-BT)"); }
  const { baseScore, macroVector } = cvss40Score(metrics);
  const warnings = [];
  if (permissionGuard && PR === "N")
    warnings.push("permissionGuard=true but PR=None: a guarded export should require privileges");
  if (exported === false && permissionGuard)
    warnings.push("permissionGuard=true but exported=false: guard is moot on a non-exported component");
  if ((impactKey === "none" || impactKey === "low") && [VC, VI, VA].includes("H"))
    warnings.push(`impact=${impactKey} but a vulnerable-system impact metric is High: impact tier and CVSS disagree`);
  if (!privEsc && [SC, SI, SA].some(v => v !== "N"))
    warnings.push("subsequent-system impact set but privilegeEscalation is not set");
  return { version: "4.0", nomenclature: metrics.E ? "CVSS-BT" : "CVSS-B",
    vector: `CVSS:4.0/${CVSS40_ORDER.map(k => `${k}:${metrics[k]}`).join("/")}` +
      (metrics.E ? `/E:${metrics.E}` : ""),
    baseScore, baseSeverity: cvssSeverity(baseScore), metrics, macroVector,
    rationale: why, warnings };
}

// export-cvss 入口：默认 3.1（老调用方不变），cvssVersion:"4.0" 出 4.0；
// 直接给 vector 时按前缀自动认版本，跟 cvssVersion 冲突就报错别猜。
export function exportCvss(rawInput = {}) {
  const input = expandFlags(rawInput);
  let version = input.cvssVersion === undefined || input.cvssVersion === null || input.cvssVersion === ""
    ? null : String(input.cvssVersion).trim();
  if (version === "4") version = "4.0";
  if (version === "3" || version === "3.1") version = "3.1";
  if (version !== null && version !== "3.1" && version !== "4.0")
    throw new Error(`invalid cvssVersion: ${echo(input.cvssVersion)} (expected 3.1 or 4.0)`);
  if (input.vector) {
    const v = String(input.vector).trim();
    const vectorVersion = v.startsWith("CVSS:4.0/") ? "4.0" : v.startsWith("CVSS:3.1/") ? "3.1" : null;
    if (!vectorVersion) throw new Error("vector must start with CVSS:3.1/ or CVSS:4.0/");
    if (version && version !== vectorVersion)
      throw new Error(`cvssVersion ${version} conflicts with vector version ${vectorVersion}`);
    version = vectorVersion;
  }
  return version === "4.0" ? exportCvss40(input) : exportCvss31(input);
}

// 打分权重是我按平时 triage 习惯拍的，不是 CVSS 换算，两个分并排看

// 日期只认 ISO，不猜月日顺序不猜时区。reportedAt 和 asOf 共用，
// 以前只有 reportedAt 一处解析，加 asOf 时别再抄一份出来。
function parseIsoDate(raw, field) {
  const text = String(raw).trim();
  if (!/^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:?\d{2})?)?$/.test(text))
    throw new Error(`invalid ${field}: ${echo(text)} (expected ISO date, e.g. 2026-12-23)`);
  const t = Date.parse(text.length === 10 ? text + "T00:00:00Z" : text.replace(" ", "T"));
  if (!Number.isFinite(t)) throw new Error(`invalid ${field}: ${echo(text)}`);
  // 2026-02-31 这种 Date.parse 会自己滚到 3 月，滚完对不上原日期就报错
  if (text.length === 10 && new Date(t).toISOString().slice(0, 10) !== text)
    throw new Error(`invalid ${field}: ${echo(text)}`);
  return { text, time: t, day: text.slice(0, 10) };
}
const hasField = (input, f) => input[f] !== undefined && input[f] !== null && input[f] !== "";

// ---- EPSS / KEV 威胁情报（可选）----
// 调用方给了才算，没给输出跟以前一字不差。情报字段是外面喂的，
// 脏数据只忽略/钳制 + warning，不抛错把整批 triage 带崩。
// EPSS 是 FIRST 的 30 天被利用概率，KEV 是 CISA 已知被利用清单；
// 抓取在 src/lib/threat-intel.js，核心还是纯函数不碰网络。
function threatIntel(input, warnings) {
  const ti = {};
  if (hasField(input, "cveId")) {
    const id = String(input.cveId).trim().toUpperCase();
    if (/^CVE-\d{4}-\d{4,}$/.test(id)) ti.cveId = id;
    else warnings.push(`cveId ignored: ${echo(input.cveId)} is not a CVE id`);
  }
  for (const f of ["epssScore", "epssPercentile"]) {
    if (!hasField(input, f)) continue;
    const raw = input[f];
    const n = typeof raw === "number" || typeof raw === "string" ? Number(raw) : NaN;
    if (!Number.isFinite(n)) { warnings.push(`${f} ignored: not a number`); continue; }
    const clamped = Math.max(0, Math.min(1, n));
    if (clamped !== n) warnings.push(`${f} clamped to ${clamped} (was ${echo(raw)}, expected 0-1)`);
    ti[f] = clamped;
  }
  for (const f of ["inKev", "knownRansomwareUse"]) {
    if (!hasField(input, f)) continue;
    try { ti[f] = parseBool(input[f], f); }
    catch { warnings.push(`${f} ignored: expected boolean`); }
  }
  if (hasField(input, "kevDueDate")) {
    try { ti.kevDueDate = parseIsoDate(input.kevDueDate, "kevDueDate").day; }
    catch { warnings.push(`kevDueDate ignored: not an ISO date`); }
  }
  return Object.keys(ti).length ? ti : null;
}
// EPSS 加分封顶 +10，分档写死方便对账：概率不是严重度，
// 别让它一个人把 Low 抬成 Critical。
function epssPoints(epss) {
  return epss >= 0.9 ? 10 : epss >= 0.5 ? 7 : epss >= 0.1 ? 4 : epss >= 0.01 ? 2 : 0;
}

export function scoreVuln(rawInput = {}) {
  const input = expandFlags(rawInput);
  const reasons = []; // 给人看的加分流水
  const warnings = [];
  let score = 0;
  const impactKey = enumValue(IMPACT, input.impact, "medium", "impact");
  const impact = IMPACT[impactKey];
  score += impact * 4; reasons.push(`impact ${impactKey}: +${impact * 4}`);
  const exploitKey = enumValue(EXPLOITABILITY, input.exploitability, "poc", "exploitability");
  const exp = EXPLOITABILITY[exploitKey];
  score += exp * 25; reasons.push(`exploitability ${exploitKey}: +${(exp * 25).toFixed(1)}`);
  const exported = parseBool(input.exported, "exported");
  const permissionGuard = parseBool(input.permissionGuard, "permissionGuard");
  const privEsc = parseBool(input.privilegeEscalation, "privilegeEscalation");
  const persistent = parseBool(input.persistent, "persistent");
  if (exported && !permissionGuard) { score += 15; reasons.push("exported without permission guard: +15"); }
  else if (exported) { score += 5; reasons.push("exported with permission guard: +5"); }
  if (parseBool(input.requiresUserInteraction, "requiresUserInteraction") === false) { score += 10; reasons.push("no user interaction: +10"); }
  if (privEsc) { score += 10; reasons.push("privilege escalation: +10"); }
  if (persistent) { score += 5; reasons.push("persistence: +5"); }
  const versions = parseCount(input.affectedVersions, "affectedVersions");
  if (versions !== undefined && versions >= 3) { score += 5; reasons.push("wide version range: +5"); }
  const ti = threatIntel(input, warnings);
  if (ti?.epssScore !== undefined) {
    const pts = epssPoints(ti.epssScore);
    score += pts;
    reasons.push(`EPSS ${ti.epssScore}${ti.epssPercentile !== undefined ? ` (percentile ${ti.epssPercentile})` : ""}: +${pts}`);
  }
  if (ti?.knownRansomwareUse) { score += 10; reasons.push("known ransomware use (KEV): +10"); }
  score = Math.max(0, Math.min(100, Math.round(score)));
  // impact 档位封顶：以前只封了 none，low 还能靠布尔拉满堆到 High、
  // medium 堆到 Critical，跟同输入导出的 CVSS CIA（L/N/N）并排打脸。
  // 严重度档位不许超过 impact 档位，封顶理由写进流水。
  const CAP = { none: 19, low: 39, medium: 64, high: 84, critical: 100 };
  if (score > CAP[impactKey]) {
    reasons.push(`impact ${impactKey}: score capped at ${CAP[impactKey]} (was ${score})`);
    score = CAP[impactKey];
  }
  // KEV 在册 = 已知被真利用，不再是理论分。保底 High（勒索用过
  // 保底 75），impact 封顶也压不住它，理由写进流水。
  if (ti?.inKev) {
    const floor = ti.knownRansomwareUse ? 75 : 65;
    if (score < floor) {
      reasons.push(`CISA KEV listed: score floored at ${floor} (was ${score})`);
      score = floor;
    } else reasons.push("CISA KEV listed: known exploited, floor already met");
  }
  // 字段矛盾标注：不改分，但让看的人知道输入本身对不上
  if (privEsc && (impactKey === "none" || impactKey === "low"))
    warnings.push(`privilegeEscalation=true but impact=${impactKey}: escalation usually implies at least medium impact`);
  if (persistent && impactKey === "none")
    warnings.push("persistent=true but impact=none");
  if (exported === false && permissionGuard)
    warnings.push("permissionGuard=true but exported=false: guard is moot on a non-exported component");
  if (permissionGuard && exported && input.privilegesRequired !== undefined &&
      String(input.privilegesRequired).trim().toUpperCase() === "N")
    warnings.push("permissionGuard=true but privilegesRequired=None");
  const sev = score >= 85 ? "Critical" : score >= 65 ? "High" : score >= 40 ? "Medium" : score >= 20 ? "Low" : "Informational";
  let slaDays = { Critical: 7, High: 30, Medium: 90, Low: 180, Informational: 365 }[sev];
  // KEV 的 SLA 别按普通 High 给 30 天：CISA 给联邦机构的期限
  // 本来就短，这里封顶 14 天，勒索用过封顶 7 天。
  if (ti?.inKev || ti?.knownRansomwareUse) {
    const cap = ti.knownRansomwareUse ? 7 : 14;
    if (slaDays > cap) {
      reasons.push(`KEV SLA capped at ${cap} days (was ${slaDays})`);
      slaDays = cap;
    }
  }
  // 给了 reportedAt 就把到期日算出来，省得 triage 的人自己数日子。
  // 只认 ISO 日期/时间，别的格式直接报错，不猜时区不猜月日顺序。
  let sla = null;
  if (hasField(input, "reportedAt")) {
    const reported = parseIsoDate(input.reportedAt, "reportedAt");
    let due = reported.time + slaDays * 86400000;
    // CISA 的 dueDate 比我们算的还早，就按 CISA 的来，别自欺欺人
    if (ti?.inKev && ti.kevDueDate) {
      const kevDue = parseIsoDate(ti.kevDueDate, "kevDueDate").time;
      if (kevDue < due) {
        reasons.push(`KEV due date ${ti.kevDueDate} is earlier than SLA due date, using it`);
        due = kevDue;
      }
    }
    sla = { reportedAt: reported.day,
      dueDate: new Date(due).toISOString().slice(0, 10) };
    // asOf 是调用方给的"今天"。核心不读系统时钟，不然同样的输入
    // 明天跑结果就变了，可复现这条就破了。没给 asOf 就只报到期日。
    if (hasField(input, "asOf")) {
      const asOf = parseIsoDate(input.asOf, "asOf");
      const daysRemaining = Math.round((due - asOf.time) / 86400000);
      sla.asOf = asOf.day;
      sla.daysRemaining = daysRemaining;
      sla.status = daysRemaining < 0 ? "overdue" : daysRemaining <= 7 ? "due-soon" : "on-track";
    }
  } else if (hasField(input, "asOf")) {
    parseIsoDate(input.asOf, "asOf"); // 没 reportedAt 也先验格式，别把坏日期吞了
  }
  // 完整度：哪些关键字段是调用方真给了、哪些在吃默认值。
  // 分数旁边摆这个，看的人才知道这分有多少是猜的。
  const KEY_FIELDS = ["impact", "exploitability", "component", "exported",
    "permissionGuard", "requiresUserInteraction", "privilegeEscalation"];
  const missing = KEY_FIELDS.filter(f => !hasField(input, f) &&
    !(f === "exported" && exported !== undefined) &&
    !(f === "permissionGuard" && permissionGuard !== undefined) &&
    !(f === "privilegeEscalation" && privEsc !== undefined));
  const completeness = { provided: KEY_FIELDS.length - missing.length,
    total: KEY_FIELDS.length, missing };
  const bountyBandUSD = { Critical: "3800-12000", High: "450-3800", Medium: "90-450", Low: "7-30", Informational: "0" }[sev]; // 只是量级参考，各厂商表差很多
  // 3.1 跟 4.0 并排给，省得调用方再调一次。两个槽位版本写死：
  // cvss 永远 3.1、cvss40 永远 4.0。以前 cvss 直接吃 input，带
  // CVSS:4.0 vector（或 cvssVersion:"4.0"）时 cvss 槽装的其实是
  // 4.0，Jira 草稿还硬标 "CVSS 3.1:"，分数对、版本标错。vector
  // 只喂给同版本那个槽，另一槽剥掉 vector 按 triage 字段推导。
  const vector = input.vector ? String(input.vector).trim() : "";
  if (vector && !vector.startsWith("CVSS:3.1/") && !vector.startsWith("CVSS:4.0/"))
    throw new Error("vector must start with CVSS:3.1/ or CVSS:4.0/");
  const for31 = { ...input, cvssVersion: "3.1" };
  if (vector && !vector.startsWith("CVSS:3.1/")) delete for31.vector;
  const for40 = { ...input, cvssVersion: "4.0" };
  if (vector && !vector.startsWith("CVSS:4.0/")) delete for40.vector;
  // 并排算时把对方版本的专属字段剥掉，不然带 exploitMaturity 进
  // score 会在 3.1 槽抛错。直接调 export-cvss 传错版本还是报错。
  for (const f of ONLY40) delete for31[f];
  delete for40.scope;
  // UI 取值两版不一样（3.1 是 N/R，4.0 是 N/P/A），并排算时互译别抛错
  const ui = String(input.userInteraction || "").trim().toUpperCase();
  if (ui === "P" || ui === "A") for31.userInteraction = "R";
  if (ui === "R") for40.userInteraction = "P";
  return { score, severity: sev, slaDays, ...(sla ? { sla } : {}),
    ...(ti ? { threatIntel: ti } : {}),
    completeness, bountyBandUSD, reasons, warnings,
    componentClass: classifyComponent(input).class,
    cwe: mapCwe(input),
    cvss: exportCvss(for31), cvss40: exportCvss(for40) };
}

// CWE + MASVS 映射。triage 时总要填这两栏，以前靠人现查。
// 规则还是确定性的：组件类 + 双语概念 + flags 命中才给，
// 每条带 why 和 confidence，宁可少给也不乱贴。候选不是定论，
// 报告里没写的根因它猜不出来，note 里写明了。
export function mapCwe(rawInput = {}) {
  const input = expandFlags(rawInput);
  const cls = classifyComponent(input).class;
  const concepts = reportConcepts(input);
  const has = (...ids) => ids.some(id => concepts.has(id));
  const exported = parseBool(input.exported, "exported");
  const guarded = parseBool(input.permissionGuard, "permissionGuard");
  const privEsc = parseBool(input.privilegeEscalation, "privilegeEscalation");
  const text = [input.title, input.summary].map(x => truncate(x, MAX_SUMMARY)).join(" ").toLowerCase();
  const out = [];
  const add = (id, name, why, confidence, masvs) => {
    if (!out.some(x => x.id === id)) out.push({ id, name, why, confidence, masvs });
  };
  if (exported && !guarded)
    add("CWE-926", "Improper Export of Android Application Components",
      "exported component without a permission guard", "high", "MASVS-PLATFORM-1");
  if (has("sql-injection") || (cls === "content-provider" && has("query")))
    add("CWE-89", "Improper Neutralization of Special Elements used in an SQL Command",
      "SQL/query handling in the report", has("sql-injection") ? "high" : "medium", "MASVS-CODE-2");
  if (has("path-traversal", "archive-extraction") || cls === "archive-extraction")
    add("CWE-22", "Improper Limitation of a Pathname to a Restricted Directory",
      "archive extraction / path traversal surface", "high", "MASVS-CODE-2");
  if (has("deeplink") || cls === "activity-deeplink")
    add("CWE-939", "Improper Authorization in Handler for Custom URL Scheme",
      "deeplink handler takes external input", "medium", "MASVS-PLATFORM-1");
  if (has("javascript-bridge"))
    add("CWE-749", "Exposed Dangerous Method or Function",
      "JavaScript bridge exposed to web content", "high", "MASVS-PLATFORM-2");
  if (has("xss"))
    add("CWE-79", "Improper Neutralization of Input During Web Page Generation",
      "cross-site scripting in the report", "high", "MASVS-PLATFORM-2");
  if (cls === "installer-ota" || has("silent-install"))
    add("CWE-494", "Download of Code Without Integrity Check",
      "install/update path without verified integrity", "medium", "MASVS-CODE-1");
  if (has("signature") && /no|without|missing|skip|没|未|不/.test(text))
    add("CWE-347", "Improper Verification of Cryptographic Signature",
      "signature verification missing or skipped", "medium", "MASVS-CRYPTO-1");
  if (has("tls"))
    add("CWE-295", "Improper Certificate Validation",
      "TLS/certificate validation in the report", "high", "MASVS-NETWORK-2");
  if (has("plaintext-storage"))
    add("CWE-312", "Cleartext Storage of Sensitive Information",
      "sensitive data stored in plaintext", "high", "MASVS-STORAGE-1");
  if (has("log") && has("token", "password"))
    add("CWE-532", "Insertion of Sensitive Information into Log File",
      "token/password reaching the log", "high", "MASVS-STORAGE-2");
  if (/\b(md5|sha-?1|des|ecb|rc4)\b|弱加密|弱算法/.test(text))
    add("CWE-327", "Use of a Broken or Risky Cryptographic Algorithm",
      "weak algorithm named in the report", "high", "MASVS-CRYPTO-1");
  if (has("pending-intent", "intent", "broadcast"))
    add("CWE-927", "Use of Implicit Intent for Sensitive Communication",
      "implicit intent / broadcast carrying sensitive actions", "medium", "MASVS-PLATFORM-1");
  if (has("buffer-overflow"))
    add("CWE-787", "Out-of-bounds Write", "buffer overflow in native code", "high", "MASVS-CODE-3");
  if (has("use-after-free"))
    add("CWE-416", "Use After Free", "use-after-free in native code", "high", "MASVS-CODE-3");
  if (has("deserialization"))
    add("CWE-502", "Deserialization of Untrusted Data",
      "untrusted data being deserialized", "high", "MASVS-CODE-2");
  if (has("race-condition"))
    add("CWE-362", "Concurrent Execution using Shared Resource with Improper Synchronization",
      "race condition in the report", "high", "MASVS-CODE-3");
  if (has("redirect"))
    add("CWE-601", "URL Redirection to Untrusted Site",
      "open redirect in the report", "medium", "MASVS-PLATFORM-1");
  if (has("authentication", "biometric") && has("bypass"))
    add("CWE-287", "Improper Authentication",
      "authentication/biometric bypass", "high", "MASVS-AUTH-1");
  if (privEsc)
    add("CWE-269", "Improper Privilege Management",
      "privilege escalation flagged on the report", "medium", "MASVS-PLATFORM-1");
  if (cls === "content-provider" && !out.length)
    add("CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor",
      "content provider data exposure surface", "medium", "MASVS-PLATFORM-1");
  if ((cls === "permission" || has("unauthenticated")) && !out.length)
    add("CWE-862", "Missing Authorization",
      "action reachable without authorization", "medium", "MASVS-AUTH-1");
  const rank = { high: 0, medium: 1 };
  out.sort((a, b) => rank[a.confidence] - rank[b.confidence] || a.id.localeCompare(b.id));
  return { componentClass: cls, candidates: out.slice(0, 6),
    masvs: [...new Set(out.map(x => x.masvs))],
    note: "candidates from component class + report keywords, not a root-cause verdict" };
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
  "archive-extraction": ["Canonicalize each entry path and reject anything escaping the target dir (zip-slip)", "Reject absolute paths and ../ segments before writing", "Do not follow symlinks/hardlinks from archive entries", "Cap entry count and total uncompressed size (zip bomb)"],
  "permission": ["Check permission at use site, not only at entry", "Avoid confused-deputy flows; clear identity when acting for callers"],
  "app-logic": ["Validate all external input", "Apply least privilege", "Add regression tests for the reported case"],
};

const VERIFICATION = ["Reproduce with PoC on a patched build (must fail)",
  "Run component's unit/instrumentation tests",
  "Confirm no sibling components share the pattern"];

export function suggestRemediation(rawInput = {}) {
  const input = expandFlags(rawInput);
  const scored = scoreVuln(input);
  return { componentClass: scored.componentClass, severity: scored.severity,
    slaDays: scored.slaDays, cvss: scored.cvss, cvss40: scored.cvss40,
    steps: REMEDIATION[scored.componentClass] || REMEDIATION["app-logic"],
    verification: VERIFICATION };
}

export function generateJiraIssue(rawInput = {}) {
  const input = expandFlags(rawInput);
  const s = scoreVuln(input);
  const r = { steps: REMEDIATION[s.componentClass] || REMEDIATION["app-logic"],
    verification: VERIFICATION };
  // issuetype 以前写死 Bug，项目里没这个类型建单就失败还看不懂。
  // 允许调用方指定，名字先验一遍别把奇怪字符串塞给 Jira。
  const issuetype = input.issuetype === undefined || input.issuetype === null || input.issuetype === ""
    ? "Bug" : String(input.issuetype).trim();
  if (!/^[A-Za-z][A-Za-z0-9 _-]{0,49}$/.test(issuetype))
    throw new Error(`invalid issuetype: ${echo(input.issuetype)}`);
  // summary 是报告作者写的，里面的 "## Remediation" / "- xxx" 行以前
  // 会被 ADF 转换器提升成真标题/列表，等于能伪造章节结构骗审阅者。
  // 结构行首加零宽空格，肉眼看不见，但不再被当结构解析。
  const safeSummary = (truncate(input.summary, MAX_SUMMARY) || "(no summary provided)")
    .split("\n")
    .map(l => /^(## |-|\d+\.\s)/.test(l) ? "\u200b" + l : l)
    .join("\n");
  // Jira summary 硬上限 255，title 再长也得截，不然建单 400
  const title = truncate(
    `[${s.severity}] ${truncate(input.title, MAX_TITLE) || "Android vulnerability"} (${truncate(input.component, MAX_COMPONENT) || "unknown component"})`,
    MAX_TITLE);
  const description = [
    `Severity: ${s.severity} (${s.score}/100), SLA ${s.slaDays} days, indicative bounty band $${s.bountyBandUSD}`,
    // 版本标注从结果里取，别硬写：硬写就是上次 4.0 分数被标成 3.1 的来源
    `CVSS ${s.cvss.version}: ${s.cvss.baseScore.toFixed(1)} ${s.cvss.baseSeverity} (${s.cvss.vector})`,
    `CVSS ${s.cvss40.version} (${s.cvss40.nomenclature}): ${s.cvss40.baseScore.toFixed(1)} ${s.cvss40.baseSeverity} (${s.cvss40.vector})`,
    `Component class: ${s.componentClass}`,
    ...(s.sla ? [`SLA due: ${s.sla.dueDate} (reported ${s.sla.reportedAt}, ${s.slaDays} days)`] : []),
    ...(s.cwe.candidates.length
      ? [`CWE candidates: ${s.cwe.candidates.map(c => `${c.id} (${c.confidence})`).join(", ")}`,
         `MASVS: ${s.cwe.masvs.join(", ")}`] : []),
    "", "## Summary", safeSummary,
    "", "## Scoring rationale", ...s.reasons.map(x => `- ${x}`),
    ...(s.warnings.length ? ["", "## Consistency warnings", ...s.warnings.map(x => `- ${x}`)] : []),
    "", "## CVSS derivation", ...s.cvss.rationale.map(x => `- ${x}`),
    "", "## Remediation", ...r.steps.map((x, i) => `${i + 1}. ${x}`),
    "", "## Verification", ...r.verification.map(x => `- ${x}`),
  ].join("\n");
  return { summary: title, description, priority: { Critical: "Highest", High: "High", Medium: "Medium", Low: "Low", Informational: "Lowest" }[s.severity],
    labels: ["android-security", s.componentClass, s.severity.toLowerCase(),
      `cvss-${s.cvss.baseScore.toFixed(1)}`, `cvss4-${s.cvss40.baseScore.toFixed(1)}`,
      ...s.cwe.candidates.slice(0, 3).map(c => c.id.toLowerCase())],
    issuetype, score: s };
}

// 去重没上 embedding，一是 Forge 里不想塞模型，二是 triage 的人
// 需要看到底哪几个词撞了。Jaccard + 同组件加权，够用了。
// stopwords 是拿几份旧报告试出来的，com/android 这种不去掉，
// 随便两个报告相似度都虚高。

const STOPWORDS = new Set(("the a an and or of to in on via with without for from by at is are can be " +
  "this that it its as into when then than app android vulnerability issue bug report com org net www").split(" "));

// 中文报告以前 token 集是空的（分词只留 [a-z0-9]），完全相同的
// 中文报告都判 distinct。中文没空格，用 Intl.Segmenter 切词 +
// 字符 bigram 兜底：改写过的同义句靠 bigram 重叠也能撞上。
const ZH_STOP = new Set(["的", "了", "是", "在", "和", "与", "或", "可以", "通过",
  "进行", "一个", "应用", "漏洞", "问题", "报告", "存在", "导致", "攻击者"]);
let zhSegmenter = null;
try { zhSegmenter = new Intl.Segmenter("zh", { granularity: "word" }); } catch { /* 老运行时没 ICU，bigram 够用 */ }

// 跨语言查重：中文报告和英文报告 token 几乎不重叠（只剩组件名），
// 同一个洞以前判 distinct。不上 embedding/翻译模型，用一张确定性
// 双语概念表：中英文关键词都映射到同一个 canonical concept，
// 两边概念集的 Jaccard 作为第二路信号。表里只放漏洞领域词
// （组件/数据/攻击类型），不放 read/leak/file 这种泛词，
// 不然随便两个报告都共享一堆概念。英文词按词边界匹配
// （词集查表，多词短语查规范化文本），中文按子串匹配。
// 注意驼峰已拆开：WebView -> "web view"，JavaScript -> "java script"，
// 所以英文表里两种写法都要有。
const CONCEPTS = [
  // 组件 / 攻击面
  ["exported", ["exported"], ["导出"]],
  ["permission", ["permission", "permissions", "unguarded"], ["权限"]],
  ["unauthenticated", ["unauthenticated", "unauthorized"], ["未授权", "未认证", "无需认证"]],
  ["provider", ["provider"], ["内容提供者", "提供者"]],
  ["database", ["database", "db", "sqlite"], ["数据库"]],
  ["query", ["query", "queries"], ["查询"]],
  ["deeplink", ["deeplink", "deep link", "applink", "app link"], ["深链", "深度链接"]],
  ["webview", ["webview", "web view"], ["内嵌网页", "网页容器", "webview"]],
  ["javascript-bridge", ["javascript", "java script", "bridge"], ["桥接", "原生桥", "js桥", "js 桥", "脚本桥"]],
  ["untrusted-origin", ["untrusted", "attacker page", "attacker site"], ["不可信", "攻击者页面", "恶意网页", "恶意页面", "恶意网站"]],
  ["installer", ["installer", "install service"], ["安装器", "安装服务"]],
  ["package", ["package", "apk"], ["软件包", "安装包"]],
  ["silent-install", ["silent", "silently"], ["静默", "无声安装"]],
  ["user-confirmation", ["confirmation", "consent", "user interaction"], ["用户确认", "确认弹窗", "用户同意"]],
  ["ota-update", ["ota", "firmware", "update package"], ["固件", "升级包", "ota"]],
  ["signature", ["signature", "signing"], ["签名", "验签"]],
  ["downgrade", ["downgrade", "rollback"], ["降级", "回滚"]],
  ["archive-extraction", ["archive", "zip", "extract", "extraction", "unzip"], ["压缩包", "解压", "归档"]],
  ["path-traversal", ["path traversal", "directory traversal", "traversal", "traverse", "../"], ["穿越", "路径遍历"]],
  ["file-manager", ["file manager"], ["文件管理器"]],
  ["symlink", ["symlink", "symbolic link"], ["符号链接", "软链接"]],
  ["backup", ["backup", "restore"], ["备份", "恢复", "还原"]],
  ["arbitrary-write", ["arbitrary write", "arbitrary files", "overwrite", "overwrites"], ["任意文件", "覆盖写入", "覆写", "覆盖文件"]],
  ["bluetooth", ["bluetooth", "ble", "gatt"], ["蓝牙"]],
  ["pairing", ["pairing", "paired", "unpaired"], ["配对"]],
  ["mitm", ["mitm", "man in the middle", "eavesdrop", "eavesdropping", "intercept", "interception"], ["中间人", "窃听", "劫持"]],
  ["denial-of-service", ["denial of service", "dos", "crash", "crashes"], ["拒绝服务", "崩溃"]],
  ["log", ["log", "logs", "logging", "logcat"], ["日志"]],
  ["token", ["token", "bearer"], ["令牌"]],
  ["plaintext-storage", ["plaintext", "plain text", "unencrypted", "sharedpreferences", "shared preferences"], ["明文", "未加密"]],
  ["keystore", ["keystore", "keymaster"], ["密钥库", "密钥"]],
  ["biometric", ["biometric", "fingerprint"], ["生物识别", "指纹", "人脸识别"]],
  ["authentication", ["authentication", "auth", "unlock"], ["认证", "身份验证", "解锁", "登录"]],
  ["bypass", ["bypass", "bypassing", "bypasses"], ["绕过"]],
  ["intent", ["intent", "intents"], ["隐式意图", "intent"]],
  ["broadcast", ["broadcast", "receiver"], ["广播", "接收器"]],
  ["privilege-escalation", ["privilege escalation", "escalate", "system privilege"], ["提权", "权限提升", "系统权限", "越权"]],
  ["spoofing", ["spoof", "spoofing", "forged", "forge"], ["伪造", "冒充", "欺骗"]],
  ["pending-intent", ["pendingintent", "pending intent", "mutable"], ["pendingintent", "pending intent"]],
  ["uri-grant", ["uri grant", "grant uri", "content uri"], ["uri授权", "临时授权"]],
  ["tls", ["tls", "ssl", "certificate validation"], ["证书校验", "证书验证"]],
  ["sql-injection", ["sql", "sqli"], ["sql注入", "sql 注入"]],
  ["xss", ["xss", "cross site scripting"], ["跨站脚本"]],
  ["file-access", ["file access", "local file"], ["本地文件", "文件访问"]],
  ["race-condition", ["race condition", "toctou"], ["竞态", "条件竞争"]],
  ["buffer-overflow", ["buffer overflow"], ["缓冲区溢出"]],
  ["use-after-free", ["use after free", "uaf"], ["释放后使用"]],
  ["code-execution", ["remote code execution", "arbitrary code", "rce"], ["远程代码执行", "任意代码执行", "代码执行"]],
  ["deserialization", ["deserialization", "deserialize"], ["反序列化"]],
  ["redirect", ["redirect", "redirection"], ["重定向"]],
  ["sandbox-escape", ["sandbox escape", "sandbox"], ["沙箱"]],
  ["kernel", ["kernel", "driver"], ["内核", "驱动"]],
  ["baseband", ["baseband", "modem"], ["基带"]],
  ["nfc", ["nfc"], ["近场通信", "nfc"]],
  ["accessibility", ["accessibility"], ["无障碍"]],
  ["notification", ["notification", "notifications"], ["通知"]],
  ["clipboard", ["clipboard"], ["剪贴板"]],
  ["screenshot", ["screenshot", "screen capture", "flag secure"], ["截屏", "截图", "屏幕录制"]],
  ["password", ["password"], ["密码"]],
  ["encryption", ["encryption", "encrypted", "cipher"], ["加密"]],
  ["debug", ["debug", "debuggable"], ["调试"]],
  ["root-access", ["rooted", "root access"], ["root权限", "已root"]],
  // 数据类型（区分同模式不同数据的关键概念）
  ["contacts", ["contacts", "contact", "address book"], ["联系人", "通讯录"]],
  ["sms", ["sms", "text message", "text messages"], ["短信"]],
  ["location", ["location", "gps"], ["位置信息", "定位"]],
  ["camera", ["camera"], ["相机", "摄像头"]],
  ["microphone", ["microphone", "audio recording"], ["麦克风", "录音"]],
  ["call-log", ["call log", "call history"], ["通话记录"]],
  ["photo", ["photo", "photos", "gallery"], ["相册", "照片"]],
];

// 数据类型概念子集，冲突封顶用（见 similarityPrepared）
const DATA_CONCEPTS = ["contacts", "sms", "location", "camera", "microphone", "call-log", "photo"];

function reportText(report) {
  return [truncate(report.title, MAX_TITLE), truncate(report.summary, MAX_SUMMARY),
    truncate(report.component, MAX_COMPONENT)]
    .filter(Boolean).join(" ")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase();
}

export function reportConcepts(rawReport = {}) {
  const text = reportText(asObject(rawReport));
  const words = new Set(text.split(/[^a-z0-9]+/).filter(Boolean));
  // 短语匹配用空格规范化文本，避免标点挡住 "man in the middle" 这类
  const spaced = ` ${text.replace(/[^a-z0-9\u3400-\u9fff]+/g, " ")} `;
  const concepts = new Set();
  for (const [id, enTerms, zhTerms] of CONCEPTS) {
    const hit = enTerms.some(t => t.includes(" ") || t.includes("/")
      ? (t.includes("/") ? text.includes(t) : spaced.includes(` ${t} `))
      : words.has(t))
      || zhTerms.some(t => text.includes(t));
    if (hit) concepts.add(id);
  }
  return concepts;
}

export function reportTokens(rawReport = {}) {
  const report = asObject(rawReport);
  // 先截断再分词，10 万字 title 不该把 token 化拖成 DoS
  const text = reportText(report);
  const tokens = new Set(text.split(/[^a-z0-9]+/)
    .filter(t => t.length > 2 && !STOPWORDS.has(t)));
  for (const run of text.match(/[\u3400-\u9fff\uf900-\ufaff]+/g) || []) {
    if (zhSegmenter)
      for (const seg of zhSegmenter.segment(run))
        if (seg.isWordLike && seg.segment.length >= 2 && !ZH_STOP.has(seg.segment))
          tokens.add(seg.segment);
    const chars = [...run];
    for (let i = 0; i + 1 < chars.length; i++) {
      const bi = chars[i] + chars[i + 1];
      if (!ZH_STOP.has(bi)) tokens.add(bi);
    }
    if (chars.length === 1 && !ZH_STOP.has(run)) tokens.add(run);
  }
  return tokens;
}

function componentLeaf(report = {}) {
  return truncate(report.component, MAX_COMPONENT).split(/[.\s/]/).filter(Boolean).pop()?.toLowerCase() || "";
}

// token/leaf/class 每份报告只算一次。以前两两比对时每对都重算，
// 2000 条就是近 200 万次重复 token 化，纯浪费。
function prepare(report) {
  const r = asObject(report);
  // desc = 只看标题+摘要。光组件名一样不算重复的证据（见下面封顶）
  const desc = { title: r.title, summary: r.summary };
  return { report: r, tokens: reportTokens(r), concepts: reportConcepts(r),
    descTokens: reportTokens(desc), descConcepts: reportConcepts(desc),
    leaf: componentLeaf(r), cls: classifyComponent(r).class };
}

function similarityPrepared(a, b) {
  const shared = [...a.tokens].filter(t => b.tokens.has(t)).sort();
  const union = new Set([...a.tokens, ...b.tokens]).size;
  const tokenJaccard = union ? shared.length / union : 0;
  const signals = [`token Jaccard ${tokenJaccard.toFixed(3)} (${shared.length}/${union} terms)`];
  // 概念路：中英同洞靠它。两边各至少 3 个概念才启用，不然
  // "蓝牙配对" 这种短标题概念集全重合就直接判 duplicate 太冒进。
  // 概念比原文粗一层，打 0.9 折；和 token 路取高不叠加，
  // 同语言改写靠 token，跨语言靠概念，signals 里都写明。
  const sharedConcepts = [...a.concepts].filter(c => b.concepts.has(c)).sort();
  const conceptUnion = new Set([...a.concepts, ...b.concepts]).size;
  let similarity = tokenJaccard;
  if (a.concepts.size >= 3 && b.concepts.size >= 3 && conceptUnion) {
    const conceptJaccard = sharedConcepts.length / conceptUnion;
    signals.push(`concept Jaccard ${conceptJaccard.toFixed(3)} (${sharedConcepts.length}/${conceptUnion} concepts: ${sharedConcepts.join(", ") || "none"})`);
    if (conceptJaccard * 0.9 > similarity) {
      similarity = conceptJaccard * 0.9;
      signals.push("concept match (bilingual keyword map) is the stronger signal");
    }
  }
  if (a.leaf && a.leaf === b.leaf) {
    similarity += 0.15; signals.push("same component: +0.15");
  }
  if (a.cls === b.cls && a.cls !== "app-logic") {
    similarity += 0.05; signals.push(`same component class (${a.cls}): +0.05`);
  }
  // 数据类型冲突封顶：contacts provider 和 sms provider 模板几乎
  // 一字不差，token/概念相似度都虚高，但那是两个不同的洞。
  // 两边都明确写了数据类型且完全不重叠时，最高只给
  // likely-duplicate，留给人确认，不自动判 duplicate。
  const aData = DATA_CONCEPTS.filter(c => a.concepts.has(c));
  const bData = DATA_CONCEPTS.filter(c => b.concepts.has(c));
  if (aData.length && bData.length && !aData.some(c => bData.includes(c)) && similarity > 0.59) {
    similarity = 0.59;
    signals.push(`different data type (${aData.join("/")} vs ${bData.join("/")}): capped at likely-duplicate`);
  }
  // 只有组件名撞上、正文一个词/概念都不共享：以前两份只有
  // component 的报告相似度直接 1.0 判 duplicate。同组件顶多
  // possible，留给人看。
  const descShared = [...a.descTokens].some(t => b.descTokens.has(t)) ||
    [...a.descConcepts].some(c => b.descConcepts.has(c));
  if (!descShared && similarity > 0.39) {
    similarity = 0.39;
    signals.push("only the component name matches, no shared title/summary terms: capped at possible-duplicate");
  }
  similarity = Math.min(1, Math.round(similarity * 1000) / 1000);
  const verdict = similarity >= 0.6 ? "duplicate"
    : similarity >= 0.4 ? "likely-duplicate"
    : similarity >= 0.25 ? "possible-duplicate" : "distinct";
  // sharedTerms 里概念在前（跨语言时 token 几乎不重叠，
  // 只看 token 会以为没依据），concept: 前缀区分来源
  const sharedTerms = [...sharedConcepts.map(c => `concept:${c}`), ...shared].slice(0, 12);
  return { similarity, verdict, sharedTerms, signals };
}

export function reportSimilarity(a = {}, b = {}) {
  return similarityPrepared(prepare(a), prepare(b));
}

function parseThreshold(raw) {
  if (raw === undefined || raw === null || raw === "") return 0.25;
  if (typeof raw !== "number" && typeof raw !== "string")
    throw new Error(`invalid threshold: ${echo(raw)} (expected a number 0-1)`);
  const n = Number(raw);
  if (!Number.isFinite(n)) throw new Error(`invalid threshold: ${echo(raw)} (expected a number 0-1)`);
  // 钳到 [0,1]：负数以前把 distinct 全报出来，>1 全吞，都不是调用方本意
  return Math.min(1, Math.max(0, n));
}

// 重复对聚成簇：A~B、B~C 时其实是同一个洞开了三张单，
// 只列 pairs 看不出来。union-find 连通分量就是簇，
// 代表取分最高的那个（没分就取第一个），关单时留它。
function clusterPairs(pairs, scoreOf = () => -1) {
  const parent = new Map();
  const find = (x) => {
    if (!parent.has(x)) parent.set(x, x);
    while (parent.get(x) !== x) { parent.set(x, parent.get(parent.get(x))); x = parent.get(x); }
    return x;
  };
  for (const p of pairs) parent.set(find(p.a.index), find(p.b.index));
  const groups = new Map();
  for (const x of parent.keys()) {
    const root = find(x);
    if (!groups.has(root)) groups.set(root, []);
    groups.get(root).push(x);
  }
  return [...groups.values()]
    .filter(m => m.length >= 2)
    .map(members => {
      members.sort((a, b) => a - b);
      const representative = [...members].sort((a, b) => scoreOf(b) - scoreOf(a) || a - b)[0];
      return { representative, members, size: members.length };
    })
    .sort((a, b) => b.size - a.size || a.representative - b.representative);
}

// 给 report 就跟 candidates 比；不给就整批两两比。
// threshold 默认 0.25，再低误报就多了。
export function findDuplicates(rawInput = {}) {
  const input = asObject(rawInput);
  const threshold = parseThreshold(input.threshold);
  // 两种模式二选一，别混。以前 report 不带 candidates、candidates
  // 不带 report、两个模式一起传，全都静默返回空/随便选一个。
  const hasReport = input.report !== undefined && input.report !== null;
  const hasCandidates = input.candidates !== undefined && input.candidates !== null;
  const hasReports = input.reports !== undefined && input.reports !== null;
  if (hasReports && (hasReport || hasCandidates))
    throw new Error("find-duplicates: pass either report+candidates or reports (pair mode), not both");
  if (hasCandidates && !hasReport)
    throw new Error("find-duplicates: candidates needs a report to compare against");
  if (hasReport && !hasCandidates)
    throw new Error("find-duplicates: report needs candidates to compare against");
  if (!hasReport && !hasReports)
    throw new Error("find-duplicates: pass report+candidates or reports (pair mode)");
  if (hasReport) {
    if (!input.report || typeof input.report !== "object" || Array.isArray(input.report))
      throw new Error("find-duplicates: report must be an object");
    if (![input.report.title, input.report.summary, input.report.component]
        .some(x => typeof x === "string" && x.trim()))
      throw new Error("find-duplicates: report needs at least a title, summary or component");
    const { items, dropped } = cleanReports(input.candidates, "candidates");
    const base = prepare(input.report);
    const all = items
      .map(({ report: c, index }) => ({ index,
        title: truncate(c.title, MAX_TITLE) || "(untitled)",
        component: c.component ? truncate(c.component, MAX_COMPONENT) : null,
        ...similarityPrepared(base, prepare(c)) }))
      .filter(m => m.similarity >= threshold)
      .sort((x, y) => y.similarity - x.similarity);
    return { threshold, checked: items.length, dropped,
      totalMatches: all.length, truncated: all.length > MAX_OUT,
      matches: all.slice(0, MAX_OUT) };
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
  return { threshold, checked: items.length, dropped,
    totalPairs: pairs.length, truncated: pairs.length > MAX_OUT,
    clusters: clusterPairs(pairs),
    pairs: pairs.slice(0, MAX_OUT) };
}

export function triageBatch(rawInput = {}) {
  const input = asObject(rawInput);
  const { items, dropped } = cleanReports(input.reports);
  // 逐条隔离：以前一条枚举非法整批抛错，100 条里 1 条脏数据队列全丢。
  // 现在坏的进 errors（带原 index），好的照常排队。
  const scored = [];
  const errors = [];
  for (const { report: r, index } of items) {
    try {
      scored.push({ index, title: truncate(r.title, MAX_TITLE) || "(untitled)",
        ...scoreVuln(hasField(input, "asOf") && !hasField(r, "asOf") ? { ...r, asOf: input.asOf } : r) });
    } catch (e) {
      errors.push({ index, title: truncate(r.title, MAX_TITLE) || "(untitled)",
        error: String(e?.message || e) });
    }
  }
  // 同分时先到期的排前面，再同就按原顺序。排序规则写死，
  // 不靠 sort 稳定性这种隐含行为。
  scored.sort((a, b) => b.score - a.score ||
    String(a.sla?.dueDate || "9999").localeCompare(String(b.sla?.dueDate || "9999")) ||
    a.index - b.index);
  const reports = items.map(x => x.report);
  const dup = findDuplicates({ reports, threshold: 0.4 });
  const duplicates = dup.pairs
    .map(pair => ({ ...pair,
      a: { ...pair.a, index: items[pair.a.index].index },
      b: { ...pair.b, index: items[pair.b.index].index } }));
  // 簇代表取分最高的，uniqueCount 是去重后真正要开的单数
  const scoreByIndex = new Map(scored.map(x => [x.index, x.score]));
  // 用 findDuplicates 内部全量 pairs 算的簇（duplicates 截到 50 对，
  // 拿它聚类会漏），这里只把下标映射回原 index、代表换成分最高的
  const clusters = dup.clusters.map(c => {
    const members = c.members.map(i => items[i].index).sort((a, b) => a - b);
    const representative = [...members]
      .sort((a, b) => (scoreByIndex.get(b) ?? -1) - (scoreByIndex.get(a) ?? -1) || a - b)[0];
    return { representative, members, size: members.length };
  });
  // 簇里全是打分失败的条目时别减出负数来（以前 uniqueCount 能比
  // scored 还大，compare 的净变化就跟着错）
  const uniqueCount = scored.length - clusters.reduce((acc, c) =>
    acc + Math.max(0, c.members.filter(i => scoreByIndex.has(i)).length - 1), 0);
  const slaSummary = { overdue: 0, dueSoon: 0, onTrack: 0, unknown: 0 };
  for (const x of scored) {
    if (!x.sla?.status) slaSummary.unknown++;
    else if (x.sla.status === "overdue") slaSummary.overdue++;
    else if (x.sla.status === "due-soon") slaSummary.dueSoon++;
    else slaSummary.onTrack++;
  }
  return { count: scored.length, uniqueCount, dropped, failed: errors.length, errors, queue: scored,
    slaSummary,
    summary: scored.reduce((acc, x) => (acc[x.severity] = (acc[x.severity] || 0) + 1, acc), {}),
    // 队列里顺手标一下重复，免得同一个洞开两张单（最多 50 对，多的计数）
    duplicates, totalDuplicates: dup.totalPairs, duplicatesTruncated: dup.truncated,
    clusters };
}

// 两批对比：上周收件箱 vs 这周，到底多了啥、少了啥、哪个变严重了。
// 以前只能把两份队列摆一起人肉对，重复报告还把数字搅浑。
// 这里先各自聚类去重（同 triageBatch 的簇），再在"唯一洞"层面
// 一对一匹配：before 有 3 份重复、after 只剩 1 份，那不叫修了
// 2 个，叫同一个洞少了两份重复报告。净变化按唯一数算才不骗人。
const ID_FIELDS = ["id", "key", "reportId", "jiraKey", "issueKey"];
function reportIds(report) {
  const ids = new Set();
  for (const f of ID_FIELDS) {
    const v = report?.[f];
    if ((typeof v === "string" && v.trim()) || typeof v === "number")
      ids.add(String(v).trim());
  }
  return ids;
}
// 内容一模一样就是同一份（asOf 是调用方给的"今天"，不算内容）。
// 光靠相似度的话，只有 component 的报告被封顶 0.39，
// 自己跟自己比都会变成"一个消失一个新增"，太蠢。
function stableKey(v) {
  if (!v || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return `[${v.map(stableKey).join(",")}]`;
  return `{${Object.keys(v).filter(k => k !== "asOf").sort()
    .map(k => `${JSON.stringify(k)}:${stableKey(v[k])}`).join(",")}}`;
}

// 一批压成唯一洞列表：簇取分最高的代表（跟 triageBatch 一致），
// 没进簇的单飞。打分失败的不进唯一数，failed 里单独报。
function uniqueItems(batch, rawReports) {
  const scoredByIndex = new Map(batch.queue.map(q => [q.index, q]));
  const clustered = new Set();
  const items = [];
  for (const c of batch.clusters) {
    const members = c.members.filter(i => scoredByIndex.has(i));
    if (!members.length) continue;
    members.forEach(i => clustered.add(i));
    const rep = [...members].sort((a, b) =>
      scoredByIndex.get(b).score - scoredByIndex.get(a).score || a - b)[0];
    items.push({ rep: scoredByIndex.get(rep), members });
  }
  for (const q of batch.queue)
    if (!clustered.has(q.index)) items.push({ rep: q, members: [q.index] });
  for (const it of items) {
    it.ids = new Set(it.members.flatMap(i => [...reportIds(rawReports[i])]));
    it.prepared = it.members.map(i => prepare(rawReports[i]));
    it.keys = it.members.map(i => stableKey(rawReports[i]));
  }
  return items;
}

const SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"];
function sideSummary(batch, items) {
  const uniqueSeverity = Object.fromEntries(SEVERITIES.map(s => [s, 0]));
  const uniqueSla = { overdue: 0, dueSoon: 0, onTrack: 0, unknown: 0 };
  for (const { rep } of items) {
    uniqueSeverity[rep.severity]++;
    if (!rep.sla?.status) uniqueSla.unknown++;
    else if (rep.sla.status === "overdue") uniqueSla.overdue++;
    else if (rep.sla.status === "due-soon") uniqueSla.dueSoon++;
    else uniqueSla.onTrack++;
  }
  const avg = items.length
    ? Math.round(items.reduce((a, x) => a + x.rep.score, 0) / items.length * 10) / 10
    : null;
  return { count: batch.count, uniqueCount: items.length,
    failed: batch.failed, dropped: batch.dropped, errors: batch.errors,
    summary: batch.summary, slaSummary: batch.slaSummary,
    uniqueSeverity, uniqueSla, avgScore: avg,
    maxScore: items.length ? Math.max(...items.map(x => x.rep.score)) : null };
}

const brief = (it) => ({ index: it.rep.index, title: it.rep.title,
  ...(it.ids.size ? { id: [...it.ids][0] } : {}),
  score: it.rep.score, severity: it.rep.severity, slaDays: it.rep.slaDays,
  slaDue: it.rep.sla?.dueDate || null, slaStatus: it.rep.sla?.status || null,
  cvss31: it.rep.cvss.baseScore, clusterSize: it.members.length,
  members: it.members });

export function compareBatches(rawInput = {}) {
  const input = asObject(rawInput);
  const beforeRaw = input.before ?? input.beforeReports;
  const afterRaw = input.after ?? input.afterReports;
  if (beforeRaw === undefined || beforeRaw === null)
    throw new Error("compare-batches: missing required field: before");
  if (afterRaw === undefined || afterRaw === null)
    throw new Error("compare-batches: missing required field: after");
  cleanReports(beforeRaw, "before"); // 只借它校验形状/上限，报错带字段名
  cleanReports(afterRaw, "after");
  // 匹配阈值默认 0.4（likely-duplicate 线）。0.25 的 possible
  // 太松，跨周匹配误认成同一个洞比漏认更坑；想松自己传。
  const threshold = input.threshold === undefined || input.threshold === null ||
    input.threshold === "" ? 0.4 : parseThreshold(input.threshold);
  // asOfBefore/asOfAfter 分开给，SLA 状态随时间恶化才看得出来：
  // 同一个洞上周 due-soon、这周 overdue，分数没动也算 changed。
  const asOfBefore = input.asOfBefore ?? input.asOf;
  const asOfAfter = input.asOfAfter ?? input.asOf;
  for (const [v, f] of [[asOfBefore, "asOfBefore"], [asOfAfter, "asOfAfter"]])
    if (hasField({ v }, "v")) parseIsoDate(v, f); // 空批也要验，别吞坏日期
  const beforeBatch = triageBatch({ reports: beforeRaw,
    ...(hasField({ v: asOfBefore }, "v") ? { asOf: asOfBefore } : {}) });
  const afterBatch = triageBatch({ reports: afterRaw,
    ...(hasField({ v: asOfAfter }, "v") ? { asOf: asOfAfter } : {}) });
  const beforeItems = uniqueItems(beforeBatch, beforeRaw);
  const afterItems = uniqueItems(afterBatch, afterRaw);

  // 候选匹配：同 id 最硬（标题全改了也认），内容全同次之，
  // 再往下靠相似度（簇成员两两取最高，代表换了写法也不怕）。
  // 贪心一对一：最像的先占位，一个洞不许同时认两个爹。
  const candidates = [];
  beforeItems.forEach((b, bi) => afterItems.forEach((a, ai) => {
    const idMatch = [...b.ids].some(id => a.ids.has(id));
    const identical = b.keys.some(k => a.keys.includes(k));
    let similarity = 0;
    for (const bp of b.prepared) for (const ap of a.prepared)
      similarity = Math.max(similarity, similarityPrepared(bp, ap).similarity);
    if (!idMatch && !identical && similarity < threshold) return;
    candidates.push({ bi, ai, similarity,
      matchedBy: idMatch ? "id" : identical ? "identical" : "similarity" });
  }));
  const rank = { id: 0, identical: 1, similarity: 2 };
  candidates.sort((x, y) => rank[x.matchedBy] - rank[y.matchedBy] ||
    y.similarity - x.similarity ||
    beforeItems[x.bi].rep.index - beforeItems[y.bi].rep.index ||
    afterItems[x.ai].rep.index - afterItems[y.ai].rep.index);
  const matchedBefore = new Map(), matchedAfter = new Set();
  for (const c of candidates) {
    if (matchedBefore.has(c.bi) || matchedAfter.has(c.ai)) continue;
    matchedBefore.set(c.bi, c); matchedAfter.add(c.ai);
  }

  const added = [], gone = [], changed = [], unchanged = [];
  afterItems.forEach((a, ai) => { if (!matchedAfter.has(ai)) added.push(brief(a)); });
  beforeItems.forEach((b, bi) => {
    const c = matchedBefore.get(bi);
    if (!c) { gone.push(brief(b)); return; }
    const a = afterItems[c.ai];
    const entry = { beforeIndex: b.rep.index, afterIndex: a.rep.index,
      title: a.rep.title, matchedBy: c.matchedBy, similarity: c.similarity,
      scoreBefore: b.rep.score, scoreAfter: a.rep.score,
      scoreDelta: a.rep.score - b.rep.score,
      severityBefore: b.rep.severity, severityAfter: a.rep.severity,
      slaDaysBefore: b.rep.slaDays, slaDaysAfter: a.rep.slaDays,
      slaDueBefore: b.rep.sla?.dueDate || null, slaDueAfter: a.rep.sla?.dueDate || null,
      slaStatusBefore: b.rep.sla?.status || null, slaStatusAfter: a.rep.sla?.status || null,
      cvss31Before: b.rep.cvss.baseScore, cvss31After: a.rep.cvss.baseScore,
      cvss31Delta: Math.round((a.rep.cvss.baseScore - b.rep.cvss.baseScore) * 10) / 10,
      clusterSizeBefore: b.members.length, clusterSizeAfter: a.members.length };
    if (b.rep.title !== a.rep.title) entry.beforeTitle = b.rep.title;
    const isChanged = entry.scoreDelta !== 0 ||
      entry.severityBefore !== entry.severityAfter ||
      entry.slaStatusBefore !== entry.slaStatusAfter ||
      entry.slaDueBefore !== entry.slaDueAfter ||
      entry.clusterSizeBefore !== entry.clusterSizeAfter;
    if (isChanged) changed.push(entry);
    else unchanged.push({ beforeIndex: entry.beforeIndex, afterIndex: entry.afterIndex,
      title: entry.title, score: entry.scoreAfter, severity: entry.severityAfter,
      matchedBy: entry.matchedBy, similarity: entry.similarity,
      clusterSize: entry.clusterSizeAfter });
  });
  added.sort((x, y) => y.score - x.score || x.index - y.index);
  gone.sort((x, y) => y.score - x.score || x.index - y.index);
  changed.sort((x, y) => Math.abs(y.scoreDelta) - Math.abs(x.scoreDelta) ||
    y.scoreAfter - x.scoreAfter || x.afterIndex - y.afterIndex);
  unchanged.sort((x, y) => y.score - x.score || x.afterIndex - y.afterIndex);

  const before = sideSummary(beforeBatch, beforeItems);
  const after = sideSummary(afterBatch, afterItems);
  const deltaOf = (x, y) => Object.fromEntries(
    Object.keys(x).map(k => [k, y[k] - x[k]]));
  return { threshold, before, after,
    net: { added: added.length, gone: gone.length,
      changed: changed.length, unchanged: unchanged.length,
      uniqueDelta: after.uniqueCount - before.uniqueCount,
      countDelta: after.count - before.count,
      severityDelta: deltaOf(before.uniqueSeverity, after.uniqueSeverity),
      slaDelta: deltaOf(before.uniqueSla, after.uniqueSla),
      avgScoreDelta: before.avgScore === null || after.avgScore === null
        ? null : Math.round((after.avgScore - before.avgScore) * 10) / 10 },
    added, gone, changed, unchanged,
    note: "gone = not in the after batch, not proof it was fixed; " +
      "counts are after duplicate clustering, so duplicate reports " +
      "coming or going do not move the unique total" };
}


// SARIF 导入：扫描器（CodeQL / semgrep / apkhawk 那种）吐的都是
// SARIF 2.1.0，以前得人肉抄成 report 形状才能进队列，抄一遍
// ruleId、位置、CWE 全丢了。这里直接吃 log：results 归一成
// report 再走 triageBatch 排队，来源信息（driver/rule/文件:行/
// SARIF 标的 CWE）单独挂在 source 上，不跟 mapCwe 猜的候选混。
// SARIF 里没有 exploitability / exported 这些字段，不编：
// 留空吃默认值，completeness 会把缺的字段标出来。
const SARIF_LEVEL_IMPACT = { error: "high", warning: "medium", note: "low", none: "none" };
// GitHub code scanning 的 security-severity 分档（0-10 字符串）
function impactFromSeverity(n) {
  return n >= 9 ? "critical" : n >= 7 ? "high" : n >= 4 ? "medium"
    : n > 0 ? "low" : "none";
}
function sarifSeverity(rule, result) {
  for (const props of [result?.properties, rule?.properties]) {
    const raw = props?.["security-severity"];
    if (raw === undefined || raw === null || raw === "") continue;
    const n = Number(raw);
    if (Number.isFinite(n) && n >= 0 && n <= 10) return n;
  }
  return null;
}
// rule 的 tags 里带 CWE：CodeQL 是 "security/cwe/cwe-079"，
// semgrep 是 "external/cwe/cwe-79"。079 和 79 是同一个，归一。
function sarifCwes(rule) {
  const tags = rule?.properties?.tags;
  if (!Array.isArray(tags)) return [];
  const found = new Set();
  for (const t of tags) {
    const m = /cwe[-/](\d{1,5})\b/i.exec(String(t));
    if (m) found.add(Number(m[1]));
  }
  return [...found].sort((a, b) => a - b).map(n => `CWE-${n}`);
}
// message 不一定是现成文本：可以是 id + arguments，文本在
// rule.messageStrings 里，{0} {1} 占位。只读 message.text 的话
// 这种结果标题摘要全空，看起来像没报。
function sarifMessage(rule, result) {
  const msg = result?.message;
  if (!msg || typeof msg !== "object") return "";
  if (typeof msg.text === "string" && msg.text.trim()) return msg.text.trim();
  const tpl = msg.id ? rule?.messageStrings?.[msg.id]?.text : null;
  if (typeof tpl === "string") {
    const args = Array.isArray(msg.arguments) ? msg.arguments : [];
    return tpl.replace(/\{(\d+)\}/g, (whole, i) =>
      args[Number(i)] !== undefined ? String(args[Number(i)]) : whole).trim();
  }
  return typeof msg.markdown === "string" ? msg.markdown.trim() : "";
}
// 文件路径 -> 组件名。java/kotlin 源码树里包名就在路径里
// （.../java/com/example/ContactsProvider.kt），拼回去分类器
// 才认得出 provider/service。拼不出来就用文件名（去扩展名），
// AndroidManifest.xml 这种也至少有个名字。
function componentFromUri(uri) {
  let path = String(uri || "").trim();
  if (!path) return null;
  path = path.replace(/^file:\/\//, "");
  try { path = decodeURIComponent(path); } catch { /* % 写坏了就按原样 */ }
  const parts = path.split(/[\\/]+/).filter(p => p && p !== "." && p !== "..");
  if (!parts.length) return null;
  const file = parts[parts.length - 1].replace(/\.[A-Za-z0-9]+$/, "");
  if (!file) return null;
  const srcIdx = Math.max(parts.lastIndexOf("java"),
    parts.lastIndexOf("kotlin"), parts.lastIndexOf("scala"));
  if (srcIdx >= 0 && srcIdx < parts.length - 1) {
    const pkg = parts.slice(srcIdx + 1, -1)
      .filter(p => /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(p));
    if (pkg.length) return truncate([...pkg, file].join("."), MAX_COMPONENT);
  }
  return truncate(file, MAX_COMPONENT);
}

export function importSarif(rawInput = {}) {
  const input = asObject(rawInput);
  // 三种传法都认：{sarif: log}、{sarif: "json string"}、log 本身
  let log = input.sarif ?? (Array.isArray(input.runs) ? input : undefined);
  if (log === undefined || log === null)
    throw new Error("import-sarif: missing required field: sarif");
  if (typeof log === "string") {
    try { log = JSON.parse(log); }
    catch (e) { throw new Error(`import-sarif: invalid JSON in sarif: ${e.message}`); }
  }
  if (!log || typeof log !== "object" || Array.isArray(log) || !Array.isArray(log.runs))
    throw new Error("import-sarif: sarif must be a SARIF log object with a runs array");
  if (!log.runs.length)
    throw new Error("import-sarif: sarif.runs is empty, nothing to import");
  // 1.0 的形状跟 2.1.0 完全不一样，硬解析只会出垃圾，明确拒
  if (log.version !== undefined && log.version !== "2.1.0")
    throw new Error(`import-sarif: unsupported SARIF version ${echo(log.version)} (expected 2.1.0)`);
  const includeSuppressed = parseBool(input.includeSuppressed, "includeSuppressed") === true;
  if (hasField(input, "asOf")) parseIsoDate(input.asOf, "asOf");

  const skipped = { suppressed: 0, absent: 0, notFailing: 0, malformed: 0, overLimit: 0 };
  const drivers = [];
  const candidates = []; // {report, source, rank, resultIndex}
  let totalResults = 0;
  log.runs.forEach((run, runIdx) => {
    if (!run || typeof run !== "object" || Array.isArray(run))
      throw new Error(`import-sarif: runs[${runIdx}] must be an object`);
    if (run.results !== undefined && !Array.isArray(run.results))
      throw new Error(`import-sarif: runs[${runIdx}].results must be an array`);
    const driver = run.tool?.driver && typeof run.tool.driver === "object"
      ? run.tool.driver : {};
    const driverName = typeof driver.name === "string" && driver.name.trim()
      ? driver.name.trim() : null;
    if (driverName && !drivers.includes(driverName)) drivers.push(driverName);
    // rules 在 driver 里，CodeQL 还会塞 tool.extensions[].driver.rules
    const rules = [];
    const collect = (d) => { if (Array.isArray(d?.rules)) rules.push(...d.rules); };
    collect(driver);
    if (Array.isArray(run.tool?.extensions))
      for (const ext of run.tool.extensions) collect(ext?.driver);
    const ruleById = new Map();
    for (const r of rules)
      if (r && typeof r === "object" && typeof r.id === "string") ruleById.set(r.id, r);
    // 扫描时间当 reportedAt，SLA 到期日才算得出来。时间写坏了
    // 就当没有，不因为一个时间戳把整批导入打回去。
    let reportedAt = null;
    const inv = Array.isArray(run.invocations) ? run.invocations[0] : null;
    for (const t of [inv?.endTimeUtc, inv?.startTimeUtc]) {
      if (typeof t !== "string") continue;
      try { reportedAt = parseIsoDate(t, "reportedAt").day; break; }
      catch { /* 下一个 */ }
    }
    for (const result of run.results || []) {
      const resultIndex = totalResults++;
      if (!result || typeof result !== "object" || Array.isArray(result)) {
        skipped.malformed++; continue;
      }
      // kind=pass/notApplicable 是"查过了没问题"，不是 finding。
      // baselineState=absent 是这次没再出现（修了或没扫到），
      // 也不该进队列。suppressions 是人已经压掉的，默认尊重，
      // includeSuppressed 才捞回来。跳过多少全计数，不静默吞。
      if (result.kind === "pass" || result.kind === "notApplicable") {
        skipped.notFailing++; continue;
      }
      if (result.baselineState === "absent") { skipped.absent++; continue; }
      const suppressed = Array.isArray(result.suppressions) && result.suppressions.length > 0;
      if (suppressed && !includeSuppressed) { skipped.suppressed++; continue; }
      const ruleId = typeof result.ruleId === "string" ? result.ruleId
        : typeof result.rule?.id === "string" ? result.rule.id : null;
      const rule = (ruleId && ruleById.get(ruleId)) ||
        (Number.isInteger(result.ruleIndex) ? rules[result.ruleIndex] : null) || null;
      const message = sarifMessage(rule, result);
      const short = typeof rule?.shortDescription?.text === "string"
        ? rule.shortDescription.text.trim() : "";
      const ruleName = typeof rule?.name === "string"
        ? rule.name.replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/[-_]+/g, " ").trim() : "";
      const title = truncate(short || ruleName ||
        message.split("\n")[0] || ruleId || "(untitled finding)", MAX_TITLE);
      const summary = truncate(message ||
        (typeof rule?.fullDescription?.text === "string" ? rule.fullDescription.text : "") ||
        (typeof rule?.help?.text === "string" ? rule.help.text : ""), MAX_SUMMARY);
      const loc = Array.isArray(result.locations) ? result.locations[0] : null;
      const phys = loc?.physicalLocation;
      const uri = typeof phys?.artifactLocation?.uri === "string"
        ? phys.artifactLocation.uri : null;
      const line = Number.isInteger(phys?.region?.startLine)
        ? phys.region.startLine : null;
      const logical = Array.isArray(loc?.logicalLocations)
        ? loc.logicalLocations.find(l => typeof l?.fullyQualifiedName === "string")
        : null;
      const component = logical
        ? truncate(logical.fullyQualifiedName, MAX_COMPONENT)
        : componentFromUri(uri);
      const severity = sarifSeverity(rule, result);
      const levelRaw = typeof result.level === "string" ? result.level
        : typeof rule?.defaultConfiguration?.level === "string"
          ? rule.defaultConfiguration.level : "warning";
      const level = Object.hasOwn(SARIF_LEVEL_IMPACT, levelRaw) ? levelRaw : "warning";
      const impact = severity !== null
        ? impactFromSeverity(severity) : SARIF_LEVEL_IMPACT[level];
      // partialFingerprints 是扫描器给的稳定 id，compare-batches
      // 靠它认"上周那个洞这周还在"，行号挪了也不怕。没有就不编。
      let id = null;
      for (const fps of [result.partialFingerprints, result.fingerprints]) {
        if (!fps || typeof fps !== "object" || Array.isArray(fps)) continue;
        const keys = Object.keys(fps).filter(k =>
          typeof fps[k] === "string" && fps[k].trim()).sort();
        if (keys.length) { id = fps[keys[0]].trim(); break; }
      }
      const report = { title, impact };
      if (summary) report.summary = summary;
      if (component) report.component = component;
      if (id) report.id = id;
      if (reportedAt) report.reportedAt = reportedAt;
      candidates.push({ report, resultIndex,
        // 超限时先留严重的：security-severity 没有就拿 impact 档位顶
        rank: severity !== null ? severity
          : { critical: 9, high: 7, medium: 4, low: 1, none: 0 }[impact],
        source: { resultIndex, driver: driverName, ruleId: ruleId || rule?.id || null,
          level, securitySeverity: severity, cwe: sarifCwes(rule),
          uri, line, ...(suppressed ? { suppressed: true } : {}) } });
    }
  });

  // batch 上限 100 是查重两两比对的成本线，导入也守。超了按
  // 严重度留前 100（同级按文件顺序），丢了多少明说。
  let kept = candidates;
  if (candidates.length > MAX_BATCH) {
    kept = [...candidates]
      .sort((a, b) => b.rank - a.rank || a.resultIndex - b.resultIndex)
      .slice(0, MAX_BATCH)
      .sort((a, b) => a.resultIndex - b.resultIndex);
    skipped.overLimit = candidates.length - MAX_BATCH;
  }
  const reports = kept.map(c => c.report);
  const sources = kept.map(c => c.source);
  const batch = triageBatch({ reports,
    ...(hasField(input, "asOf") ? { asOf: input.asOf } : {}) });
  // 队列条目挂回来源，triage 的人不用再翻 SARIF 对位置
  for (const q of batch.queue) q.source = sources[q.index];
  for (const e of batch.errors) e.source = sources[e.index];
  return { format: "sarif", version: log.version || "2.1.0", drivers,
    totalResults, imported: reports.length, skipped,
    reports, sources, ...batch,
    note: "impact from security-severity when present, else SARIF level " +
      "(error=high, warning=medium, note=low); exploitability/exported " +
      "are not in SARIF, left unset so completeness shows the defaults. " +
      "source.cwe is what the scanner tagged, cwe.candidates is map-cwe's guess" };
}

// SARIF 导出：import 的反方向。人工报的洞（中英混、没文件位置）
// 分诊完想进 GitHub code scanning / 别的扫描器面板，以前只能人肉
// 抄成 SARIF。这里队列直接吐 SARIF 2.1.0 log：rule 按首选 CWE
// 候选分（没有候选就按组件类），level 从 severity 来，
// security-severity 塞 CVSS 3.1 分（import 回来 impact 对得上），
// score/SLA/CWE 候选这些 SARIF 没地方放的进 properties，不丢。
// 位置只写报告里真有的：source.uri/file + line，或者组件名当
// logicalLocation。没位置就不编路径——编一个 AndroidManifest.xml
// 出来，GitHub 上指到错文件比没位置更坑。
const SARIF_LEVEL = { Critical: "error", High: "error",
  Medium: "warning", Low: "note", Informational: "note" };
const LEVEL_RANK = { error: 2, warning: 1, note: 0 };

// fingerprint 要稳定：同一份报告导两次、行号挪了，都得是同一个
// alert，不然 code scanning 每周给你开一遍新单。报告带 id 就直接
// 用 id（import 回来 id 原样恢复）；没 id 就 hash rule+组件+标题
// +文件，行号故意不进 hash。标题改写了 hash 就变——那是没 id 的
// 代价，note 里写明了。cyrb53 两路拼 28 位 hex，够区分 100 条批，
// 不引 crypto，Forge/本地跑出来一模一样。
function fingerprintHash(text) {
  const mix = (seed) => {
    let h1 = 0xdeadbeef ^ seed, h2 = 0x41c6ce57 ^ seed;
    for (let i = 0; i < text.length; i++) {
      const ch = text.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^
      Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^
      Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return (h2 >>> 0).toString(16).padStart(8, "0") +
      (h1 >>> 0).toString(16).padStart(8, "0");
  };
  return mix(0) + mix(0x9e3779b9).slice(0, 12);
}

export function exportSarif(rawInput = {}) {
  const input = asObject(rawInput);
  if (input.reports === undefined || input.reports === null)
    throw new Error("export-sarif: missing required field: reports");
  // 空批也要验 asOf，别把坏日期吞了（跟 compare 一个口径）
  if (hasField(input, "asOf")) parseIsoDate(input.asOf, "asOf");
  // 默认只导唯一洞：同一个 bug 报三份，code scanning 开三个
  // alert 没人看。代表取簇里分最高的（跟 triageBatch 一致），
  // 被折叠的成员下标挂在代表的 properties 里，不静默丢。
  // uniqueOnly:false 就全导，重复的也各占一条。
  const uniqueOnly = parseBool(input.uniqueOnly, "uniqueOnly") !== false;
  const batch = triageBatch({ reports: input.reports,
    ...(hasField(input, "asOf") ? { asOf: input.asOf } : {}) });
  const clusterByRep = new Map(batch.clusters.map(c =>
    [c.representative, c.members]));
  const inCluster = new Set(batch.clusters.flatMap(c => c.members));
  const kept = batch.queue.filter(q =>
    !uniqueOnly || !inCluster.has(q.index) || clusterByRep.has(q.index));

  const rules = new Map(); // ruleId -> 累积中的 rule 元数据
  const results = kept.map((q) => {
    const raw = asObject(input.reports[q.index]);
    const top = q.cwe.candidates[0] || null;
    // SARIF 导入再导出的：扫描器标的 CWE 优先当 rule，别拿
    // map-cwe 猜的候选把人家标好的覆盖了（import 时两个字段
    // 本来就分开存，导出也守这个口径）。
    const scannerCwes = (Array.isArray(asObject(raw.source).cwe)
      ? asObject(raw.source).cwe : [])
      .filter(c => typeof c === "string" && /^CWE-\d{1,5}$/.test(c));
    const ruleCwe = scannerCwes[0] || top?.id || null;
    const ruleId = ruleCwe
      ? `vulntriage/${ruleCwe.toLowerCase()}`
      : `vulntriage/${q.componentClass}`;
    const level = SARIF_LEVEL[q.severity];
    if (!rules.has(ruleId)) {
      rules.set(ruleId, {
        id: ruleId,
        name: ruleCwe ? ruleCwe.replace("-", "")
          : q.componentClass.replace(/(^|-)([a-z])/g, (_, __, c) => c.toUpperCase()),
        shortDescription: { text: top && top.id === ruleCwe
          ? `${top.id}: ${top.name}`
          : ruleCwe ? `${ruleCwe} (scanner-tagged)`
          : classifyComponent(raw).note },
        fullDescription: { text: top && top.id === ruleCwe
          ? `${top.name}. Candidate from map-cwe (${top.confidence} confidence): ${top.why}. Not a root-cause verdict.`
          : ruleCwe
            ? `${ruleCwe} as tagged by the importing scanner; map-cwe candidates ride in result properties, kept apart.`
            : `Android ${q.componentClass} finding triaged by vulntriage; no CWE candidate matched the report wording.` },
        help: { text: (REMEDIATION[q.componentClass] ||
          REMEDIATION["app-logic"]).join("\n") },
        _level: level, _severity: q.cvss.baseScore,
        _tags: ["security", ...(ruleCwe
          ? [`security/cwe/${ruleCwe.toLowerCase()}`] : [])],
        _masvs: new Set(q.cwe.masvs),
        _precision: ruleCwe ? "medium" : "low",
      });
    }
    const rule = rules.get(ruleId);
    if (LEVEL_RANK[level] > LEVEL_RANK[rule._level]) rule._level = level;
    rule._severity = Math.max(rule._severity, q.cvss.baseScore);
    q.cwe.masvs.forEach(m => rule._masvs.add(m));

    // 位置：import 过来的 source、人工填的 file/uri 都认。
    // line 不是正整数就当没有，别把 "31" 这种字符串塞进 region
    // 让严格的 SARIF 校验器整份拒掉。
    const src = asObject(raw.source);
    const uri = [src.uri, raw.uri, raw.file, raw.path]
      .find(v => typeof v === "string" && v.trim());
    const line = [src.line, raw.line, raw.startLine]
      .find(v => Number.isInteger(v) && v > 0);
    const component = typeof raw.component === "string" && raw.component.trim()
      ? truncate(raw.component.trim(), MAX_COMPONENT) : null;
    const location = {};
    if (uri) location.physicalLocation = {
      artifactLocation: { uri: truncate(uri.trim(), 1000) },
      ...(line ? { region: { startLine: line } } : {}) };
    if (component) location.logicalLocations = [{
      name: component.split(".").pop(),
      fullyQualifiedName: component, kind: "type" }];

    const ids = [...reportIds(raw)];
    const fingerprint = ids.length ? ids[0]
      : fingerprintHash([ruleId, (component || "").toLowerCase(),
          q.title.toLowerCase().replace(/\s+/g, " "),
          (uri || "").trim()].join("|"));
    const members = uniqueOnly ? clusterByRep.get(q.index) : null;
    const summary = truncate(raw.summary, 2000);
    return {
      ruleId, kind: "fail", level,
      message: { text: summary && summary !== q.title
        ? `${q.title}\n${summary}` : q.title },
      ...(Object.keys(location).length ? { locations: [location] } : {}),
      partialFingerprints: { "vulntriage/v1": fingerprint },
      properties: {
        "security-severity": q.cvss.baseScore.toFixed(1),
        score: q.score, severity: q.severity,
        componentClass: q.componentClass,
        cvss31: q.cvss.vector, cvss40Score: q.cvss40.baseScore,
        cvss40: q.cvss40.vector, slaDays: q.slaDays,
        ...(q.sla ? { slaDue: q.sla.dueDate,
          ...(q.sla.status ? { slaStatus: q.sla.status } : {}) } : {}),
        cwe: q.cwe.candidates.map(c => c.id),
        ...(scannerCwes.length ? { scannerCwe: scannerCwes } : {}),
        ...(q.completeness.missing.length
          ? { completenessMissing: q.completeness.missing } : {}),
        ...(ids.length ? { reportId: ids[0] } : {}),
        ...(members && members.length > 1
          ? { duplicateMembers: members,
              duplicateCount: members.length - 1 } : {}),
        index: q.index,
      },
    };
  });

  // rules 按 id 排序、result 带 ruleIndex：同一批导两次字节级
  // 一致，diff 干净。内部累积字段（_ 开头）不许漏进 log。
  const ruleList = [...rules.values()]
    .sort((a, b) => a.id.localeCompare(b.id))
    .map(({ _level, _severity, _tags, _masvs, _precision, ...rule }) => ({
      ...rule,
      defaultConfiguration: { level: _level },
      properties: { tags: _tags, precision: _precision,
        "security-severity": _severity.toFixed(1),
        ...(_masvs.size ? { masvs: [..._masvs].sort() } : {}) },
    }));
  const ruleIndex = new Map(ruleList.map((r, i) => [r.id, i]));
  for (const r of results) r.ruleIndex = ruleIndex.get(r.ruleId);

  const duplicatesCollapsed = batch.queue.length - kept.length;
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: {
        name: "vulntriage-mcp", version: VERSION,
        semanticVersion: VERSION,
        informationUri: "https://github.com/nocoe-ohayo/vulntriage-mcp",
        rules: ruleList,
      } },
      // 不写 invocations 时间：核心不读时钟，导出的 log 什么时候
      // 导都长一样。失败/折叠计数进 properties，消费者忽略也行。
      properties: { vulntriage: {
        exported: results.length, uniqueOnly,
        duplicatesCollapsed, failed: batch.failed,
        dropped: batch.dropped } },
      results,
    }],
  };
  return { format: "sarif", exported: results.length, uniqueOnly,
    duplicatesCollapsed, failed: batch.failed, dropped: batch.dropped,
    errors: batch.errors, sarif,
    note: "rule per scanner-tagged CWE when re-exporting, else top CWE candidate (else component class); " +
      "security-severity is the CVSS 3.1 base score; locations only " +
      "where the report had a file/component, never invented; " +
      "fingerprint is the report id when given, else a hash of " +
      "rule+component+title+file (line excluded, title rewrite " +
      "changes it). failed reports are counted, not exported" };
}

// CSV 两头：triage 的人手里最多的其实是表格。Jira 导出的
// issue 列表、HackerOne/Bugcrowd 的报告导出、自己维护的
// spreadsheet，全是 CSV。以前只能先转 JSON 才能排队，没人
// 会转。import-csv 吃表格出队列，export-jira-csv 把队列
// 吐成 Jira 批量导入认的 CSV（Summary/Description/Issue
// Type/Priority/Labels），不用一张张 generate-jira-issue。
// 解析自己写 RFC4180 子集：引号、引号里换行/逗号、"" 转义、
// CRLF、BOM。分隔符嗅探逗号/分号/tab（欧版 Excel 导分号，
// Jira 有些 locale 也导分号），嗅不准可以显式传 delimiter。

// 表头归一：小写、去掉非字母数字。"Issue key" / "issue_key" /
// "Component/s" 都收敛。别名表只放真见过的导出列名，猜的
// 列宁可进 ignoredColumns 明说，也不乱映射。
const CSV_ALIASES = {
  id: ["id", "reportid", "issuekey", "jirakey", "key", "ticket", "ticketid", "bugid"],
  title: ["title", "name", "vulnerability", "finding", "issuetitle", "reporttitle", "headline"],
  summary: ["description", "details", "detail", "body", "poc", "proofofconcept"],
  component: ["component", "components", "affectedcomponent"],
  componentType: ["componenttype"],
  impact: ["impact"],
  severity: ["severity", "severityrating", "risk", "riskrating"],
  priority: ["priority"],
  exploitability: ["exploitability"],
  exported: ["exported", "isexported"],
  permissionGuard: ["permissionguard", "guarded", "haspermissionguard"],
  requiresUserInteraction: ["requiresuserinteraction", "userinteraction"],
  privilegeEscalation: ["privilegeescalation", "privesc", "scopechange"],
  persistent: ["persistent", "persistence"],
  affectedVersions: ["affectedversions", "versioncount"],
  reportedAt: ["reportedat", "created", "createdat", "reported", "submitted", "submittedat", "disclosedat", "date"],
  flags: ["flags"],
  vector: ["cvssvector", "vector"],
  cvssScore: ["cvss", "cvssscore", "cvss31", "basescore"],
  cwe: ["cwe", "cweid", "weakness"],
  status: ["status", "state", "resolution"],
};
// Jira 的 Summary 是标题、Description 是正文；我们自己的
// report 形状里 summary 是正文。两列都在时按 Jira 口径，
// 只有 summary 一列时它多半是标题（人手写的表）。这个
// 判断在 mapping 里写明，不偷偷来。
const CSV_CLOSED = new Set(["closed", "resolved", "done", "fixed",
  "duplicate", "wontfix", "won't fix", "not applicable",
  "not-applicable", "informative", "spam", "invalid", "rejected",
  "已关闭", "已修复", "已解决", "重复", "无效"]);

function sniffDelimiter(headerLine) {
  // 数引号外的分隔符。表头带引号逗号的极少，但数错了整表
  // 就废了，值得认真数。
  const counts = { ",": 0, ";": 0, "\t": 0, "|": 0 };
  let quoted = false;
  for (const ch of headerLine) {
    if (ch === '"') quoted = !quoted;
    else if (!quoted && ch in counts) counts[ch]++;
  }
  let best = ",";
  for (const d of [";", "\t", "|"]) if (counts[d] > counts[best]) best = d;
  return best;
}

// 返回 [{row, cells}]，row 是记录在文件里的起始行号（表头
// 是第 1 行），报错时人能回表格里找到那一行。引号里换行
// 时行号照实往后数。
function parseCsvRecords(text, delimiter) {
  const records = [];
  let cells = [], cell = "", quoted = false, line = 1, startLine = 1;
  let dirty = false; // 当前记录有没有真内容，尾部空行不算记录
  const endRecord = () => {
    cells.push(cell); cell = "";
    records.push({ row: startLine, cells }); cells = []; dirty = false;
  };
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"') {
        if (text[i + 1] === '"') { cell += '"'; i++; }
        else quoted = false;
      } else { cell += ch; if (ch === "\n") line++; }
      continue;
    }
    if (ch === '"' && cell === "") { quoted = true; dirty = true; }
    else if (ch === delimiter) { cells.push(cell); cell = ""; dirty = true; }
    else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      if (dirty || cells.length || cell !== "") endRecord();
      else records.push({ row: startLine, cells: [] }); // 空行也占行号，计数用
      line++; startLine = line;
    } else { cell += ch; dirty = true; }
  }
  if (quoted)
    throw new Error(`import-csv: unterminated quote in record starting at row ${startLine}`);
  if (dirty || cells.length || cell !== "") endRecord();
  return records;
}

const csvBool = (v) => {
  const s = String(v).trim().toLowerCase();
  if (["true", "yes", "y", "1", "是", "有"].includes(s)) return true;
  if (["false", "no", "n", "0", "否", "无", "none"].includes(s)) return false;
  if (s === "required") return true; // CVSS 式 userInteraction 列
  return undefined; // 认不出来就原样塞给 scoreVuln 报错，别猜
};
const CSV_SEVERITY = { critical: "critical", high: "high", medium: "medium",
  moderate: "medium", low: "low", none: "none", informational: "none",
  info: "none", highest: "critical", lowest: "none",
  p1: "critical", p2: "high", p3: "medium", p4: "low", p5: "none",
  "严重": "critical", "高": "high", "中": "medium", "低": "low" };
const csvSeverity = (v) => CSV_SEVERITY[String(v).trim().toLowerCase()];
const CSV_EXPLOIT = { theoretical: "theoretical", poc: "poc",
  "proof of concept": "poc", "proof-of-concept": "poc",
  functional: "functional", weaponized: "weaponized" };
// 日期只认 unambiguous 的：ISO、YYYY/MM/DD、Jira 默认的
// 23/Dec/26。03/04/2026 这种月日顺序猜不出来，宁可留空
// 加 warning，也不把 SLA 到期日算错一个月。
function csvDate(v) {
  const s = String(v).trim();
  let m = /^(\d{4})[-/](\d{1,2})[-/](\d{1,2})/.exec(s);
  if (m) {
    const day = `${m[1]}-${m[2].padStart(2, "0")}-${m[3].padStart(2, "0")}`;
    try { return parseIsoDate(day, "reportedAt").day; } catch { return null; }
  }
  m = /^(\d{1,2})\/([A-Za-z]{3})\/(\d{2,4})/.exec(s);
  if (m) {
    const mon = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6,
      jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 }[m[2].toLowerCase()];
    if (!mon) return null;
    const year = m[3].length === 2 ? 2000 + Number(m[3]) : Number(m[3]);
    const day = `${year}-${String(mon).padStart(2, "0")}-${m[1].padStart(2, "0")}`;
    try { return parseIsoDate(day, "reportedAt").day; } catch { return null; }
  }
  return null;
}

export function importCsv(rawInput = {}) {
  const input = asObject(rawInput);
  const text = typeof input.csv === "string" ? input.csv
    : typeof rawInput === "string" ? rawInput : null;
  if (text === null || !text.trim())
    throw new Error("import-csv: missing required field: csv (CSV text with a header row)");
  if (hasField(input, "asOf")) parseIsoDate(input.asOf, "asOf");
  const includeClosed = parseBool(input.includeClosed, "includeClosed") === true;
  let delimiter = input.delimiter;
  if (delimiter !== undefined && delimiter !== null && delimiter !== "") {
    delimiter = delimiter === "tab" ? "\t" : String(delimiter);
    if (![",", ";", "\t", "|"].includes(delimiter))
      throw new Error(`import-csv: invalid delimiter: ${echo(input.delimiter)} (use , ; tab or |)`);
  } else {
    const firstLine = text.replace(/^\uFEFF/, "").split(/\r?\n/)
      .find(l => l.trim()) || "";
    delimiter = sniffDelimiter(firstLine);
  }
  const records = parseCsvRecords(text.replace(/^\uFEFF/, ""), delimiter);
  const headIdx = records.findIndex(r => r.cells.some(c => c.trim()));
  if (headIdx < 0) throw new Error("import-csv: no header row found");
  const headers = records[headIdx].cells.map(h => h.trim());
  // 列 -> 字段。同一字段两列都认得时先到先得，输的那列进
  // ignoredColumns 明说，不静默覆盖。
  const norm = (h) => h.toLowerCase().replace(/[^a-z0-9\u4e00-\u9fff]+/g, "");
  const aliasOf = {};
  for (const [field, names] of Object.entries(CSV_ALIASES))
    for (const n of names) aliasOf[n] = field;
  const hasTitleCol = headers.some(h => aliasOf[norm(h)] === "title");
  const hasDescCol = headers.some(h => aliasOf[norm(h)] === "summary");
  // summary 列：有 title 列时它是正文；没 title 时它是
  // Jira 式标题（Description 才是正文）。只有 summary 一列
  // 也当标题，人手写的表都这么写。
  const summaryField = hasTitleCol ? "summary" : "title";
  const colField = headers.map((h) =>
    norm(h) === "summary" ? summaryField : aliasOf[norm(h)] || null);
  const taken = new Set(), mapping = {}, ignoredColumns = [];
  colField.forEach((field, i) => {
    if (!field || taken.has(field)) { if (headers[i]) ignoredColumns.push(headers[i]); colField[i] = null; }
    else { taken.add(field); mapping[headers[i]] = field; }
  });
  if (!taken.has("title"))
    throw new Error(`import-csv: no title column found (headers: ${headers.filter(Boolean).join(", ") || "none"}; ` +
      "expected a title/summary/name column)");

  const skipped = { closed: 0, empty: 0, malformed: 0, overLimit: 0 };
  const rowErrors = [], warnings = [], candidates = [];
  let totalRows = 0;
  for (const rec of records.slice(headIdx + 1)) {
    if (!rec.cells.some(c => c.trim())) { skipped.empty++; continue; }
    totalRows++;
    // 字段比表头多 = 多半有没加引号的逗号。整行报错跳过，
    // 带行号；少字段就补空（尾部空列被 Excel 吃掉很常见）。
    if (rec.cells.length > headers.length) {
      skipped.malformed++;
      rowErrors.push({ row: rec.row,
        error: `row ${rec.row}: ${rec.cells.length} fields for ${headers.length} columns (unquoted ${delimiter === "\t" ? "tab" : delimiter} in a cell?)` });
      continue;
    }
    const cell = {};
    colField.forEach((field, i) => {
      if (field) cell[field] = (rec.cells[i] ?? "").trim();
    });
    const status = cell.status || "";
    if (status && !includeClosed &&
        CSV_CLOSED.has(status.toLowerCase())) { skipped.closed++; continue; }
    if (!cell.title) {
      skipped.malformed++;
      rowErrors.push({ row: rec.row, error: `row ${rec.row}: empty title` });
      continue;
    }
    const report = { title: truncate(cell.title, MAX_TITLE) };
    if (cell.summary) report.summary = truncate(cell.summary, MAX_SUMMARY);
    if (cell.component) report.component = truncate(cell.component, MAX_COMPONENT);
    if (cell.componentType) report.componentType = cell.componentType;
    if (cell.id) report.id = cell.id;
    // impact 优先级：impact 列 > severity/risk 列 > priority
    // 列 > cvss 分数段。哪路来的在 note 里说，priority 其实
    // 不是 impact，只是 Jira 导出里唯一带严重度信息的列。
    if (cell.impact) report.impact = csvSeverity(cell.impact) || cell.impact.toLowerCase();
    else if (cell.severity) report.impact = csvSeverity(cell.severity) || cell.severity.toLowerCase();
    else if (cell.priority && csvSeverity(cell.priority)) report.impact = csvSeverity(cell.priority);
    else if (cell.cvssScore && Number.isFinite(Number(cell.cvssScore)))
      report.impact = impactFromSeverity(Math.min(10, Math.max(0, Number(cell.cvssScore))));
    if (cell.exploitability)
      report.exploitability = CSV_EXPLOIT[cell.exploitability.toLowerCase()] ||
        cell.exploitability.toLowerCase();
    for (const f of ["exported", "permissionGuard", "requiresUserInteraction",
        "privilegeEscalation", "persistent"])
      if (cell[f]) report[f] = csvBool(cell[f]) ?? cell[f];
    if (cell.flags) report.flags = cell.flags;
    if (cell.vector) report.vector = cell.vector;
    if (cell.affectedVersions) {
      // "13,14,15" 这种版本列表数个数，纯数字原样给
      const parts = cell.affectedVersions.split(/[,;/\s]+/).filter(Boolean);
      report.affectedVersions = parts.length > 1 && parts.every(p => /^[\d.]+$/.test(p))
        ? parts.length : cell.affectedVersions;
    }
    if (cell.reportedAt) {
      const day = csvDate(cell.reportedAt);
      if (day) report.reportedAt = day;
      else if (warnings.length < 20)
        warnings.push({ row: rec.row,
          warning: `row ${rec.row}: unrecognised date ${echo(cell.reportedAt)}, reportedAt left unset (use ISO or 23/Dec/26)` });
    }
    // 表格里标好的 CWE 跟 SARIF 扫描器标的一个口径：进
    // source.cwe，export-sarif 时优先当 rule，不跟 map-cwe
    // 猜的候选混。
    const cwes = cell.cwe
      ? [...new Set([...cell.cwe.matchAll(/(?:cwe[- ]?)?(\d{1,5})\b/gi)]
          .map(m => `CWE-${Number(m[1])}`))] : [];
    if (cwes.length) report.source = { cwe: cwes };
    candidates.push({ report, row: rec.row, status: status || null });
  }
  // 超 100 行跟 SARIF 一个口径：按分留前 100。打分失败的
  // 排最后，留下来了照样进 errors，不因为超限被吞。
  let kept = candidates;
  if (candidates.length > MAX_BATCH) {
    const rank = (c) => {
      try { return scoreVuln(c.report).score; } catch { return -1; }
    };
    kept = candidates.map(c => ({ ...c, rank: rank(c) }))
      .sort((a, b) => b.rank - a.rank || a.row - b.row)
      .slice(0, MAX_BATCH)
      .sort((a, b) => a.row - b.row);
    skipped.overLimit = candidates.length - MAX_BATCH;
  }
  const reports = kept.map(c => c.report);
  const sources = kept.map(c => ({ row: c.row,
    ...(c.report.id ? { id: c.report.id } : {}),
    ...(c.status ? { status: c.status } : {}) }));
  const batch = triageBatch({ reports,
    ...(hasField(input, "asOf") ? { asOf: input.asOf } : {}) });
  for (const q of batch.queue) q.source = sources[q.index];
  for (const e of batch.errors) e.source = sources[e.index];
  return { format: "csv", delimiter: delimiter === "\t" ? "tab" : delimiter,
    columns: headers.filter(Boolean), mapping, ignoredColumns,
    totalRows, imported: reports.length, skipped, rowErrors, warnings,
    reports, sources, ...batch,
    note: "impact from impact column, else severity/risk, else Jira priority, " +
      "else CVSS score band; closed/resolved/duplicate rows skipped unless " +
      "includeClosed; unmapped columns listed in ignoredColumns, never guessed; " +
      "source.row is the spreadsheet row (header is row 1)" };
}

// Jira 批量导入 CSV：队列 -> 一行一张单。列名用 Jira CSV
// importer 认的 Summary/Description/Issue Type/Priority/
// Labels/Component/s，Labels 多值用分号隔（importer 的多值
// 分隔符）。projectKey 给了才加 Project Key 列，不给就导入
// 时在界面上选项目。重复默认折叠成代表，跟 export-sarif
// 一个口径：同一个洞开三张单没人看。
const csvEscape = (v) => {
  let s = String(v ?? "");
  // 表格公式注入：标题是报告作者写的，=cmd|... 开头塞进
  // Excel/Jira 导入都可能被当公式。前面垫个单引号挡住。
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

export function exportJiraCsv(rawInput = {}) {
  const input = asObject(rawInput);
  if (input.reports === undefined || input.reports === null)
    throw new Error("export-jira-csv: missing required field: reports");
  if (hasField(input, "asOf")) parseIsoDate(input.asOf, "asOf");
  const uniqueOnly = parseBool(input.uniqueOnly, "uniqueOnly") !== false;
  let projectKey = null;
  if (hasField(input, "projectKey")) {
    projectKey = String(input.projectKey).trim();
    if (!/^[A-Z][A-Z0-9_]{1,9}$/.test(projectKey))
      throw new Error(`invalid projectKey: ${echo(input.projectKey)} (expected e.g. SEC, uppercase letters/digits)`);
  }
  const batch = triageBatch({ reports: input.reports,
    ...(hasField(input, "asOf") ? { asOf: input.asOf } : {}) });
  const clusterByRep = new Map(batch.clusters.map(c =>
    [c.representative, c.members]));
  const inCluster = new Set(batch.clusters.flatMap(c => c.members));
  const kept = batch.queue.filter(q =>
    !uniqueOnly || !inCluster.has(q.index) || clusterByRep.has(q.index));
  const head = [...(projectKey ? ["Project Key"] : []),
    "Summary", "Description", "Issue Type", "Priority", "Labels", "Component/s"];
  const rows = kept.map((q) => {
    const raw = asObject(input.reports[q.index]);
    const draft = generateJiraIssue(raw);
    const members = uniqueOnly ? clusterByRep.get(q.index) : null;
    const description = members && members.length > 1
      ? draft.description +
        `\n\nDuplicate reports collapsed into this issue: ${members.length - 1} ` +
        `(batch indexes ${members.filter(i => i !== q.index).join(", ")})`
      : draft.description;
    return [...(projectKey ? [projectKey] : []),
      draft.summary, description, draft.issuetype, draft.priority,
      draft.labels.join(";"),
      typeof raw.component === "string" ? truncate(raw.component.trim(), MAX_COMPONENT) : "",
    ].map(csvEscape).join(",");
  });
  const duplicatesCollapsed = batch.queue.length - kept.length;
  return { format: "jira-csv", exported: rows.length, uniqueOnly,
    duplicatesCollapsed, failed: batch.failed, dropped: batch.dropped,
    errors: batch.errors,
    csv: [head.join(","), ...rows].join("\n") + "\n",
    note: "Jira CSV importer columns (Summary/Description/Issue Type/Priority/" +
      "Labels/Component/s); labels semicolon-separated; duplicate clusters " +
      "collapse to the representative by default (uniqueOnly:false exports " +
      "every report); failed reports counted, not exported" };
}

// ---- 3.10: 分派 / 排期 / 周报 ----
// 队列排完之后 triage 的人还要干三件事：这单归谁、这周修得完
// 哪些、周报怎么写。以前全靠人肉。三个工具都吃同一批 reports，
// 都先聚类去重（重复报告不占名额、不分派两次），都确定性。

const KNOWN_CLASSES = ["installer-ota", "tee-security", "telecom",
  "wireless", "archive-extraction", "native", "permission",
  "content-provider", "broadcast-receiver", "activity-deeplink",
  "service", "app-logic"];

// 唯一洞队列：簇只留代表，其余成员挂在代表身上。
function uniqueQueue(batch) {
  const clusterByRep = new Map(batch.clusters.map(c =>
    [c.representative, c.members]));
  const inCluster = new Set(batch.clusters.flatMap(c => c.members));
  return batch.queue
    .filter(q => !inCluster.has(q.index) || clusterByRep.has(q.index))
    .map(q => ({ ...q,
      duplicateIndices: (clusterByRep.get(q.index) || [])
        .filter(i => i !== q.index) }));
}
function batchOf(input, tool) {
  if (input.reports === undefined || input.reports === null)
    throw new Error(`${tool}: missing required field: reports`);
  if (hasField(input, "asOf")) parseIsoDate(input.asOf, "asOf");
  return triageBatch({ reports: input.reports,
    ...(hasField(input, "asOf") ? { asOf: input.asOf } : {}) });
}
const queueItem = (q) => ({ index: q.index, title: q.title,
  score: q.score, severity: q.severity, componentClass: q.componentClass,
  ...(q.sla?.dueDate ? { slaDue: q.sla.dueDate } : {}),
  ...(q.sla?.status ? { slaStatus: q.sla.status } : {}),
  duplicateIndices: q.duplicateIndices });

// owners 长这样：{"installer-ota": "alice",
// "content-provider": ["bob", "carol"], "default": "dave"}
// 类名写错不静默吞：进 warnings，不然 alice 永远等不到单还
// 以为没活。池子里多个人时按当前负载分（单数 -> 分数和 ->
// 池内顺序），同输入永远同分派，不搞随机轮询。
export function routeOwners(rawInput = {}) {
  const input = asObject(rawInput);
  let owners = input.owners;
  if (typeof owners === "string") {
    try { owners = JSON.parse(owners); }
    catch { throw new Error("owners must be a JSON object mapping component class to owner name(s)"); }
  }
  if (!owners || typeof owners !== "object" || Array.isArray(owners))
    throw new Error("route-owners: missing required field: owners " +
      "(object mapping component class to owner name or list of names, \"default\" catches the rest)");
  const pools = new Map();
  const warnings = [];
  for (const [cls, raw] of Object.entries(owners)) {
    const names = (Array.isArray(raw) ? raw : [raw])
      .map(n => typeof n === "string" ? n.trim() : "")
      .filter(Boolean);
    if (!names.length)
      throw new Error(`owners.${echo(cls)}: expected an owner name or non-empty list of names`);
    if (cls !== "default" && !KNOWN_CLASSES.includes(cls))
      warnings.push(`owners key "${truncate(cls, 60)}" is not a known component class ` +
        `(${KNOWN_CLASSES.join("/")}/default); it will never match`);
    pools.set(cls, [...new Set(names)]);
  }
  const batch = batchOf(input, "route-owners");
  const load = {};
  for (const names of pools.values())
    for (const n of names)
      if (!Object.hasOwn(load, n))
        load[n] = { assigned: 0, critical: 0, high: 0, scoreSum: 0 };
  const assignments = [], unassigned = [];
  for (const q of uniqueQueue(batch)) {
    const pool = pools.get(q.componentClass) || pools.get("default");
    if (!pool) {
      unassigned.push({ ...queueItem(q),
        reason: `no owner for class ${q.componentClass} and no "default" owner` });
      continue;
    }
    const owner = [...pool].sort((a, b) =>
      load[a].assigned - load[b].assigned ||
      load[a].scoreSum - load[b].scoreSum ||
      pool.indexOf(a) - pool.indexOf(b))[0];
    load[owner].assigned++;
    load[owner].scoreSum += q.score;
    if (q.severity === "Critical") load[owner].critical++;
    if (q.severity === "High") load[owner].high++;
    assignments.push({ ...queueItem(q), owner,
      reason: pools.has(q.componentClass)
        ? `class ${q.componentClass} routes to ${pool.join("/")}` +
          (pool.length > 1 ? `, ${owner} least loaded` : "")
        : `no route for class ${q.componentClass}, fell to default owner` });
  }
  return { assigned: assignments.length, unassigned: unassigned.length,
    uniqueCount: batch.uniqueCount, count: batch.count,
    failed: batch.failed, dropped: batch.dropped, errors: batch.errors,
    assignments, unassignedList: unassigned, load, warnings,
    note: "duplicate clusters assign once, to the representative; " +
      "pool owners split by current load (count, then score sum), " +
      "deterministic, no randomness" };
}

// 这周就这么多人力，修哪些。effort 默认按严重度拍（Critical 5
// 点这种），调用方可以按档覆盖。排序：已逾期的先（越久越前），
// 再按分数。贪心装：装不下的先放一边，继续看后面小点的能不能
// 塞进剩余容量——不然一个 5 点的卡住，剩下 4 点全浪费。
// deferred 里逾期/临期的单独标出来，那是排不进去要爆的 SLA。
const DEFAULT_EFFORT = { Critical: 5, High: 3, Medium: 2, Low: 1, Informational: 1 };
export function planFixSprint(rawInput = {}) {
  const input = asObject(rawInput);
  if (!hasField(input, "capacity"))
    throw new Error("plan-fix-sprint: missing required field: capacity (effort points available)");
  const capacity = parseCount(input.capacity, "capacity");
  if (!(capacity > 0) || capacity > 10000)
    throw new Error(`invalid capacity: ${echo(input.capacity)} (expected a number in (0, 10000])`);
  const effort = { ...DEFAULT_EFFORT };
  if (hasField(input, "effortBySeverity")) {
    let raw = input.effortBySeverity;
    if (typeof raw === "string") {
      try { raw = JSON.parse(raw); }
      catch { throw new Error("effortBySeverity must be a JSON object like {\"Critical\": 8}"); }
    }
    if (!raw || typeof raw !== "object" || Array.isArray(raw))
      throw new Error("effortBySeverity must be an object like {\"Critical\": 8}");
    for (const [k, v] of Object.entries(raw)) {
      const sev = Object.keys(DEFAULT_EFFORT)
        .find(s => s.toLowerCase() === k.trim().toLowerCase());
      if (!sev)
        throw new Error(`effortBySeverity.${echo(k)}: unknown severity ` +
          `(expected ${Object.keys(DEFAULT_EFFORT).join("/")})`);
      const n = parseCount(v, `effortBySeverity.${k}`);
      if (n === undefined || n > 1000)
        throw new Error(`invalid effortBySeverity.${echo(k)}: ${echo(v)} (expected 0-1000)`);
      effort[sev] = n;
    }
  }
  const batch = batchOf(input, "plan-fix-sprint");
  const ordered = uniqueQueue(batch).sort((a, b) => {
    const ao = a.sla?.status === "overdue", bo = b.sla?.status === "overdue";
    if (ao !== bo) return ao ? -1 : 1;
    if (ao && bo && a.sla.daysRemaining !== b.sla.daysRemaining)
      return a.sla.daysRemaining - b.sla.daysRemaining;
    return b.score - a.score ||
      String(a.sla?.dueDate || "9999").localeCompare(String(b.sla?.dueDate || "9999")) ||
      a.index - b.index;
  });
  let remaining = capacity;
  const selected = [], deferred = [];
  for (const q of ordered) {
    const cost = effort[q.severity];
    if (cost <= remaining) {
      remaining -= cost;
      selected.push({ ...queueItem(q), effort: cost });
    } else {
      deferred.push({ ...queueItem(q), effort: cost,
        reason: `needs ${cost} effort, only ${remaining} left`,
        ...(q.sla?.status === "overdue" || q.sla?.status === "due-soon"
          ? { slaAtRisk: true } : {}) });
    }
  }
  return { capacity, usedEffort: capacity - remaining, remainingEffort: remaining,
    effortBySeverity: effort,
    selectedCount: selected.length, deferredCount: deferred.length,
    uniqueCount: batch.uniqueCount, count: batch.count,
    failed: batch.failed, dropped: batch.dropped, errors: batch.errors,
    selected, deferred,
    deferredScoreSum: deferred.reduce((a, q) => a + q.score, 0),
    slaAtRisk: deferred.filter(q => q.slaAtRisk).length,
    note: "greedy by overdue-first then score; an item that does not " +
      "fit is deferred and smaller items behind it can still fill the " +
      "remaining capacity. effort points are a planning guess, " +
      "override effortBySeverity with your own numbers" };
}

// 周报。贴 Confluence / Jira 评论 / 群里都行。数字全来自同一批
// triage 结果，不另算一套。没给 asOf 就不写日期——核心不读系统
// 时钟，报告里编个"今天"出来下周重跑就对不上了。
const mdEscape = (v) => String(v ?? "")
  .replace(/\s*\n\s*/g, " ").replace(/\|/g, "\\|");
export function exportReport(rawInput = {}) {
  const input = asObject(rawInput);
  const batch = batchOf(input, "export-report");
  const title = truncate(
    String(hasField(input, "title") ? input.title : "Vuln triage report")
      .replace(/\s*\n\s*/g, " ").trim(), 120) || "Vuln triage report";
  const unique = uniqueQueue(batch);
  const lines = [`# ${mdEscape(title)}`, ""];
  if (hasField(input, "asOf"))
    lines.push(`As of ${parseIsoDate(input.asOf, "asOf").day}.`, "");
  lines.push(
    `${batch.count} reports scored, ${batch.uniqueCount} unique ` +
    `(${batch.count - batch.uniqueCount} duplicate reports collapsed)` +
    (batch.failed ? `, ${batch.failed} failed to score` : "") +
    (batch.dropped ? `, ${batch.dropped} non-report entries dropped` : "") + ".",
    "");
  const sevOrder = ["Critical", "High", "Medium", "Low", "Informational"];
  lines.push("## Severity", "", "| Severity | Count |", "|---|---|");
  for (const s of sevOrder)
    if (batch.summary[s]) lines.push(`| ${s} | ${batch.summary[s]} |`);
  if (!batch.count) lines.push("| (none) | 0 |");
  lines.push("", "## SLA", "",
    `- overdue: ${batch.slaSummary.overdue}`,
    `- due soon (<= 7d): ${batch.slaSummary.dueSoon}`,
    `- on track: ${batch.slaSummary.onTrack}`,
    `- unknown (no reportedAt/asOf): ${batch.slaSummary.unknown}`, "");
  lines.push("## Queue (unique, top 20)", "",
    "| # | Score | Severity | CVSS 3.1 | SLA due | Status | Title |",
    "|---|---|---|---|---|---|---|");
  for (const q of unique.slice(0, 20))
    lines.push(`| ${q.index} | ${q.score} | ${q.severity} | ` +
      `${q.cvss.baseScore.toFixed(1)} | ${q.sla?.dueDate || "-"} | ` +
      `${q.sla?.status || "-"} | ${mdEscape(q.title)}` +
      (q.duplicateIndices.length
        ? ` (+${q.duplicateIndices.length} duplicate${q.duplicateIndices.length > 1 ? "s" : ""})`
        : "") + " |");
  if (unique.length > 20)
    lines.push("", `...and ${unique.length - 20} more unique reports not shown.`);
  if (batch.clusters.length) {
    lines.push("", "## Duplicate clusters", "");
    for (const c of batch.clusters)
      lines.push(`- representative #${c.representative}, ` +
        `${c.size} reports: ${c.members.map(i => "#" + i).join(", ")}`);
  }
  // 完整度短板：哪几个字段老是没人填，周报里点名，下次收报告
  // 就知道该催什么。只统计真缺的，不编。
  const missingFreq = {};
  for (const q of batch.queue)
    for (const f of q.completeness?.missing || [])
      missingFreq[f] = (missingFreq[f] || 0) + 1;
  const missingTop = Object.entries(missingFreq)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  if (missingTop.length) {
    lines.push("", "## Missing fields (scored on defaults)", "");
    for (const [f, n] of missingTop)
      lines.push(`- ${f}: missing in ${n}/${batch.count} reports`);
  }
  if (batch.errors.length) {
    lines.push("", "## Failed to score", "");
    for (const e of batch.errors)
      lines.push(`- #${e.index} ${mdEscape(e.title)}: ${mdEscape(e.error)}`);
  }
  lines.push("", "Scores are deterministic rules, same input same " +
    "report. CWE/CVSS detail per report: score-vuln / export-cvss.");
  return { format: "markdown", title, count: batch.count,
    uniqueCount: batch.uniqueCount, summary: batch.summary,
    slaSummary: batch.slaSummary, failed: batch.failed,
    dropped: batch.dropped, markdown: lines.join("\n") + "\n" };
}

// ---- 3.11: 风险接受登记 ----
// 队列里总有几单是"知道，先不修，业务方签了字"。以前这种单
// 跟真没人管的单长一个样，签字过期了也没人知道，SLA 还在那
// 假装逾期。这里把登记表摆出来对：哪单被接受了、谁批的、
// 啥时候到期。过期 = 不再覆盖，单子回队列，reminders 里
// 点名批的人。工具本身不批准任何事，登记是调用方给的，
// 它只负责对账和到期提醒。asOf 必传，核心不读时钟。
const normTitle = (t) => String(t || "").trim().toLowerCase()
  .replace(/\s+/g, " ");
export function exceptionRegister(rawInput = {}) {
  const input = asObject(rawInput);
  if (!hasField(input, "asOf"))
    throw new Error("exception-register: missing required field: asOf " +
      "(ISO date to judge expiry against; core never reads the clock)");
  const asOf = parseIsoDate(input.asOf, "asOf");
  let exceptions = input.exceptions;
  if (typeof exceptions === "string") {
    try { exceptions = JSON.parse(exceptions); }
    catch { throw new Error("exceptions must be a JSON array of risk-acceptance entries"); }
  }
  if (!Array.isArray(exceptions))
    throw new Error("exception-register: missing required field: exceptions " +
      "(array of {reportId|jiraKey|title, approvedBy, reason, expiresAt})");
  if (exceptions.length > MAX_BATCH)
    throw new Error(`exceptions has ${exceptions.length} entries, max is ${MAX_BATCH} per call`);
  const warnDays = hasField(input, "warnDays")
    ? parseCount(input.warnDays, "warnDays") : 30;
  if (!Number.isInteger(warnDays) || warnDays > 365)
    throw new Error(`invalid warnDays: ${echo(input.warnDays)} (expected integer 0-365)`);
  const batch = batchOf(input, "exception-register");
  const unique = uniqueQueue(batch);
  const rawReports = Array.isArray(input.reports) ? input.reports : [];
  const entries = [], errors = [], warnings = [];
  exceptions.forEach((raw, index) => {
    try {
      if (!raw || typeof raw !== "object" || Array.isArray(raw))
        throw new Error("entry must be an object");
      // id 是登记自己的编号，不拿来匹配报告，免得两边 id 撞了
      // 误认。匹配只认 reportId/jiraKey/issueKey，或者标题全等。
      const matchIds = ["reportId", "jiraKey", "issueKey"]
        .map(f => raw[f]).filter(v =>
          (typeof v === "string" && v.trim()) || typeof v === "number")
        .map(v => String(v).trim());
      const matchTitle = typeof raw.title === "string" && raw.title.trim()
        ? raw.title.trim() : null;
      if (!matchIds.length && !matchTitle)
        throw new Error("entry needs reportId, jiraKey, issueKey or title to match a report");
      const approvedBy = typeof raw.approvedBy === "string"
        ? raw.approvedBy.trim() : "";
      if (!approvedBy) throw new Error("entry needs approvedBy (who signed the acceptance)");
      const reason = typeof raw.reason === "string" ? raw.reason.trim() : "";
      if (!reason) throw new Error("entry needs reason (why this risk is accepted)");
      if (!hasField(raw, "expiresAt"))
        throw new Error("entry needs expiresAt (acceptance without expiry is just ignoring it)");
      const expires = parseIsoDate(raw.expiresAt, "expiresAt");
      let acceptedAt = null;
      if (hasField(raw, "acceptedAt")) {
        const acc = parseIsoDate(raw.acceptedAt, "acceptedAt");
        if (acc.time > expires.time)
          throw new Error("acceptedAt is after expiresAt");
        acceptedAt = acc.day;
      }
      const daysLeft = Math.round((expires.time - asOf.time) / 86400000);
      const status = daysLeft < 0 ? "expired"
        : daysLeft <= warnDays ? "expiring-soon" : "active";
      const matches = unique.filter(q => {
        const ids = reportIds(rawReports[q.index] || {});
        return matchIds.some(id => ids.has(id)) ||
          (matchTitle && normTitle(q.title) === normTitle(matchTitle));
      }).map(q => ({ index: q.index, title: q.title, score: q.score,
        severity: q.severity }));
      if (!matches.length)
        warnings.push(`exception #${index} (${matchTitle || matchIds.join("/")}) ` +
          "matches no report in this batch; stale register entry?");
      if (matches.length > 1)
        warnings.push(`exception #${index} matches ${matches.length} unique reports; ` +
          "title-only matching is ambiguous, add reportId/jiraKey");
      entries.push({ index,
        ...(raw.id !== undefined && raw.id !== null && raw.id !== ""
          ? { id: truncate(raw.id, 80) } : {}),
        ...(matchIds.length ? { reportId: matchIds[0] } : {}),
        ...(matchTitle ? { title: truncate(matchTitle, MAX_TITLE) } : {}),
        approvedBy: truncate(approvedBy, 120),
        reason: truncate(reason, 500),
        ...(acceptedAt ? { acceptedAt } : {}),
        expiresAt: expires.day, daysLeft, status, matches });
    } catch (e) {
      errors.push({ index, error: String(e?.message || e) });
    }
  });
  const rank = { expired: 0, "expiring-soon": 1, active: 2 };
  entries.sort((a, b) => rank[a.status] - rank[b.status] ||
    a.daysLeft - b.daysLeft || a.index - b.index);
  // 覆盖关系按唯一洞算：有未过期登记盖着 = 先不用催；
  // 只有过期登记 = 回队列（resurfaced），这是最容易漏的那批。
  const coveredBy = new Map(), expiredOnly = new Map();
  for (const e of entries)
    for (const m of e.matches) {
      const map = e.status === "expired" ? expiredOnly : coveredBy;
      if (!map.has(m.index)) map.set(m.index, []);
      map.get(m.index).push(e.index);
    }
  for (const [idx, list] of coveredBy)
    if (list.length > 1)
      warnings.push(`report #${idx} is covered by ${list.length} live exceptions ` +
        `(${list.map(i => "#" + i).join(", ")}); one register entry per report is cleaner`);
  const briefQ = (q) => ({ ...queueItem(q) });
  const covered = unique.filter(q => coveredBy.has(q.index)).map(briefQ);
  const resurfaced = unique
    .filter(q => !coveredBy.has(q.index) && expiredOnly.has(q.index))
    .map(q => ({ ...briefQ(q),
      expiredExceptions: expiredOnly.get(q.index) }));
  const uncovered = unique.filter(q => !coveredBy.has(q.index)).map(briefQ);
  const reminders = entries.filter(e => e.status !== "active")
    .map(e => ({ exceptionIndex: e.index, approvedBy: e.approvedBy,
      expiresAt: e.expiresAt, daysLeft: e.daysLeft, status: e.status,
      matches: e.matches.map(m => m.index),
      action: e.status === "expired"
        ? "acceptance expired: fix it, or renew with a new expiry; the report is back in the queue"
        : "acceptance expiring soon: fix it, or renew before expiry" }));
  const byApprover = {};
  for (const e of entries) {
    if (!Object.hasOwn(byApprover, e.approvedBy))
      byApprover[e.approvedBy] = { active: 0, expiringSoon: 0, expired: 0 };
    byApprover[e.approvedBy][e.status === "expiring-soon"
      ? "expiringSoon" : e.status]++;
  }
  return { asOf: asOf.day, warnDays,
    summary: { exceptions: entries.length, invalid: errors.length,
      active: entries.filter(e => e.status === "active").length,
      expiringSoon: entries.filter(e => e.status === "expiring-soon").length,
      expired: entries.filter(e => e.status === "expired").length,
      uniqueReports: batch.uniqueCount, covered: covered.length,
      resurfaced: resurfaced.length, uncovered: uncovered.length },
    entries, reminders, covered, resurfaced, uncovered,
    byApprover, warnings, errors,
    failed: batch.failed, dropped: batch.dropped,
    note: "the register is caller-supplied; this tool approves nothing. " +
      "expired acceptance does not cover a report, it goes back in the queue. " +
      "matching is reportId/jiraKey/issueKey or exact title, never fuzzy" };
}

// ---- 3.12: 多批趋势 + 老化 ----
// compare-batches 是两批对打。老板问的是"这一个多月到底在
// 变好还是变坏、哪几单老得不像话"，那得看一串快照。每批
// 带自己的 asOf（不读时钟），先各自聚类去重再数，重复报告
// 不许把趋势搅浑；相邻两批的 added/gone 直接复用 compare
// 的匹配口径，不另发明一套。老化桶按 reportedAt 到该批
// asOf 的天数算，没 reportedAt 就进 unknown，不猜。
const AGE_BUCKETS = ["0-7", "8-30", "31-90", "91-180", "181+", "unknown"];
function ageBucket(ageDays) {
  if (ageDays === null) return "unknown";
  return ageDays <= 7 ? "0-7" : ageDays <= 30 ? "8-30"
    : ageDays <= 90 ? "31-90" : ageDays <= 180 ? "91-180" : "181+";
}
export function trendReport(rawInput = {}) {
  const input = asObject(rawInput);
  let snapshots = input.snapshots;
  if (typeof snapshots === "string") {
    try { snapshots = JSON.parse(snapshots); }
    catch { throw new Error("snapshots must be a JSON array of {label, asOf, reports}"); }
  }
  if (!Array.isArray(snapshots))
    throw new Error("trend-report: missing required field: snapshots " +
      "(array of {label, asOf, reports}, oldest first)");
  if (snapshots.length < 2)
    throw new Error("trend-report: need at least 2 snapshots to call it a trend");
  if (snapshots.length > 12)
    throw new Error(`snapshots has ${snapshots.length} entries, max is 12 per call`);
  const threshold = input.threshold === undefined || input.threshold === null ||
    input.threshold === "" ? 0.4 : parseThreshold(input.threshold);
  const warnings = [];
  const series = [];
  const parsed = snapshots.map((raw, i) => {
    if (!raw || typeof raw !== "object" || Array.isArray(raw))
      throw new Error(`snapshots[${i}] must be an object {label, asOf, reports}`);
    if (!hasField(raw, "asOf"))
      throw new Error(`snapshots[${i}] missing asOf (each snapshot is judged at its own date; core never reads the clock)`);
    const asOf = parseIsoDate(raw.asOf, `snapshots[${i}].asOf`);
    if (!Array.isArray(raw.reports))
      throw new Error(`snapshots[${i}].reports must be an array`);
    const label = typeof raw.label === "string" && raw.label.trim()
      ? truncate(raw.label.trim(), 60) : `snapshot-${i + 1}`;
    return { label, asOf, reports: raw.reports };
  });
  const labels = parsed.map(s => s.label);
  if (new Set(labels).size !== labels.length)
    warnings.push("duplicate snapshot labels; steps are told apart by position, rename for a readable report");
  for (let i = 1; i < parsed.length; i++)
    if (parsed[i].asOf.time <= parsed[i - 1].asOf.time)
      warnings.push(`snapshot "${parsed[i].label}" asOf ${parsed[i].asOf.day} is not after ` +
        `"${parsed[i - 1].label}" ${parsed[i - 1].asOf.day}; series kept in caller order, ageing may look odd`);
  let latestOldest = [];
  for (const snap of parsed) {
    const batch = triageBatch({ reports: snap.reports, asOf: snap.asOf.day });
    const unique = uniqueQueue(batch);
    const severity = Object.fromEntries(SEVERITIES.map(s => [s, 0]));
    const sla = { overdue: 0, dueSoon: 0, onTrack: 0, unknown: 0 };
    const aging = Object.fromEntries(AGE_BUCKETS.map(b => [b, 0]));
    let futureDated = 0, staleOver90 = 0, critHighOver30 = 0;
    const aged = [];
    for (const q of unique) {
      severity[q.severity]++;
      if (!q.sla?.status) sla.unknown++;
      else if (q.sla.status === "overdue") sla.overdue++;
      else if (q.sla.status === "due-soon") sla.dueSoon++;
      else sla.onTrack++;
      const raw = snap.reports[q.index] || {};
      let ageDays = null;
      if (hasField(raw, "reportedAt")) {
        try {
          ageDays = Math.floor((snap.asOf.time -
            parseIsoDate(raw.reportedAt, "reportedAt").time) / 86400000);
        } catch { ageDays = null; } // 坏日期打分那步已经报错进 errors 了
      }
      if (ageDays !== null && ageDays < 0) { futureDated++; ageDays = null; }
      aging[ageBucket(ageDays)]++;
      if (ageDays !== null && ageDays > 90) staleOver90++;
      if (ageDays !== null && ageDays > 30 &&
          (q.severity === "Critical" || q.severity === "High"))
        critHighOver30++;
      if (ageDays !== null)
        aged.push({ index: q.index, title: q.title, score: q.score,
          severity: q.severity, ageDays,
          reportedAt: parseIsoDate(raw.reportedAt, "reportedAt").day,
          ...(q.sla?.status ? { slaStatus: q.sla.status } : {}) });
    }
    if (futureDated)
      warnings.push(`snapshot "${snap.label}": ${futureDated} report(s) reported after its asOf, counted as unknown age`);
    const avgScore = unique.length
      ? Math.round(unique.reduce((a, q) => a + q.score, 0) / unique.length * 10) / 10
      : null;
    series.push({ label: snap.label, asOf: snap.asOf.day,
      count: batch.count, uniqueCount: unique.length,
      duplicatesCollapsed: batch.count - unique.length,
      failed: batch.failed, dropped: batch.dropped,
      severity, sla, aging, staleOver90, critHighOver30,
      avgScore, maxScore: unique.length
        ? Math.max(...unique.map(q => q.score)) : null });
    latestOldest = aged.sort((a, b) => b.ageDays - a.ageDays ||
      b.score - a.score || a.index - b.index).slice(0, 10);
  }
  const stepOf = (a, b) => {
    const cmp = compareBatches({ before: parsed[a].reports,
      after: parsed[b].reports, asOfBefore: parsed[a].asOf.day,
      asOfAfter: parsed[b].asOf.day, threshold });
    return { from: parsed[a].label, to: parsed[b].label,
      added: cmp.net.added, gone: cmp.net.gone,
      changed: cmp.net.changed, unchanged: cmp.net.unchanged,
      uniqueDelta: cmp.net.uniqueDelta,
      overdueDelta: series[b].sla.overdue - series[a].sla.overdue };
  };
  const steps = [];
  for (let i = 1; i < parsed.length; i++) steps.push(stepOf(i - 1, i));
  const first = series[0], last = series[series.length - 1];
  const overall = { ...stepOf(0, parsed.length - 1),
    severityDelta: Object.fromEntries(SEVERITIES.map(s =>
      [s, last.severity[s] - first.severity[s]])),
    avgScoreDelta: first.avgScore === null || last.avgScore === null
      ? null : Math.round((last.avgScore - first.avgScore) * 10) / 10,
    staleOver90Delta: last.staleOver90 - first.staleOver90,
    oldestBucketDelta: last.aging["181+"] - first.aging["181+"] };
  // 方向判定就四个信号，写死在明面上：唯一数、逾期数、平均分、
  // 181+ 老化桶。涨算变坏、跌算变好，平的不算。不是什么模型，
  // 就是把老板盯的那几个数摆一起数票。
  const signals = [
    ["uniqueCount", overall.uniqueDelta],
    ["overdue", overall.overdueDelta],
    ["avgScore", overall.avgScoreDelta],
    ["aging181Plus", overall.oldestBucketDelta],
  ].filter(([, d]) => d !== null && d !== 0)
    .map(([name, d]) => ({ name, delta: d,
      direction: d > 0 ? "worsening" : "improving" }));
  const worsening = signals.filter(s => s.direction === "worsening").length;
  const improving = signals.filter(s => s.direction === "improving").length;
  const direction = worsening > improving ? "worsening"
    : improving > worsening ? "improving"
    : worsening ? "mixed" : "flat";
  return { threshold, snapshots: series.length, series, steps, overall,
    direction, signals, oldest: latestOldest, warnings,
    note: "counts are unique bugs after duplicate clustering, per snapshot; " +
      "gone = not in the later snapshot, not proof of a fix. direction is " +
      "four named signals voting (unique/overdue/avgScore/181+ bucket), " +
      "not a forecast" };
}

// ---- 3.13: 报告质量 ----
// 一半 triage 时间花在追问上：哪个组件、能不能复现、影响
// 多大。score-vuln 的 completeness 只数关键字段缺没缺，这里
// 把整份报告能打多少分摆明：标题具体不具体、摘要够不够长、
// 有没有复现/证据信号、字段齐不齐、枚举值写没写错。低于
// 线的直接生成打回话术，缺啥问啥，复制就能发。说清楚：
// 这分量的是"写得够不够 triage"，不是"洞真不真"，短报告
// 照样可能是 Critical，不许拿它自动关单。
const VAGUE_TITLES = new Set(["bug", "issue", "vuln", "vulnerability",
  "security issue", "security bug", "problem", "漏洞", "安全漏洞",
  "有个漏洞", "问题", "test", "asdf"]);
const REPRO_SIGNAL = /poc|proof.of.concept|repro|steps to|复现|重现|步骤|adb |logcat|screenshot|截图|录屏|视频|attachment|附件|payload|request:|response:/i;
export function triageQuality(rawInput = {}) {
  const input = asObject(rawInput);
  if (input.reports === undefined || input.reports === null)
    throw new Error("triage-quality: missing required field: reports");
  const minReadyScore = hasField(input, "minReadyScore")
    ? parseCount(input.minReadyScore, "minReadyScore") : 70;
  if (minReadyScore > 100)
    throw new Error(`invalid minReadyScore: ${echo(input.minReadyScore)} (expected 0-100)`);
  const { items, dropped } = cleanReports(input.reports);
  const results = items.map(({ report: raw, index }) => {
    const issues = [];
    const ask = (field, problem, question) =>
      issues.push({ field, problem, ask: question });
    let report;
    try { report = expandFlags(raw); }
    catch (e) {
      report = { ...raw };
      ask("flags", String(e?.message || e),
        "fix the flags value (exported,guarded,no-ui,ui,privesc,persistent)");
    }
    const checks = {};
    const title = typeof report.title === "string" ? report.title.trim() : "";
    if (!title) {
      checks.title = 0;
      ask("title", "no title", "a title naming the component and the effect, e.g. \"exported ContactsProvider leaks contacts\"");
    } else if (VAGUE_TITLES.has(title.toLowerCase()) || title.length < 12) {
      checks.title = 5;
      ask("title", "title too vague to triage from",
        "a more specific title: which component, what can an attacker do");
    } else checks.title = 15;
    const summary = typeof report.summary === "string"
      ? report.summary.trim() : "";
    if (summary.length >= 80) checks.summary = 20;
    else if (summary.length >= 30) {
      checks.summary = 12;
      ask("summary", "summary is thin",
        "a few more lines: preconditions, what you observed, what you expected");
    } else if (summary.length) {
      checks.summary = 5;
      ask("summary", "summary too short to judge impact",
        "what happens, who can trigger it, and what they get out of it");
    } else {
      checks.summary = 0;
      ask("summary", "no summary",
        "what happens, who can trigger it, and what they get out of it");
    }
    if (REPRO_SIGNAL.test(`${title} ${summary}`)) checks.repro = 10;
    else {
      checks.repro = 0;
      ask("repro", "no reproduction steps or evidence mentioned",
        "reproduction steps, a PoC, or evidence (logcat, screenshot, recording)");
    }
    if (typeof report.component === "string" && report.component.trim())
      checks.component = 15;
    else if (typeof report.componentType === "string" &&
        report.componentType.trim()) {
      checks.component = 7;
      ask("component", "component type given but not the component",
        "the exact component name (package + class) if you have it");
    } else {
      checks.component = 0;
      ask("component", "no component named",
        "which component is affected (package + class, or the screen/flow)");
    }
    const enumCheck = (field, table, points, question) => {
      if (!hasField(report, field)) {
        checks[field] = 0;
        ask(field, `${field} not stated`, question);
        return;
      }
      try {
        enumValue(table, report[field], null, field);
        checks[field] = points;
      } catch {
        checks[field] = 0;
        ask(field, `invalid ${field}: ${echo(report[field])}`,
          `${field} as one of ${Object.keys(table).join("/")}`);
      }
    };
    enumCheck("impact", IMPACT, 10,
      "impact if exploited (none/low/medium/high/critical) and what data or action it exposes");
    enumCheck("exploitability", EXPLOITABILITY, 10,
      "exploitability (theoretical/poc/functional/weaponized): do you have a working PoC");
    // 可达性四件套：exported/守卫/UI/提权，打分和 CVSS 都靠它，
    // 缺一个就有一处在吃默认值。布尔写错（"yes" 这种）也点名。
    const reachFields = ["exported", "permissionGuard",
      "requiresUserInteraction", "privilegeEscalation"];
    let reachGiven = 0;
    for (const f of reachFields) {
      if (!hasField(report, f)) continue;
      try { parseBool(report[f], f); reachGiven++; }
      catch {
        ask(f, `invalid ${f}: ${echo(JSON.stringify(report[f]))}`,
          `${f} as true or false`);
      }
    }
    checks.reachability = reachGiven * 2.5;
    if (reachGiven < reachFields.length)
      ask("reachability",
        `only ${reachGiven}/4 reachability fields stated`,
        "is the component exported, permission-guarded, does it need user interaction, does it escalate privilege");
    if (hasField(report, "reportedAt")) {
      try { parseIsoDate(report.reportedAt, "reportedAt"); checks.reportedAt = 5; }
      catch {
        checks.reportedAt = 0;
        ask("reportedAt", `invalid reportedAt: ${echo(report.reportedAt)}`,
          "the report date as an ISO date, e.g. 2026-12-23");
      }
    } else {
      checks.reportedAt = 0;
      ask("reportedAt", "no reportedAt, SLA clock cannot start",
        "when this was first reported (ISO date)");
    }
    if (hasField(report, "affectedVersions")) {
      try { parseCount(report.affectedVersions, "affectedVersions");
        checks.affectedVersions = 5; }
      catch {
        checks.affectedVersions = 0;
        ask("affectedVersions",
          `invalid affectedVersions: ${echo(report.affectedVersions)}`,
          "how many versions are affected, as a number");
      }
    } else {
      checks.affectedVersions = 0;
      ask("affectedVersions", "affected version range not stated",
        "which versions you tested / believe are affected");
    }
    const qualityScore = Math.round(
      Object.values(checks).reduce((a, b) => a + b, 0));
    const grade = qualityScore >= 85 ? "A" : qualityScore >= 70 ? "B"
      : qualityScore >= 45 ? "C" : "D";
    const verdict = qualityScore >= minReadyScore ? "ready"
      : qualityScore >= 45 ? "needs-info" : "not-ready";
    const shownTitle = truncate(title, MAX_TITLE) || "(untitled)";
    return { index, title: shownTitle, qualityScore, grade, verdict,
      checks, missing: [...new Set(issues.map(i => i.field))], issues,
      bounceBack: verdict === "ready" ? null :
        `thanks for the report. before we can triage "${shownTitle}" ` +
        `properly, can you add:\n` +
        issues.map(i => `- ${i.ask}`).join("\n") };
  });
  results.sort((a, b) => a.qualityScore - b.qualityScore ||
    a.index - b.index);
  const missingTally = {};
  for (const r of results)
    for (const f of r.missing)
      missingTally[f] = (missingTally[f] || 0) + 1;
  return { minReadyScore, count: results.length, dropped,
    avgQuality: results.length
      ? Math.round(results.reduce((a, r) => a + r.qualityScore, 0) /
          results.length * 10) / 10 : null,
    ready: results.filter(r => r.verdict === "ready").length,
    needsInfo: results.filter(r => r.verdict === "needs-info").length,
    notReady: results.filter(r => r.verdict === "not-ready").length,
    missingTally: Object.entries(missingTally)
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .map(([field, n]) => ({ field, count: n })),
    results,
    note: "quality measures whether a report can be triaged as written " +
      "(specific title, summary, repro/evidence, component, valid fields), " +
      "not whether the bug is real. a short report can still be Critical; " +
      "do not auto-close on this score" };
}

// ---- 3.14: SLA 到期预报 ----
// 队列只说现在逾期几单，老板问的是"这个月还会爆几单"。
// 这里按唯一洞算：已逾期、7 天内、horizon 内、horizon 外、
// 没 reportedAt 算不出来的 unknown。unknown 不许当安全，
// 它只是没日期。预报假设啥都不修，写明了，别拿它当承诺。
export function slaForecast(rawInput = {}) {
  const input = asObject(rawInput);
  if (!hasField(input, "asOf"))
    throw new Error("sla-forecast: missing required field: asOf " +
      "(ISO date to forecast from; core never reads the clock)");
  const asOf = parseIsoDate(input.asOf, "asOf");
  const horizonDays = hasField(input, "horizonDays")
    ? parseCount(input.horizonDays, "horizonDays") : 30;
  if (!Number.isInteger(horizonDays) || horizonDays > 365)
    throw new Error(`invalid horizonDays: ${echo(input.horizonDays)} (expected integer 0-365)`);
  const batch = batchOf(input, "sla-forecast");
  const unique = uniqueQueue(batch);
  const items = unique.map(q => {
    const base = { index: q.index, title: q.title, score: q.score,
      severity: q.severity, componentClass: q.componentClass,
      duplicateIndices: q.duplicateIndices };
    if (!q.sla?.dueDate || q.sla.daysRemaining === undefined)
      return { ...base, dueDate: null, daysLeft: null, bucket: "unknown" };
    const daysLeft = q.sla.daysRemaining;
    const bucket = daysLeft < 0 ? "overdue"
      : daysLeft <= 7 ? "due-within-7"
      : daysLeft <= horizonDays ? "due-within-horizon"
      : "beyond-horizon";
    return { ...base, dueDate: q.sla.dueDate, daysLeft, bucket };
  });
  // 最先到期的排前面，同天分高的先；没日期的垫底但不消失
  items.sort((a, b) =>
    (a.daysLeft === null) - (b.daysLeft === null) ||
    (a.daysLeft ?? 0) - (b.daysLeft ?? 0) ||
    b.score - a.score || a.index - b.index);
  const count = (bucket) => items.filter(x => x.bucket === bucket).length;
  const breaching = items.filter(x =>
    x.daysLeft !== null && x.daysLeft <= horizonDays);
  const bySeverityBreaching = Object.fromEntries(
    SEVERITIES.map(s => [s, breaching.filter(x => x.severity === s).length]));
  const upcoming = items.filter(x => x.daysLeft !== null && x.daysLeft >= 0);
  const warnings = [];
  if (count("unknown"))
    warnings.push(`${count("unknown")} unique report(s) have no reportedAt, ` +
      "so no due date; unknown is not the same as safe");
  return { asOf: asOf.day, horizonDays,
    horizonDate: new Date(asOf.time + horizonDays * 86400000)
      .toISOString().slice(0, 10),
    summary: { uniqueReports: unique.length,
      overdue: count("overdue"), dueWithin7: count("due-within-7"),
      dueWithinHorizon: count("due-within-horizon"),
      beyondHorizon: count("beyond-horizon"), unknown: count("unknown"),
      breachingWithinHorizon: breaching.length,
      // 到 horizon 那天真正算逾期的是 dueDate 在那天之前的，
      // 正好那天到期的还不算逾期，别多算一单
      overdueAtHorizon: items.filter(x =>
        x.daysLeft !== null && x.daysLeft < horizonDays).length },
    bySeverityBreaching,
    nextDue: upcoming.length
      ? { index: upcoming[0].index, title: upcoming[0].title,
          dueDate: upcoming[0].dueDate, daysLeft: upcoming[0].daysLeft }
      : null,
    items, warnings,
    failed: batch.failed, dropped: batch.dropped,
    note: "forecast assumes nothing gets fixed or closed before the " +
      "horizon date. duplicates are collapsed to unique reports; " +
      "reports without reportedAt land in unknown, not in safe" };
}

// ---- 3.15: 组件风险榜 ----
// 队列是按单排的。修的时候问的是另一个问题：哪个组件
// 身上洞最多、最狠，先重构哪个。这里按组件名原样分组
// （写两种拼法就是两行，不替你合并），唯一洞计数，
// 重复报告折进代表那行。排名先看最高分，再看逾期数、
// 洞数、平均分，规则摆明面上。没给 asOf 就不判逾期，
// overdue 给 null 不给 0，0 会被看成"没逾期"。
export function componentRisk(rawInput = {}) {
  const input = asObject(rawInput);
  const topN = hasField(input, "topN")
    ? parseCount(input.topN, "topN") : 10;
  if (!Number.isInteger(topN) || topN < 1 || topN > 50)
    throw new Error(`invalid topN: ${echo(input.topN)} (expected integer 1-50)`);
  const judged = hasField(input, "asOf");
  const batch = batchOf(input, "component-risk");
  const unique = uniqueQueue(batch);
  const rawReports = Array.isArray(input.reports) ? input.reports : [];
  const groups = new Map();
  const classGroups = new Map();
  const blank = () => Object.fromEntries(SEVERITIES.map(s => [s, 0]));
  for (const q of unique) {
    const raw = rawReports[q.index] || {};
    const component = typeof raw.component === "string" && raw.component.trim()
      ? truncate(raw.component.trim(), MAX_COMPONENT) : "(no component)";
    if (!groups.has(component))
      groups.set(component, { component, classes: new Set(),
        uniqueCount: 0, reports: 0, severity: blank(),
        overdue: judged ? 0 : null, dueSoon: judged ? 0 : null,
        maxScore: 0, scoreSum: 0, top: null, oldestReportedAt: null,
        indices: [] });
    const g = groups.get(component);
    g.classes.add(q.componentClass);
    g.uniqueCount++;
    g.reports += 1 + q.duplicateIndices.length;
    g.severity[q.severity]++;
    if (judged && q.sla?.status === "overdue") g.overdue++;
    if (judged && q.sla?.status === "due-soon") g.dueSoon++;
    g.maxScore = Math.max(g.maxScore, q.score);
    g.scoreSum += q.score;
    if (!g.top || q.score > g.top.score)
      g.top = { index: q.index, title: q.title, score: q.score,
        severity: q.severity };
    if (hasField(raw, "reportedAt")) {
      try {
        const day = parseIsoDate(raw.reportedAt, "reportedAt").day;
        if (!g.oldestReportedAt || day < g.oldestReportedAt)
          g.oldestReportedAt = day;
      } catch { /* 坏日期打分那步已经进 errors 了 */ }
    }
    g.indices.push(q.index);
    if (!classGroups.has(q.componentClass))
      classGroups.set(q.componentClass, { componentClass: q.componentClass,
        uniqueCount: 0, severity: blank(), maxScore: 0,
        overdue: judged ? 0 : null });
    const c = classGroups.get(q.componentClass);
    c.uniqueCount++;
    c.severity[q.severity]++;
    c.maxScore = Math.max(c.maxScore, q.score);
    if (judged && q.sla?.status === "overdue") c.overdue++;
  }
  const rank = (a, b) => b.maxScore - a.maxScore ||
    (b.overdue ?? 0) - (a.overdue ?? 0) ||
    b.uniqueCount - a.uniqueCount;
  const components = [...groups.values()].map(g => ({
    component: g.component, classes: [...g.classes].sort(),
    uniqueCount: g.uniqueCount, reports: g.reports,
    severity: g.severity, overdue: g.overdue, dueSoon: g.dueSoon,
    maxScore: g.maxScore,
    avgScore: Math.round(g.scoreSum / g.uniqueCount * 10) / 10,
    top: g.top, oldestReportedAt: g.oldestReportedAt,
    indices: g.indices.sort((a, b) => a - b),
  })).sort((a, b) => rank(a, b) || b.avgScore - a.avgScore ||
    a.component.localeCompare(b.component));
  const byClass = [...classGroups.values()]
    .sort((a, b) => rank(a, b) ||
      a.componentClass.localeCompare(b.componentClass));
  const unknown = groups.get("(no component)")?.uniqueCount || 0;
  const warnings = [];
  if (unknown)
    warnings.push(`${unknown} unique report(s) name no component; ` +
      "they sit in the (no component) row, not spread over real ones");
  if (!judged)
    warnings.push("no asOf given, so overdue/dueSoon are null (not judged), not zero");
  return { ...(judged ? { asOf: parseIsoDate(input.asOf, "asOf").day } : {}),
    topN,
    summary: { uniqueReports: unique.length,
      components: components.length,
      shown: Math.min(topN, components.length),
      unknownComponent: unknown,
      overdue: judged
        ? components.reduce((a, g) => a + g.overdue, 0) : null },
    components: components.slice(0, topN), byClass, warnings,
    failed: batch.failed, dropped: batch.dropped,
    note: "grouped by the component string exactly as written; " +
      "two spellings of one component are two rows. duplicates " +
      "collapse into their representative's component. ranked by " +
      "max score, then overdue, unique count, average score" };
}

// ---- 3.16: 暴露面汇总 ----
// 分数把可达性揉进一个数里，汇总时反而看不见形状：
// 到底几单是导出没守卫、几单不用用户点、几单能提权、
// 几单三样全占（开着门还不用敲）。这里按唯一洞数这些
// 组合，字段没写的进 unknown，不许当 false 充安全。
// exposurePoints 就是把写明的因素数一遍：无守卫导出 3、
// 守卫不明 1、不用交互 2、提权 2、持久化 1，摆明面上。
export function exposureSummary(rawInput = {}) {
  const input = asObject(rawInput);
  const judged = hasField(input, "asOf");
  const batch = batchOf(input, "exposure-summary");
  const unique = uniqueQueue(batch);
  const rawReports = Array.isArray(input.reports) ? input.reports : [];
  const FIELDS = ["exported", "permissionGuard",
    "requiresUserInteraction", "privilegeEscalation", "persistent"];
  const fields = Object.fromEntries(FIELDS.map(f =>
    [f, { true: 0, false: 0, unknown: 0 }]));
  const rows = unique.map(q => {
    let raw = rawReports[q.index] || {};
    try { raw = expandFlags(raw); } catch { /* 打分失败的进不了 unique */ }
    const v = {};
    for (const f of FIELDS) {
      try { v[f] = parseBool(raw[f], f); }
      catch { v[f] = undefined; }
      fields[f][v[f] === undefined ? "unknown" : String(v[f])]++;
    }
    const unguarded = v.exported === true && v.permissionGuard === false;
    const guardUnknown = v.exported === true &&
      v.permissionGuard === undefined;
    const noUi = v.requiresUserInteraction === false;
    const factors = [];
    let points = 0;
    if (unguarded) { points += 3; factors.push("exported, no permission guard"); }
    else if (guardUnknown) { points += 1; factors.push("exported, guard not stated"); }
    if (noUi) { points += 2; factors.push("no user interaction"); }
    if (v.privilegeEscalation) { points += 2; factors.push("privilege escalation"); }
    if (v.persistent) { points += 1; factors.push("persistent effect"); }
    return { index: q.index, title: q.title, score: q.score,
      severity: q.severity, componentClass: q.componentClass,
      duplicateIndices: q.duplicateIndices,
      ...(q.sla?.status ? { slaStatus: q.sla.status } : {}),
      values: Object.fromEntries(FIELDS.map(f =>
        [f, v[f] === undefined ? null : v[f]])),
      unguardedExport: unguarded, guardUnknown, noUi,
      openDoor: unguarded && noUi && v.privilegeEscalation === true,
      exposurePoints: points, factors,
      unknownFields: FIELDS.filter(f => v[f] === undefined) };
  });
  const combo = (id, label, pred) => {
    const hit = rows.filter(pred);
    return { id, label, count: hit.length,
      indices: hit.map(r => r.index) };
  };
  const combos = [
    combo("unguarded-export", "exported without permission guard",
      r => r.unguardedExport),
    combo("unguarded-no-ui", "unguarded export, no user interaction",
      r => r.unguardedExport && r.noUi),
    combo("unguarded-privesc", "unguarded export with privilege escalation",
      r => r.unguardedExport && r.values.privilegeEscalation === true),
    combo("open-door", "unguarded + no interaction + privilege escalation",
      r => r.openDoor),
    combo("no-user-interaction", "no user interaction needed", r => r.noUi),
    combo("privilege-escalation", "privilege escalation",
      r => r.values.privilegeEscalation === true),
    combo("persistent", "persistent effect",
      r => r.values.persistent === true),
    combo("exported-guard-unknown", "exported, guard not stated",
      r => r.guardUnknown),
  ];
  const classMap = new Map();
  for (const r of rows) {
    if (!classMap.has(r.componentClass))
      classMap.set(r.componentClass, { componentClass: r.componentClass,
        uniqueCount: 0, unguardedExport: 0, openDoor: 0, maxScore: 0 });
    const c = classMap.get(r.componentClass);
    c.uniqueCount++;
    if (r.unguardedExport) c.unguardedExport++;
    if (r.openDoor) c.openDoor++;
    c.maxScore = Math.max(c.maxScore, r.score);
  }
  const byClass = [...classMap.values()].sort((a, b) =>
    b.openDoor - a.openDoor || b.unguardedExport - a.unguardedExport ||
    b.maxScore - a.maxScore ||
    a.componentClass.localeCompare(b.componentClass));
  const riskiest = [...rows]
    .sort((a, b) => b.exposurePoints - a.exposurePoints ||
      b.score - a.score || a.index - b.index)
    .slice(0, 10)
    .map(({ values, unguardedExport, guardUnknown, noUi, ...rest }) => rest);
  const warnings = [];
  if (fields.exported.unknown)
    warnings.push(`${fields.exported.unknown} unique report(s) do not say ` +
      "whether the component is exported; unknown is not not-exported");
  const guardUnknown = combos.at(-1).count;
  if (guardUnknown)
    warnings.push(`${guardUnknown} exported report(s) do not state the ` +
      "permission guard; counted apart from unguarded, not as safe");
  return { ...(judged ? { asOf: parseIsoDate(input.asOf, "asOf").day } : {}),
    summary: { uniqueReports: rows.length,
      unguardedExport: combos[0].count, openDoor: combos[3].count,
      openDoorOverdue: judged
        ? rows.filter(r => r.openDoor && r.slaStatus === "overdue").length
        : null,
      exportedUnknown: fields.exported.unknown },
    fields, combos, byClass, riskiest, warnings,
    failed: batch.failed, dropped: batch.dropped,
    note: "counts unique reports by reachability fields as stated " +
      "(flags count); a field nobody wrote is unknown, never " +
      "counted as false or safe. exposurePoints: unguarded " +
      "export 3, guard unstated 1, no interaction 2, privilege " +
      "escalation 2, persistent 1" };
}

// ---- 3.18: 通知 payload ----
// 队列排完、分派完，还得有人知道。以前周报贴群里，
// alice 那单淹在一堆表格里。这里按负责人生成能直接
// 发的 payload：slack 的 Block Kit，或者纯文本贴飞书/
// 钉钉/邮件都行。只生成，不发送——发给谁、啥时候发，
// 调用方的事，工具不替人按下发送键。标题是报告作者
// 写的，slack mrkdwn 里 < > & 先转义，免得标题里塞
// <!channel> 把全频道叫醒。没给 owners 就全进
// unassigned 一条，不编负责人。低于 minSeverity 的
// 不进通知（默认 High），但计数明说滤掉了几单。
const SEV_RANK = { Critical: 4, High: 3, Medium: 2, Low: 1, Informational: 0 };
const slackEscape = (s) => String(s ?? "")
  .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
export function notificationPayloads(rawInput = {}) {
  const input = asObject(rawInput);
  const channel = hasField(input, "channel")
    ? String(input.channel).trim().toLowerCase() : "slack";
  if (!["slack", "generic"].includes(channel))
    throw new Error(`invalid channel: ${echo(input.channel)} (use slack or generic)`);
  let minSeverity = "High";
  if (hasField(input, "minSeverity")) {
    minSeverity = Object.keys(SEV_RANK).find(s =>
      s.toLowerCase() === String(input.minSeverity).trim().toLowerCase());
    if (!minSeverity)
      throw new Error(`invalid minSeverity: ${echo(input.minSeverity)} ` +
        `(expected ${Object.keys(SEV_RANK).join("/")})`);
  }
  let maxPerOwner = 5;
  if (hasField(input, "maxPerOwner")) {
    maxPerOwner = parseCount(input.maxPerOwner, "maxPerOwner");
    if (!Number.isInteger(maxPerOwner) || maxPerOwner < 1 || maxPerOwner > 20)
      throw new Error(`invalid maxPerOwner: ${echo(input.maxPerOwner)} (expected 1-20)`);
  }
  // 分派复用 routeOwners，口径跟 route-owners 工具一致；
  // 没 owners 就走 batch 唯一队列，owner 全是 unassigned。
  let items, failed, dropped, errors, warnings = [];
  if (input.owners !== undefined && input.owners !== null) {
    const routed = routeOwners(input);
    items = [...routed.assignments,
      ...routed.unassignedList.map(q => ({ ...q, owner: "unassigned" }))];
    ({ failed, dropped, errors, warnings } = routed);
  } else {
    const batch = batchOf(input, "notification-payloads");
    items = uniqueQueue(batch).map(q => ({ ...queueItem(q), owner: "unassigned" }));
    ({ failed, dropped, errors } = batch);
  }
  items.sort((a, b) => b.score - a.score || a.index - b.index);
  const kept = items.filter(q => SEV_RANK[q.severity] >= SEV_RANK[minSeverity]);
  const filteredOut = items.length - kept.length;
  const byOwner = new Map();
  for (const q of kept) {
    if (!byOwner.has(q.owner)) byOwner.set(q.owner, []);
    byOwner.get(q.owner).push(q);
  }
  const payloads = [...byOwner.entries()].map(([owner, list]) => {
    const shown = list.slice(0, maxPerOwner);
    const overdue = list.filter(q => q.slaStatus === "overdue").length;
    const dueSoon = list.filter(q => q.slaStatus === "due-soon").length;
    const head = `vuln triage: ${list.length} ${minSeverity}+ report(s) for ${owner}` +
      (overdue ? `, ${overdue} overdue` : "") +
      (dueSoon ? `, ${dueSoon} due soon` : "") +
      (hasField(input, "asOf") ? ` (as of ${parseIsoDate(input.asOf, "asOf").day})` : "");
    const lineOf = (q) => `${q.severity} ${q.score}/100` +
      (q.slaDue ? `, SLA due ${q.slaDue}` : "") +
      (q.slaStatus ? ` (${q.slaStatus})` : "") +
      (q.duplicateIndices?.length ? ` (+${q.duplicateIndices.length} duplicate report(s))` : "") +
      ` — ${q.title}`;
    const more = list.length - shown.length;
    const text = [head, ...shown.map(q => `- ${lineOf(q)}`),
      ...(more ? [`- ...and ${more} more, full queue in the triage report`] : [])]
      .join("\n");
    const payload = channel === "slack"
      ? { text: slackEscape(head),
          blocks: [
            { type: "header", text: { type: "plain_text",
              text: truncate(head, 150), emoji: false } },
            { type: "section", text: { type: "mrkdwn",
              text: shown.map(q => `• *${q.severity} ${q.score}/100*` +
                (q.slaDue ? `, SLA due ${q.slaDue}` : "") +
                (q.slaStatus ? ` (${q.slaStatus})` : "") +
                ` — ${slackEscape(q.title)}`).join("\n") } },
            ...(more ? [{ type: "context", elements: [{ type: "mrkdwn",
              text: `...and ${more} more, full queue in the triage report` }] }] : []),
          ] }
      : { text };
    return { owner, count: list.length, shown: shown.length,
      truncated: more, overdue, dueSoon,
      indices: list.map(q => q.index), text, payload };
  }).sort((a, b) => b.overdue - a.overdue || b.count - a.count ||
    a.owner.localeCompare(b.owner));
  return { channel, minSeverity, maxPerOwner,
    ...(hasField(input, "asOf") ? { asOf: parseIsoDate(input.asOf, "asOf").day } : {}),
    summary: { uniqueReports: items.length, notified: kept.length,
      filteredOut, owners: payloads.length,
      overdue: kept.filter(q => q.slaStatus === "overdue").length },
    payloads, warnings, failed, dropped, errors,
    note: "payloads only, nothing is sent; owners come from the " +
      "owners map (route-owners rules) or everyone lands in " +
      "\"unassigned\". titles are escaped for slack mrkdwn, " +
      "so a report title cannot ping the channel" };
}

// ---- 3.19: Jira 批量更新 diff ----
// 单子建完不是结束。下一批报告进来，分数变了、优先级
// 该升了、标签还是上周的，人肉一张张对迟早漏。这里把
// 这批唯一洞跟 Jira 现有单子快照对一遍：哪张要建、
// 哪张改 priority/labels/assignee、哪张没变、哪张
// 快照里有但这批没有（不等于修了，别乱关）。匹配只认
// id/jiraKey 全等、标题全等、或我们自己生成的那种
// "[Critical] title (component)" summary 全等——模糊
// 匹配在批量更新里太危险，认错单改错单。只出 diff，
// 不真改 Jira，应用是调用方审完之后的事。
export function jiraUpdateDiff(rawInput = {}) {
  const input = asObject(rawInput);
  if (input.existing === undefined || input.existing === null)
    throw new Error("jira-update-diff: missing required field: existing " +
      "(array of {jiraKey, title, priority, labels, status, assignee})");
  let existingRaw = input.existing;
  if (typeof existingRaw === "string") {
    try { existingRaw = JSON.parse(existingRaw); }
    catch { throw new Error("existing must be a JSON array of Jira issues"); }
  }
  if (!Array.isArray(existingRaw))
    throw new Error("existing must be an array of Jira issues");
  if (existingRaw.length > MAX_BATCH)
    throw new Error(`existing has ${existingRaw.length} entries, max is ${MAX_BATCH} per call`);
  const batch = batchOf(input, "jira-update-diff");
  const rawReports = Array.isArray(input.reports) ? input.reports : [];
  // 有 owners 就顺手算 assignee 该是谁，口径同 route-owners
  const ownerByIndex = new Map();
  let warnings = [];
  if (input.owners !== undefined && input.owners !== null) {
    const routed = routeOwners(input);
    for (const a of routed.assignments) ownerByIndex.set(a.index, a.owner);
    warnings = routed.warnings;
  }
  const errors = [];
  const existing = [];
  existingRaw.forEach((e, i) => {
    if (!e || typeof e !== "object" || Array.isArray(e)) {
      errors.push({ index: i, error: "existing entry is not an object" });
      return;
    }
    const labels = Array.isArray(e.labels)
      ? e.labels.map(x => String(x).trim()).filter(Boolean)
      : typeof e.labels === "string"
        ? e.labels.split(/[;,]/).map(x => x.trim()).filter(Boolean)
        : null;
    existing.push({ at: i, raw: e, ids: reportIds(e),
      jiraKey: [e.jiraKey, e.key, e.issueKey, e.id]
        .find(v => typeof v === "string" && v.trim()) || null,
      title: typeof e.title === "string" ? e.title : null,
      summary: typeof e.summary === "string" ? e.summary : null,
      priority: typeof e.priority === "string" && e.priority.trim()
        ? e.priority.trim() : null,
      labels, status: typeof e.status === "string" ? e.status.trim() : null,
      assignee: [e.assignee, e.owner]
        .find(v => typeof v === "string" && v.trim())?.trim() || null,
      usedBy: null });
  });
  const create = [], update = [], unchanged = [];
  for (const q of uniqueQueue(batch)) {
    const raw = rawReports[q.index] || {};
    const draft = generateJiraIssue({ ...raw, title: q.title });
    const proposed = { summary: draft.summary, priority: draft.priority,
      labels: draft.labels,
      ...(ownerByIndex.has(q.index)
        ? { assignee: ownerByIndex.get(q.index) } : {}) };
    const ids = reportIds(raw);
    let hit = existing.find(e => !e.usedBy &&
      [...ids].some(id => e.ids.has(id)));
    let matchedBy = hit ? "id" : null;
    if (!hit) {
      hit = existing.find(e => !e.usedBy &&
        ((e.title && normTitle(e.title) === normTitle(q.title)) ||
         (e.summary && normTitle(e.summary) === normTitle(draft.summary))));
      matchedBy = hit ? "exact-title" : null;
    }
    const base = { index: q.index, title: q.title, score: q.score,
      severity: q.severity, duplicateIndices: q.duplicateIndices,
      ...(q.sla?.status ? { slaStatus: q.sla.status } : {}) };
    if (!hit) { create.push({ ...base, proposed }); continue; }
    hit.usedBy = q.index;
    const changes = [];
    if (!hit.priority ||
        hit.priority.toLowerCase() !== proposed.priority.toLowerCase())
      changes.push({ field: "priority", from: hit.priority,
        to: proposed.priority });
    const have = new Set((hit.labels || []).map(l => l.toLowerCase()));
    const want = new Set(proposed.labels.map(l => l.toLowerCase()));
    const addLabels = proposed.labels.filter(l => !have.has(l.toLowerCase()));
    const removeLabels = (hit.labels || [])
      .filter(l => !want.has(l.toLowerCase()));
    if (addLabels.length || removeLabels.length)
      changes.push({ field: "labels",
        from: hit.labels, to: proposed.labels,
        add: addLabels, remove: removeLabels,
        ...(hit.labels === null ? { existingLabelsStated: false } : {}) });
    if (proposed.assignee && hit.assignee !== proposed.assignee)
      changes.push({ field: "assignee", from: hit.assignee,
        to: proposed.assignee });
    const closed = hit.status && CSV_CLOSED.has(hit.status.toLowerCase());
    if (closed)
      changes.push({ field: "status", from: hit.status,
        to: "reopen (still in the batch)" });
    const row = { ...base, jiraKey: hit.jiraKey, matchedBy,
      status: hit.status, changes, proposed };
    (changes.length ? update : unchanged).push(row);
  }
  // 快照里没被认领的：可能是修了、可能是这批没报、也可能
  // 是同一洞的第二张单（跟已认领的同标题）。分开说，
  // 不许一律当"已修复"关掉。
  const claimedTitles = new Set(existing.filter(e => e.usedBy !== null)
    .flatMap(e => [e.title, e.summary].filter(Boolean).map(normTitle)));
  const notInBatch = [], duplicateExisting = [];
  for (const e of existing.filter(x => x.usedBy === null)) {
    const row = { jiraKey: e.jiraKey, title: e.title || e.summary,
      priority: e.priority, status: e.status, assignee: e.assignee };
    if ([e.title, e.summary].filter(Boolean)
        .some(t => claimedTitles.has(normTitle(t))))
      duplicateExisting.push({ ...row,
        suggestion: "same title as a matched issue; review as duplicate, do not auto-close" });
    else notInBatch.push(row);
  }
  return { ...(hasField(input, "asOf")
      ? { asOf: parseIsoDate(input.asOf, "asOf").day } : {}),
    summary: { uniqueReports: create.length + update.length + unchanged.length,
      create: create.length, update: update.length,
      unchanged: unchanged.length, notInBatch: notInBatch.length,
      duplicateExisting: duplicateExisting.length,
      reopen: update.filter(r =>
        r.changes.some(c => c.field === "status")).length },
    create, update, unchanged, notInBatch, duplicateExisting,
    warnings, errors, failed: batch.failed, dropped: batch.dropped,
    batchErrors: batch.errors,
    note: "diff only, nothing is created or updated in Jira; " +
      "matching is exact id/jiraKey or exact title/summary, never " +
      "fuzzy. notInBatch means absent from this batch, not proof " +
      "of a fix" };
}

// ---- 3.20: 重复合并计划 ----
// 查重说这几份是同一个洞，然后呢。关哪张、留哪张、
// 被关那张里独有的字段（更早的 reportedAt、持久化、
// 版本范围）会不会跟着一起没了，以前全靠人肉对。
// 这里出合并计划：代表留分最高那份，缺的字段从同簇
// 其它份里补（注明从哪份补的），字段互相打架的单独
// 列冲突不替人拍板，reportedAt 取最早（SLA 从第一次
// 有人报那天算），affectedVersions 取最大。合并后
// 重新打一分，分数动没动摆明面上。只出计划，不关单、
// 不改报告，关单话术是草稿。
const MERGE_FIELDS = ["title", "summary", "component", "componentType",
  "impact", "exploitability", "exported", "permissionGuard",
  "requiresUserInteraction", "privilegeEscalation", "persistent",
  "reportedAt", "affectedVersions"];
// 标题/摘要换个说法不叫冲突，叫改写；reportedAt/
// affectedVersions 有明规则（取早/取大）也不算；
// 其余字段两边写得不一样才是真打架，要人看。
const MERGE_CONFLICT_FIELDS = MERGE_FIELDS.filter(f =>
  !["title", "summary", "reportedAt", "affectedVersions"].includes(f));
export function duplicateMergePlan(rawInput = {}) {
  const input = asObject(rawInput);
  const batch = batchOf(input, "duplicate-merge-plan");
  const rawReports = Array.isArray(input.reports) ? input.reports : [];
  const queueByIndex = new Map(batch.queue.map(q => [q.index, q]));
  const expanded = (i) => {
    try { return expandFlags(rawReports[i] || {}); }
    catch { return { ...(rawReports[i] || {}) }; }
  };
  const stated = (r, f) => r[f] !== undefined && r[f] !== null && r[f] !== "";
  const plans = batch.clusters.map(cluster => {
    // 成员按分排，补字段时先拿分高那份的，它写得通常最全
    const members = cluster.members
      .filter(i => queueByIndex.has(i))
      .sort((a, b) => queueByIndex.get(b).score -
        queueByIndex.get(a).score || a - b);
    const rep = cluster.representative;
    const repRaw = expanded(rep);
    const merged = {};
    const filledFrom = [];
    for (const f of MERGE_FIELDS) {
      if (stated(repRaw, f)) { merged[f] = repRaw[f]; continue; }
      const donor = members.find(i => i !== rep && stated(expanded(i), f));
      if (donor !== undefined) {
        merged[f] = expanded(donor)[f];
        filledFrom.push({ field: f, fromIndex: donor });
      }
    }
    // reportedAt 取最早、版本数取最大，代表那份写得晚
    // 不代表洞是那天才有的
    const dates = members.filter(i => stated(expanded(i), "reportedAt"))
      .map(i => ({ i, day: String(expanded(i).reportedAt).slice(0, 10) }))
      .sort((a, b) => a.day.localeCompare(b.day));
    if (dates.length && merged.reportedAt !== expanded(dates[0].i).reportedAt) {
      merged.reportedAt = expanded(dates[0].i).reportedAt;
      if (!filledFrom.some(x => x.field === "reportedAt"))
        filledFrom.push({ field: "reportedAt", fromIndex: dates[0].i,
          reason: "earliest reportedAt in the cluster" });
    }
    const versions = members
      .map(i => ({ i, n: Number(expanded(i).affectedVersions) }))
      .filter(x => Number.isFinite(x.n));
    if (versions.length) {
      const widest = versions.sort((a, b) => b.n - a.n)[0];
      if (merged.affectedVersions !== widest.n) {
        merged.affectedVersions = widest.n;
        if (!filledFrom.some(x => x.field === "affectedVersions"))
          filledFrom.push({ field: "affectedVersions",
            fromIndex: widest.i, reason: "widest version range in the cluster" });
      }
    }
    const conflicts = [];
    for (const f of MERGE_CONFLICT_FIELDS) {
      const byValue = new Map();
      for (const i of members) {
        const r = expanded(i);
        if (!stated(r, f)) continue;
        const key = String(r[f]).trim().toLowerCase();
        if (!byValue.has(key)) byValue.set(key, { value: r[f], indices: [] });
        byValue.get(key).indices.push(i);
      }
      if (byValue.size > 1)
        conflicts.push({ field: f, values: [...byValue.values()],
          kept: stated(merged, f) ? merged[f] : null });
    }
    let mergedScore = null, mergedSeverity = null, mergedError = null;
    try {
      const s = scoreVuln({ ...merged,
        ...(hasField(input, "asOf") ? { asOf: input.asOf } : {}) });
      mergedScore = s.score; mergedSeverity = s.severity;
    } catch (e) { mergedError = String(e?.message || e); }
    const repQ = queueByIndex.get(rep);
    const repKey = [rawReports[rep]?.jiraKey, rawReports[rep]?.id]
      .find(v => typeof v === "string" && v.trim());
    return {
      canonical: { index: rep, title: repQ.title, score: repQ.score,
        severity: repQ.severity,
        ...(repKey ? { key: repKey } : {}) },
      members: members.map(i => ({ index: i,
        title: queueByIndex.get(i).title,
        score: queueByIndex.get(i).score,
        severity: queueByIndex.get(i).severity,
        canonical: i === rep })),
      merged, filledFrom, conflicts,
      mergedScore, mergedSeverity,
      scoreDelta: mergedScore === null ? null : mergedScore - repQ.score,
      ...(mergedError ? { mergedError } : {}),
      closeDrafts: members.filter(i => i !== rep).map(i => ({
        index: i,
        text: `Duplicate of ${repKey || "#" + rep} ` +
          `("${truncate(repQ.title, 120)}"). ` +
          "Same root cause; fields only present here were " +
          "merged into the canonical report. Closing as duplicate.",
      })),
    };
  }).sort((a, b) => b.canonical.score - a.canonical.score ||
    a.canonical.index - b.canonical.index);
  const inClusters = new Set(batch.clusters.flatMap(c => c.members));
  const singletons = batch.queue.filter(q => !inClusters.has(q.index)).length;
  const warnings = [];
  const conflicted = plans.filter(p => p.conflicts.length).length;
  if (conflicted)
    warnings.push(`${conflicted} cluster(s) have conflicting fields; ` +
      "the plan keeps the canonical value and lists the rest, " +
      "a human decides which one is right");
  return { ...(hasField(input, "asOf")
      ? { asOf: parseIsoDate(input.asOf, "asOf").day } : {}),
    summary: { reports: batch.count, uniqueReports: batch.uniqueCount,
      clusters: plans.length, singletons,
      reportsToClose: plans.reduce((a, p) => a + p.closeDrafts.length, 0),
      clustersWithConflicts: conflicted,
      fieldsFilled: plans.reduce((a, p) => a + p.filledFrom.length, 0) },
    plans, warnings,
    failed: batch.failed, dropped: batch.dropped, errors: batch.errors,
    note: "plan only, nothing is closed or edited; canonical is the " +
      "highest-scored member, missing fields are filled from cluster " +
      "mates (earliest reportedAt, widest affectedVersions), " +
      "conflicting fields are listed, not resolved" };
}

// ---- 3.21: 分享前脱敏检查 ----
// 报告要发给厂商、贴周报、导出 CSV 之前，先扫一遍
// 有没有把真 token、邮箱、内网 IP 一起发出去。以前
// 全靠眼睛，logcat 里 bearer 明文那种报告自己就在
// 说这事。只扫 title/summary/component 三个文本字段，
// 模式命中就报，值一律打码不回显原文（检查工具自己
// 把密钥印出来就搞笑了），标题里命中的段也替换掉
// 再回。扫不到不等于干净，note 里写明，这是模式
// 扫描不是保证。打分失败的报告照样扫，泄密跟字段
// 合不合法没关系。
const REDACTION_PATTERNS = [
  { type: "private-key", severity: "critical",
    re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g,
    hint: "private key material in the report text" },
  { type: "aws-access-key", severity: "critical",
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    hint: "looks like an AWS access key id" },
  { type: "jwt", severity: "high",
    re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/g,
    hint: "looks like a JWT; check whether it is still valid" },
  { type: "bearer-token", severity: "high",
    re: /\bbearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
    hint: "bearer token written out in the report" },
  { type: "url-credentials", severity: "high",
    re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@/gi,
    hint: "URL with embedded user:password" },
  { type: "named-secret", severity: "high",
    re: /\b(?:api[_-]?key|access[_-]?token|secret|password|passwd)\s*[:=]\s*[^\s,;]{6,}/gi,
    hint: "a named secret with its value next to it" },
  { type: "email", severity: "medium",
    re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    hint: "email address (PII) in the report" },
  { type: "long-hex", severity: "medium",
    re: /\b[0-9a-fA-F]{32,}\b/g,
    hint: "long hex string; could be a hash, could be a key" },
  { type: "ipv4", severity: "low",
    re: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    hint: "IP address; internal ones say more than you meant",
    valid: (v) => v.split(".").every(o => Number(o) <= 255) },
];
const maskValue = (v) => v.length <= 6 ? "***"
  : `${v.slice(0, 2)}***${v.slice(-2)} (${v.length} chars)`;
export function redactionCheck(rawInput = {}) {
  const input = asObject(rawInput);
  if (input.reports === undefined || input.reports === null)
    throw new Error("redaction-check: missing required field: reports");
  const { items, dropped } = cleanReports(input.reports);
  const FIELDS = ["title", "summary", "component"];
  const MAX_SCAN = 20000, MAX_FINDINGS = 20;
  const byType = {}, byVerdict = { "do-not-share": 0, review: 0, shareable: 0 };
  const results = items.map(({ report, index }) => {
    const hits = [];
    const truncatedFields = [];
    for (const field of FIELDS) {
      if (typeof report[field] !== "string") continue;
      let text = report[field];
      if (text.length > MAX_SCAN) {
        truncatedFields.push(field);
        text = text.slice(0, MAX_SCAN);
      }
      for (const p of REDACTION_PATTERNS) {
        p.re.lastIndex = 0;
        for (const m of text.matchAll(p.re)) {
          if (p.valid && !p.valid(m[0])) continue;
          hits.push({ field, type: p.type, severity: p.severity,
            masked: maskValue(m[0]), hint: p.hint,
            at: m.index, len: m[0].length });
        }
      }
    }
    // 同一段被两个模式命中（bearer 又像 named-secret）
    // 只留一条，严重的优先，别把计数刷大
    const sevRank = { critical: 3, high: 2, medium: 1, low: 0 };
    hits.sort((a, b) => sevRank[b.severity] - sevRank[a.severity] ||
      a.at - b.at);
    const kept = [];
    for (const h of hits)
      if (!kept.some(k => k.field === h.field &&
          h.at < k.at + k.len && k.at < h.at + h.len)) kept.push(h);
    kept.sort((a, b) => a.field.localeCompare(b.field) || a.at - b.at);
    for (const h of kept) byType[h.type] = (byType[h.type] || 0) + 1;
    const verdict = kept.some(h => sevRank[h.severity] >= 2)
      ? "do-not-share" : kept.length ? "review" : "shareable";
    byVerdict[verdict]++;
    // 标题回显前把命中段换掉，不然检查结果自己泄密
    let title = truncate(report.title, MAX_TITLE) || "(untitled)";
    const titleHits = kept.filter(h => h.field === "title")
      .sort((a, b) => b.at - a.at);
    if (typeof report.title === "string" && titleHits.length) {
      title = report.title;
      for (const h of titleHits)
        title = title.slice(0, h.at) + `[redacted:${h.type}]` +
          title.slice(h.at + h.len);
      title = truncate(title, MAX_TITLE);
    }
    return { index, title, verdict,
      findings: kept.slice(0, MAX_FINDINGS)
        .map(({ at, len, ...rest }) => rest),
      ...(kept.length > MAX_FINDINGS
        ? { findingsTruncated: kept.length - MAX_FINDINGS } : {}),
      ...(truncatedFields.length ? { truncatedFields } : {}) };
  }).sort((a, b) =>
    ({ "do-not-share": 0, review: 1, shareable: 2 })[a.verdict] -
    ({ "do-not-share": 0, review: 1, shareable: 2 })[b.verdict] ||
    a.index - b.index);
  const warnings = [];
  if (byVerdict["do-not-share"])
    warnings.push(`${byVerdict["do-not-share"]} report(s) contain ` +
      "something that looks like a live secret; redact and rotate " +
      "before sharing, deleting the text is not enough if it shipped");
  return { summary: { scanned: items.length, dropped,
      findings: Object.values(byType).reduce((a, n) => a + n, 0),
      byType, byVerdict },
    results, warnings, dropped,
    note: "pattern scan of title/summary/component only; matched " +
      "values are masked, never echoed. no findings is not proof " +
      "the report is clean, and a hit can be a harmless hash or " +
      "test value; a human still reads it before it goes out" };
}

// ---- 3.22: 同类洞扎堆 ----
// 修完一个洞，verification 里总有一条"看看兄弟组件
// 有没有同样的毛病"。这批里到底哪种毛病扎堆出现，
// 以前靠感觉。查重找的是同一个洞报了几遍，这个找
// 的是不同的洞、同一个根因形状：同组件类 + 同 top
// CWE 的唯一洞成组，共享概念摆出来，组越大越狠越
// 值得先去审计同类组件。没 CWE 候选的不硬凑组，
// 数出来明说。组只是线索，不是"这些是同一个洞"，
// 重复簇已经先折叠了，进组的是唯一洞。
export function siblingPatterns(rawInput = {}) {
  const input = asObject(rawInput);
  let minGroupSize = 2;
  if (hasField(input, "minGroupSize")) {
    minGroupSize = parseCount(input.minGroupSize, "minGroupSize");
    if (!Number.isInteger(minGroupSize) ||
        minGroupSize < 2 || minGroupSize > 10)
      throw new Error(`invalid minGroupSize: ${echo(input.minGroupSize)} ` +
        "(expected integer 2-10)");
  }
  const batch = batchOf(input, "sibling-patterns");
  const unique = uniqueQueue(batch);
  const rawReports = Array.isArray(input.reports) ? input.reports : [];
  const groups = new Map();
  let noCwe = 0;
  for (const q of unique) {
    const top = q.cwe?.candidates?.[0];
    if (!top) { noCwe++; continue; }
    const key = `${q.componentClass}|${top.id}`;
    if (!groups.has(key))
      groups.set(key, { componentClass: q.componentClass,
        cwe: { id: top.id, name: top.name }, members: [] });
    const raw = rawReports[q.index] || {};
    groups.get(key).members.push({
      index: q.index, title: q.title, score: q.score,
      severity: q.severity,
      component: typeof raw.component === "string" && raw.component.trim()
        ? truncate(raw.component.trim(), MAX_COMPONENT) : null,
      duplicateIndices: q.duplicateIndices,
      concepts: [...reportConcepts(raw)],
    });
  }
  const patterns = [...groups.values()]
    .filter(g => g.members.length >= minGroupSize)
    .map(g => {
      const members = g.members
        .sort((a, b) => b.score - a.score || a.index - b.index);
      const conceptCount = new Map();
      for (const m of members)
        for (const c of m.concepts)
          conceptCount.set(c, (conceptCount.get(c) || 0) + 1);
      const sharedConcepts = [...conceptCount.entries()]
        .filter(([, n]) => n >= 2)
        .map(([concept, count]) => ({ concept, count }))
        .sort((a, b) => b.count - a.count ||
          a.concept.localeCompare(b.concept));
      const severity = Object.fromEntries(SEVERITIES.map(s =>
        [s, members.filter(m => m.severity === s).length]));
      return { componentClass: g.componentClass, cwe: g.cwe,
        size: members.length,
        distinctComponents: new Set(
          members.map(m => m.component).filter(Boolean)).size,
        maxScore: members[0].score,
        avgScore: Math.round(members.reduce((a, m) => a + m.score, 0) /
          members.length * 10) / 10,
        severity, sharedConcepts,
        members: members.map(({ concepts, ...rest }) => rest),
        auditHint: `audit other ${g.componentClass} components for ` +
          `${g.cwe.id}; first check: ` +
          `${(REMEDIATION[g.componentClass] || REMEDIATION["app-logic"])[0]}` };
    })
    .sort((a, b) => b.maxScore - a.maxScore || b.size - a.size ||
      a.componentClass.localeCompare(b.componentClass) ||
      a.cwe.id.localeCompare(b.cwe.id));
  const warnings = [];
  if (noCwe)
    warnings.push(`${noCwe} unique report(s) have no CWE candidate, ` +
      "so they cannot join a pattern group; absence here is not " +
      "absence of a pattern");
  const hot = patterns.filter(p => p.severity.Critical > 0);
  if (hot.length)
    warnings.push(`${hot.length} pattern group(s) contain a Critical; ` +
      "the siblings of a Critical are worth auditing before the " +
      "next report arrives");
  return { ...(hasField(input, "asOf")
      ? { asOf: parseIsoDate(input.asOf, "asOf").day } : {}),
    minGroupSize,
    summary: { uniqueReports: unique.length, groups: patterns.length,
      reportsInGroups: patterns.reduce((a, p) => a + p.size, 0),
      largestGroup: patterns.length
        ? Math.max(...patterns.map(p => p.size)) : 0,
      noCweCandidate: noCwe },
    patterns, warnings,
    failed: batch.failed, dropped: batch.dropped, errors: batch.errors,
    note: "groups are unique reports (duplicates already collapsed) " +
      "sharing component class and top CWE candidate; same root-cause " +
      "shape, not the same bug. audit hints are a starting point, " +
      "not proof the siblings are vulnerable" };
}

// ---- 3.25: 批量建单先干跑 ----
// export-jira-csv 是把文件交出去就不管了。真往 Jira 批量建单
// 之前，人想先看一眼：到底会建几张、哪几张会被拦、为什么。
// 这个就是那张预览表：重复簇只建代表，标题/摘要里带活密钥的
// 拦下（建进 Jira 等于把密钥抄进工单系统），已经在 Jira 里的
// （exact id/title，不模糊）拦下，质量分低于调用方给的线拦下。
// 只预览，建单还是 generate-jira-issue create=true 或导入 CSV，
// 人点头才发生。
export function jiraBulkPreview(rawInput = {}) {
  const input = asObject(rawInput);
  if (input.reports === undefined || input.reports === null)
    throw new Error("jira-bulk-preview: missing required field: reports");
  const minQuality = hasField(input, "minQuality")
    ? parseCount(input.minQuality, "minQuality") : 0;
  if (minQuality > 100)
    throw new Error(`invalid minQuality: ${echo(input.minQuality)} (expected 0-100)`);
  let projectKey = null;
  if (hasField(input, "projectKey")) {
    projectKey = String(input.projectKey).trim().toUpperCase();
    if (!/^[A-Z][A-Z0-9_]{1,9}$/.test(projectKey))
      throw new Error(`invalid projectKey: ${echo(input.projectKey)}`);
  }
  const existing = input.existing === undefined || input.existing === null
    ? [] : input.existing;
  if (!Array.isArray(existing))
    throw new Error("existing must be an array");
  if (existing.length > MAX_BATCH)
    throw new Error(`existing too large: ${existing.length} (max ${MAX_BATCH})`);
  const existingIds = new Set(), existingTitles = new Set();
  for (const e of existing) {
    if (!e || typeof e !== "object" || Array.isArray(e)) continue;
    for (const id of reportIds(e)) existingIds.add(id);
    if (typeof e.title === "string" && e.title.trim())
      existingTitles.add(e.title.trim().toLowerCase());
    if (typeof e.summary === "string" && e.summary.trim())
      existingTitles.add(e.summary.trim().toLowerCase());
  }
  const { items } = cleanReports(input.reports);
  const rawByIndex = new Map(items.map(x => [x.index, x.report]));
  const batch = triageBatch(input);
  const quality = new Map(triageQuality({ reports: input.reports })
    .results.map(r => [r.index, r]));
  const redaction = new Map(redactionCheck({ reports: input.reports })
    .results.map(r => [r.index, r]));
  const repOf = new Map(), clusterSize = new Map();
  for (const c of batch.clusters)
    for (const m of c.members) {
      repOf.set(m, c.representative);
      clusterSize.set(c.representative, c.size);
    }
  const wouldCreate = [], held = [];
  for (const e of batch.errors)
    held.push({ index: e.index, title: e.title,
      reasons: [`scoring failed: ${e.error}`] });
  for (const q of batch.queue) {
    const raw = rawByIndex.get(q.index) || {};
    const reasons = [], warnings = [];
    const rep = repOf.get(q.index);
    if (rep !== undefined && rep !== q.index)
      reasons.push(`duplicate of report #${rep}, only the cluster representative gets a ticket`);
    const red = redaction.get(q.index);
    if (red?.verdict === "do-not-share")
      reasons.push("title/summary looks like it contains a live secret (redaction-check: do-not-share); redact and rotate before filing");
    else if (red?.verdict === "review")
      warnings.push("redaction-check says review: possible PII/secret pattern, read it before filing");
    const ids = [...reportIds(raw)];
    const hitId = ids.find(id => existingIds.has(id));
    if (hitId) reasons.push(`already in Jira (exact id match: ${hitId})`);
    else if (typeof raw.title === "string" &&
        existingTitles.has(raw.title.trim().toLowerCase()))
      reasons.push("already in Jira (exact title match)");
    const qual = quality.get(q.index);
    if (qual && minQuality > 0 && qual.qualityScore < minQuality)
      reasons.push(`report quality ${qual.qualityScore} below minQuality ${minQuality}; bounce back for: ${qual.issues.map(i => i.field).join(", ") || "more detail"}`);
    else if (qual && qual.qualityScore < 70)
      warnings.push(`thin report (quality ${qual.qualityScore}/100), ticket will bounce around`);
    const title = red?.verdict === "do-not-share" ? red.title : q.title;
    if (reasons.length) {
      held.push({ index: q.index, title, score: q.score,
        severity: q.severity, reasons });
      continue;
    }
    const draft = generateJiraIssue(
      hasField(input, "asOf") && !hasField(raw, "asOf")
        ? { ...raw, asOf: input.asOf } : raw);
    wouldCreate.push({ index: q.index, summary: draft.summary,
      priority: draft.priority, labels: draft.labels,
      issuetype: draft.issuetype, score: q.score, severity: q.severity,
      slaDays: q.slaDays, clusterSize: clusterSize.get(q.index) || 1,
      ...(warnings.length ? { warnings } : {}) });
  }
  held.sort((a, b) => a.index - b.index);
  const warnings = [];
  if (!projectKey)
    warnings.push("no projectKey given; preview only, a real bulk create still needs a target project");
  if (held.some(h => h.reasons.some(r => r.includes("live secret"))))
    warnings.push("held reports with secrets: rotating the credential matters more than filing the ticket");
  return { ...(projectKey ? { projectKey } : {}),
    ...(hasField(input, "asOf")
      ? { asOf: parseIsoDate(input.asOf, "asOf").day } : {}),
    minQuality,
    summary: { reports: batch.count + batch.failed,
      uniqueReports: batch.uniqueCount, wouldCreate: wouldCreate.length,
      held: held.length, failed: batch.failed, dropped: batch.dropped },
    wouldCreate, held, warnings,
    note: "dry run only, creates nothing. duplicates collapse to the " +
      "cluster representative, secret-looking reports and exact " +
      "already-in-Jira matches are held with reasons. filing stays " +
      "your explicit step (generate-jira-issue create=true, or the " +
      "jira CSV import)" };
}
