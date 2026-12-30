// صفحة حضور موظفين 2 — Supabase Edge Function (الرسمية).
// مولّدة بـ build_supabase.py من worker.js حرفياً؛ لا تُحرر يدوياً.
// صفحة حضور موظفين 2 — خدمة Cloudflare Worker المجانية (الرسمية).
// كشف التحضير الثاني فقط. لا توكن بوت هنا أبداً: التحقق من initData
// بتوقيع تلقرام Ed25519 بمفتاح تلقرام العام ورقم البوت فقط.
// الأسماء الحقيقية لا توجد في الصفحة؛ تجلب من هنا بعد التحقق من
// التوقيع وصلاحية المشرف. التسجيل نفسه يتم في برنامج الكمبيوتر
// بمنطقه الحالي، وهذه الخدمة تستقبل العملية وتنتظر نتيجته المؤكدة.
const TELEGRAM_PUBLIC_KEY_HEX =
  "e7bf03a2fa4602af4580703d88dda5bb59f32ed8b02a56c187fe7d34caed242d";
const MAX_INITDATA_AGE_SEC = 12 * 60 * 60;
const OP_TTL_SEC = 7 * 24 * 60 * 60;
const CLAIM_EXPIRY_MS = 60 * 1000;
const ACTIONS = ["entry", "exit", "absent", "undo"];

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "access-control-allow-origin": "https://zozoaooc.github.io",
      "access-control-allow-methods": "POST, OPTIONS",
      "access-control-allow-headers": "content-type",
      "vary": "Origin",
    },
  });
}
function denied() {
  // رفض واحد بلا أسماء وبلا تفاصيل: غير مشرف، أو خارج تلقرام،
  // أو توقيع غير سليم — كلها نفس الرد حتى لا يتسرب شيء.
  return json({ ok: false, code: "denied",
    message: "هذه الصفحة للمشرفين المصرح لهم فقط." }, 403);
}
function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++)
    out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}
function b64urlToBytes(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function sha256Hex(text) {
  const buf = await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)]
    .map(b => b.toString(16).padStart(2, "0")).join("");
}
function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length)
    return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// التحقق من initData الموقعة من تلقرام (Ed25519، بلا توكن).
// يرجع {user_id, auth_date} أو null.
async function verifyInitData(initData, botId) {
  if (typeof initData !== "string" || !initData || initData.length > 8192)
    return null;
  if (!botId) return null;
  let params;
  try { params = new URLSearchParams(initData); } catch (e) { return null; }
  const signature = params.get("signature");
  const authDate = Number(params.get("auth_date") || 0);
  if (!signature || !authDate) return null;
  const nowSec = Math.floor(Date.now() / 1000);
  if (authDate > nowSec + 300 || nowSec - authDate > MAX_INITDATA_AGE_SEC)
    return null;
  const pairs = [];
  for (const [k, v] of params.entries()) {
    if (k === "hash" || k === "signature") continue;
    pairs.push(k + "=" + v);
  }
  pairs.sort();
  const checkString = botId + ":WebAppData\n" + pairs.join("\n");
  let valid = false;
  try {
    const key = await crypto.subtle.importKey(
      "raw", hexToBytes(TELEGRAM_PUBLIC_KEY_HEX),
      { name: "Ed25519" }, false, ["verify"]);
    valid = await crypto.subtle.verify(
      { name: "Ed25519" }, key, b64urlToBytes(signature),
      new TextEncoder().encode(checkString));
  } catch (e) { return null; }
  if (!valid) return null;
  let user;
  try { user = JSON.parse(params.get("user") || "null"); } catch (e) {
    return null;
  }
  if (!user || !Number.isInteger(user.id)) return null;
  return { user_id: user.id, auth_date: authDate };
}

// التخزين D1 المجانية (100 ألف كتابة/يوم) لا KV (ألف كتابة فقط):
// مزامنة الكمبيوتر كل ثوانٍ كانت ستستنفد KV في أول ساعة.
let schemaReady = null;
function ensureSchema(env) {
  if (!schemaReady) {
    schemaReady = (async () => {
      await env.DB.prepare(
        "CREATE TABLE IF NOT EXISTS kv " +
        "(key TEXT PRIMARY KEY, value TEXT NOT NULL)").run();
      await env.DB.prepare(
        "CREATE TABLE IF NOT EXISTS ops (" +
        "request_id TEXT PRIMARY KEY, supervisor_id INTEGER, " +
        "payload TEXT NOT NULL, status TEXT NOT NULL, result TEXT, " +
        "created_at_ms INTEGER NOT NULL, claimed_at_ms INTEGER, " +
        "finished_at_ms INTEGER)").run();
    })();
  }
  return schemaReady;
}
async function kvGet(env, key) {
  await ensureSchema(env);
  const row = await env.DB.prepare(
    "SELECT value FROM kv WHERE key = ?").bind(key).first();
  return row ? row.value : null;
}
async function kvPut(env, key, value) {
  await ensureSchema(env);
  await env.DB.prepare(
    "INSERT INTO kv (key, value) VALUES (?, ?) " +
    "ON CONFLICT(key) DO UPDATE SET value = excluded.value")
    .bind(key, value).run();
}
async function getJSON(env, key) {
  const raw = await kvGet(env, key);
  if (!raw) return null;
  try { return JSON.parse(raw); } catch (e) { return null; }
}
async function putJSON(env, key, value) {
  await kvPut(env, key, JSON.stringify(value));
}
// ذاكرة مؤقتة داخل نسخة الخدمة: الإعدادات والحالة وبصمة السر
// تُقرأ من التخزين مرة ثم من الذاكرة، ومزامنة الكمبيوتر تحدّثها
// فوراً، فلا رحلة تخزين في كل طلب. مهلة قصيرة حتى لا تتأخر
// سحب صلاحية أكثر من ثوانٍ معدودة على نسخة أخرى.
const CACHE_TTL_MS = 5000;
const memCache = { config: null, state: null, pc_secret_hash: null };
async function cachedJSON(env, key) {
  const hit = memCache[key];
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.value;
  const value = await getJSON(env, key);
  memCache[key] = { value, at: Date.now() };
  return value;
}
function cachePut(key, value) {
  memCache[key] = { value, at: Date.now() };
}
// جلب مفتاحين بطلب تخزين واحد (إعدادات + حالة معاً).
async function getJSONPair(env, keyA, keyB) {
  await ensureSchema(env);
  const rows = await env.DB.prepare(
    "SELECT key, value FROM kv WHERE key IN (?, ?)")
    .bind(keyA, keyB).all();
  const out = {};
  for (const row of (rows.results || [])) {
    try { out[row.key] = JSON.parse(row.value); } catch (e) {}
  }
  return out;
}
// كتابة مفتاحين بطلب تخزين واحد (إعدادات + حالة في المزامنة).
async function putJSONPair(env, keyA, valueA, keyB, valueB) {
  await ensureSchema(env);
  await env.DB.prepare(
    "INSERT INTO kv (key, value) VALUES (?, ?), (?, ?) " +
    "ON CONFLICT(key) DO UPDATE SET value = excluded.value")
    .bind(keyA, JSON.stringify(valueA), keyB, JSON.stringify(valueB))
    .run();
}
async function getOp(env, requestId) {
  await ensureSchema(env);
  const row = await env.DB.prepare(
    "SELECT payload, status, result FROM ops WHERE request_id = ?")
    .bind(requestId).first();
  if (!row) return null;
  const op = JSON.parse(row.payload);
  op.status = row.status;
  op.result = row.result ? JSON.parse(row.result) : null;
  return op;
}

// مشرف مصرح؟ المدير دائماً، وغيره بصلاحية صفحة الحضور التي
// يمنحها المدير وتصلنا في إعدادات البرنامج على الكمبيوتر.
async function authorize(env, initData, configHint) {
  // بلا initData أو بلا توقيع: رفض فوري قبل أي قراءة تخزين.
  if (typeof initData !== "string" || !initData ||
      !/(^|&)signature=/.test(initData)) return null;
  const config = configHint !== undefined
    ? configHint : await cachedJSON(env, "config");
  if (!config || !config.bot_id) return null;
  const verified = await verifyInitData(initData, config.bot_id);
  if (!verified) return null;
  const uid = String(verified.user_id);
  if (config.manager_id && uid === String(config.manager_id))
    return { id: verified.user_id, name: config.manager_name || "المدير",
             manager: true };
  const sup = (config.supervisors || [])
    .find(s => String(s.id) === uid);
  if (!sup || !sup.webapp) return null;
  return { id: verified.user_id, name: sup.name || "مشرف", manager: false };
}

async function pcAuthorized(env, secret) {
  if (typeof secret !== "string" || secret.length < 32) return false;
  let stored = memCache.pc_secret_hash &&
    Date.now() - memCache.pc_secret_hash.at < 60000
    ? memCache.pc_secret_hash.value : null;
  if (!stored) {
    stored = await kvGet(env, "pc_secret_hash");
    if (stored) cachePut("pc_secret_hash", stored);
  }
  if (!stored) return false;
  return timingSafeEqual(await sha256Hex(secret), stored);
}

async function handleState(env, body) {
  // الإعدادات والحالة بطلب واحد إن غابتا عن الذاكرة، والتحقق
  // من التوقيع قبل إرجاع أي اسم.
  let config = memCache.config &&
    Date.now() - memCache.config.at < CACHE_TTL_MS
    ? memCache.config.value : undefined;
  let state = memCache.state &&
    Date.now() - memCache.state.at < CACHE_TTL_MS
    ? memCache.state.value : undefined;
  if (config === undefined || state === undefined) {
    if (typeof (body && body.initData) !== "string" ||
        !body.initData || !/(^|&)signature=/.test(body.initData))
      return denied();
    const pair = await getJSONPair(env, "config", "state");
    if (config === undefined) {
      config = pair.config || null;
      cachePut("config", config);
    }
    if (state === undefined) {
      state = pair.state || null;
      cachePut("state", state);
    }
  }
  const sup = await authorize(env, body && body.initData, config);
  if (!sup) return denied();
  if (!state) return json({ ok: false, code: "pc_offline",
    message: "برنامج الكمبيوتر غير متصل بعد. افتحه ثم حدّث الصفحة." }, 503);
  const ageSec = Math.max(0,
    Math.floor((Date.now() - (state.updated_at_ms || 0)) / 1000));
  return json({ ok: true, supervisor: { name: sup.name },
    pc_online: ageSec <= 20, state_age_sec: ageSec,
    date: state.date, date_label: state.date_label,
    workers: state.workers || [], summary: state.summary || {} });
}

async function handleOp(env, body) {
  const sup = await authorize(env, body && body.initData);
  if (!sup) return denied();
  const requestId = String(body.request_id || "");
  if (!/^[A-Za-z0-9_-]{8,64}$/.test(requestId))
    return json({ ok: false, code: "bad_request",
      message: "طلب غير سليم." }, 400);
  if (!ACTIONS.includes(body.action))
    return json({ ok: false, code: "bad_request",
      message: "إجراء غير معروف." }, 400);
  const workerId = Number(body.worker_id);
  if (!Number.isInteger(workerId) || workerId < 1001 || workerId > 1100)
    return json({ ok: false, code: "bad_request",
      message: "رقم عامل غير سليم." }, 400);
  // لا فحص مسبق: الإدخال نفسه يمنع التكرار، وعند التعارض فقط
  // نقرأ العملية الموجودة ونعيد حالتها.
  const op = {
    request_id: requestId,
    action: body.action,
    worker_id: workerId,
    absent_scope: ["morning", "evening", "full"].includes(body.absent_scope)
      ? body.absent_scope : "",
    set_shift: [1, 2].includes(body.set_shift) ? body.set_shift : 0,
    reason: typeof body.reason === "string"
      ? body.reason.slice(0, 200) : "",
    undo_of: typeof body.undo_of === "string"
      ? body.undo_of.slice(0, 64) : "",
    supervisor_id: sup.id,
    supervisor_name: sup.name,
    created_at_ms: Date.now(),
    status: "pending",       // pending | claimed | done | failed
    result: null,
  };
  await ensureSchema(env);
  const inserted = await env.DB.prepare(
    "INSERT INTO ops (request_id, supervisor_id, payload, status, " +
    "created_at_ms) VALUES (?, ?, ?, 'pending', ?) " +
    "ON CONFLICT(request_id) DO NOTHING")
    .bind(requestId, sup.id, JSON.stringify(op), op.created_at_ms).run();
  if (!inserted.meta || !inserted.meta.changes) {
    const raced = await getOp(env, requestId);
    if (!raced || String(raced.supervisor_id) !== String(sup.id))
      return denied();
    return json({ ok: true, duplicate: true, op: publicOp(raced) });
  }
  return json({ ok: true, duplicate: false, op: publicOp(op) });
}

function publicOp(op) {
  return { request_id: op.request_id, status: op.status,
           result: op.result || null };
}

async function handleOpStatus(env, body) {
  const requestId = String((body && body.request_id) || "");
  if (!/^[A-Za-z0-9_-]{8,64}$/.test(requestId)) return denied();
  // التحقق وقراءة العملية معاً، ولا يخرج شيء قبل ثبوت الصلاحية.
  const [sup, op] = await Promise.all([
    authorize(env, body && body.initData),
    getOp(env, requestId),
  ]);
  if (!sup) return denied();
  if (!op || String(op.supervisor_id) !== String(sup.id)) return denied();
  return json({ ok: true, op: publicOp(op) });
}

// ربط برنامج الكمبيوتر مرة واحدة بكود ربط قصير العمر يضعه المدير
// في لوحة التحكم بنفسه؛ بعدها يتعرف البرنامج بسرّه الخاص المحلي.
async function handlePair(env, body) {
  const code = String((body && body.code) || "");
  const secret = String((body && body.secret) || "");
  if (!code || secret.length < 32)
    return json({ ok: false, code: "bad_request" }, 400);
  const pairing = await getJSON(env, "pairing");
  if (!pairing || pairing.used || Date.now() > (pairing.expires_at_ms || 0))
    return json({ ok: false, code: "pairing_closed",
      message: "كود الربط غير صالح أو منتهٍ." }, 403);
  if (!timingSafeEqual(await sha256Hex(code), pairing.code_hash || ""))
    return json({ ok: false, code: "pairing_bad",
      message: "كود الربط غير صحيح." }, 403);
  await kvPut(env, "pc_secret_hash", await sha256Hex(secret));
  pairing.used = true;
  await putJSON(env, "pairing", pairing);
  return json({ ok: true, message: "تم ربط برنامج الكمبيوتر بصفحة الحضور." });
}

// مزامنة البرنامج: يدفع الإعدادات وحالة اليوم ونتائج العمليات،
// ويستلم العمليات المعلقة لتنفيذها بمنطقه الحالي وحفظه المتحقق.
async function handlePcSync(env, body) {
  if (!(await pcAuthorized(env, body && body.secret)))
    return json({ ok: false, code: "denied" }, 403);
  await ensureSchema(env);
  const now = Date.now();
  const jobs = [];
  // الإعدادات والحالة كتابة واحدة مدمجة، وتحديث ذاكرة الخدمة
  // فوراً حتى تراهما الصفحة بلا قراءة تخزين.
  if (body.config && body.config.bot_id && body.state) {
    const state = Object.assign({}, body.state, { updated_at_ms: now });
    cachePut("config", body.config);
    cachePut("state", state);
    jobs.push(putJSONPair(env, "config", body.config, "state", state));
  } else if (body.config && body.config.bot_id) {
    cachePut("config", body.config);
    jobs.push(putJSON(env, "config", body.config));
  } else if (body.state) {
    const state = Object.assign({}, body.state, { updated_at_ms: now });
    cachePut("state", state);
    jobs.push(putJSON(env, "state", state));
  }
  for (const r of (body.results || []).slice(0, 50)) {
    const result = { ok: !!r.ok,
      message: String(r.message || "").slice(0, 500),
      undoable: !!r.undoable };
    jobs.push(env.DB.prepare(
      "UPDATE ops SET status = ?, result = ?, finished_at_ms = ? " +
      "WHERE request_id = ?")
      .bind(r.ok ? "done" : "failed", JSON.stringify(result),
            now, String(r.request_id || "")).run());
  }
  // الكتابات وقراءة العمليات المعلقة معاً لا متسلسلة.
  const rowsPromise = env.DB.prepare(
    "SELECT request_id, payload FROM ops WHERE status = 'pending' " +
    "OR (status = 'claimed' AND claimed_at_ms < ?) " +
    "ORDER BY created_at_ms LIMIT 20")
    .bind(now - CLAIM_EXPIRY_MS).all();
  const [, rows] = await Promise.all([Promise.all(jobs), rowsPromise]);
  const claims = await Promise.all((rows.results || []).map(row =>
    env.DB.prepare(
      "UPDATE ops SET status = 'claimed', claimed_at_ms = ? " +
      "WHERE request_id = ? AND (status = 'pending' OR " +
      "(status = 'claimed' AND claimed_at_ms < ?))")
      .bind(now, row.request_id, now - CLAIM_EXPIRY_MS).run()
      .then(claimed => claimed.meta && claimed.meta.changes
        ? JSON.parse(row.payload) : null)));
  const pending = claims.filter(Boolean);
  // التنظيف مرة كل دقيقة تقريباً لا في كل مزامنة.
  if (now % 60000 < 2000)
    await env.DB.prepare(
      "DELETE FROM ops WHERE finished_at_ms IS NOT NULL " +
      "AND finished_at_ms < ?").bind(now - OP_TTL_SEC * 1000).run();
  return json({ ok: true, ops: pending });
}

const handler = {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS")
      return new Response(null, { status: 204, headers: {
        "access-control-allow-origin": "https://zozoaooc.github.io",
        "access-control-allow-methods": "POST, OPTIONS",
        "access-control-allow-headers": "content-type",
        "access-control-max-age": "86400",
        "vary": "Origin",
      }});
    if (request.method === "GET" && url.pathname === "/health")
      return json({ ok: true, app: "mwzfeen2-attendance" });
    if (request.method === "GET" &&
        (url.pathname === "/" || url.pathname === "/index.html"))
      return new Response(PAGE_HTML, { headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        "content-security-policy":
          "default-src 'none'; script-src 'unsafe-inline' https://telegram.org; " +
          "style-src 'unsafe-inline' https://fonts.googleapis.com; " +
          "font-src https://fonts.gstatic.com; connect-src 'self'; " +
          "img-src data:; base-uri 'none'; form-action 'none'",
      }});
    if (request.method !== "POST")
      return json({ ok: false, code: "not_found" }, 404);
    let body = null;
    try {
      const text = await request.text();
      if (text.length > 16384) throw new Error("too large");
      body = JSON.parse(text);
    } catch (e) {
      return json({ ok: false, code: "bad_json" }, 400);
    }
    try {
      if (url.pathname === "/api/state") return await handleState(env, body);
      if (url.pathname === "/api/op") return await handleOp(env, body);
      if (url.pathname === "/api/op-status")
        return await handleOpStatus(env, body);
      if (url.pathname === "/api/pc/pair") return await handlePair(env, body);
      if (url.pathname === "/api/pc/sync") return await handlePcSync(env, body);
    } catch (e) {
      return json({ ok: false, code: "server_error",
        message: "حدث خطأ في الخدمة، لم يُسجل شيء. أعد المحاولة." }, 500);
    }
    return json({ ok: false, code: "not_found" }, 404);
  },
};
// PAGE_HTML يُحقن عند النشر من page.html (انظر deploy_official.py)
const PAGE_HTML = "<!DOCTYPE html>\n<html lang=\"ar\" dir=\"rtl\">\n<head>\n<meta charset=\"UTF-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1, viewport-fit=cover\">\n<title>حضور اليوم — موظفين 2</title>\n<script src=\"https://telegram.org/js/telegram-web-app.js\"></script>\n<style>\n  :root{\n    --indigo:#4f46e5;--indigo2:#6366f1;--violet:#7c3aed;--emerald:#059669;--amber:#d97706;\n    --red:#dc2626;--grey:#64748b;--ink:#0f172a;--muted:#64748b;--line:#e2e8f0;\n    --shadow:0 10px 28px #312e811a,0 2px 6px #312e8112;\n  }\n  *{box-sizing:border-box;margin:0;padding:0;-webkit-tap-highlight-color:transparent}\n  body{font-family:\"Tajawal\",\"Noto Kufi Arabic\",\"Segoe UI\",Tahoma,sans-serif;color:var(--ink);min-height:100vh;\n    background:linear-gradient(180deg,#eef0fe,#f8fafc 300px);padding:16px 11px 110px}\n  button{font-family:inherit;cursor:pointer}\n  button:focus-visible,input:focus-visible{outline:2.5px solid var(--indigo2);outline-offset:2px}\n  @media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}\n\n  .top{display:flex;align-items:center;gap:11px}\n  .logo{width:46px;height:46px;flex:none;border-radius:14px;display:flex;align-items:center;justify-content:center;\n    background:linear-gradient(145deg,var(--indigo2),var(--violet));box-shadow:0 10px 22px #4f46e54d,inset 0 1px 0 #ffffff55}\n  .logo svg{width:25px;height:25px;stroke:#fff}\n  h1{font-size:23px;font-weight:900;line-height:1.15}\n  .date{color:var(--muted);font-size:12.5px;font-weight:500}\n  .trial{margin-top:12px;display:flex;align-items:center;gap:8px;background:#fef3c7;border:1px solid #f59e0b66;\n    color:#92400e;border-radius:12px;padding:8px 11px;font-size:12px;font-weight:800}\n  .trial svg{width:15px;height:15px;flex:none;stroke:#92400e}\n\n  .summary{margin-top:13px;background:#fff;border:1px solid #e6e8fb;border-radius:20px;padding:14px 16px;box-shadow:var(--shadow)}\n  .sum-head{display:flex;align-items:baseline;justify-content:space-between}\n  .sum-head b{font-size:15px;font-weight:900}\n  .sum-head .pct{font-size:22px;font-weight:900;color:var(--indigo);font-variant-numeric:tabular-nums}\n  .bar{height:12px;border-radius:99px;background:#e8eaf6;overflow:hidden;margin:9px 0 12px;box-shadow:inset 0 1px 3px #312e8126}\n  .bar i{display:block;height:100%;width:0;border-radius:99px;\n    background:linear-gradient(90deg,var(--emerald),#34d399 70%,#a3e635);\n    transition:width .8s cubic-bezier(.22,1,.36,1)}\n  .counts{display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;text-align:center}\n  .count{border-radius:13px;padding:8px 2px}\n  .count b{display:block;font-size:21px;font-weight:900;line-height:1.15;font-variant-numeric:tabular-nums}\n  .count span{font-size:11.5px;font-weight:800}\n  .count.g{background:#d1fae5;color:#065f46}.count.o{background:#fef3c7;color:#92400e}.count.r{background:#fee2e2;color:#991b1b}\n\n  /* صفحات قوائم الانتظار */\n  .pages{display:grid;grid-template-columns:1fr 1fr 1fr;gap:7px;margin-top:14px}\n  .pages button{min-height:58px;border-radius:17px;border:1.5px solid #d7daf3;background:#fff;color:#475569;\n    font-size:15px;font-weight:900;display:flex;align-items:center;justify-content:center;gap:7px;\n    transition:all .25s;box-shadow:0 4px 14px #312e810f;position:relative}\n  .pages button svg{width:20px;height:20px}\n  .pages button .n{min-width:25px;height:25px;padding:0 6px;border-radius:99px;background:#eef0fe;color:var(--indigo);\n    font-size:13px;font-weight:900;display:inline-flex;align-items:center;justify-content:center;font-variant-numeric:tabular-nums}\n  .pages button:active{transform:scale(.96)}\n  .pages button.on{color:#fff;border-color:transparent}\n  .pages button.on .n{background:#ffffff30;color:#fff}\n  .pages button[data-page=\"entry\"].on{background:linear-gradient(145deg,#10b981,var(--emerald));box-shadow:0 10px 22px #05966945}\n  .pages button[data-page=\"exit\"].on{background:linear-gradient(145deg,var(--indigo2),var(--indigo));box-shadow:0 10px 22px #4f46e545}\n  .pages button[data-page=\"done\"].on{background:linear-gradient(145deg,#64748b,#334155);box-shadow:0 10px 22px #33415545}\n  .page-hint{margin-top:9px;text-align:center;color:var(--muted);font-size:12px;font-weight:700}\n\n  .search-wrap{position:relative;margin-top:11px}\n  .search-wrap svg{position:absolute;right:14px;top:50%;transform:translateY(-50%);width:19px;height:19px;stroke:var(--muted);pointer-events:none}\n  .search{width:100%;min-height:52px;background:#fff;border:2px solid transparent;border-radius:15px;\n    padding:12px 43px 12px 13px;font-size:15px;font-family:inherit;color:var(--ink);outline:none;\n    box-shadow:var(--shadow);transition:border-color .2s}\n  .search::placeholder{color:#94a3b8}\n  .search:focus{border-color:var(--indigo2)}\n\n  .seg{display:flex;gap:4px;margin-top:9px;background:#e3e6f5;border-radius:14px;padding:4px}\n  .seg button{flex:1;min-height:44px;border:0;border-radius:10px;background:transparent;color:#5b6480;\n    font-size:13.5px;font-weight:800;transition:all .22s}\n  .seg button.on{background:#fff;color:var(--indigo);box-shadow:0 4px 12px #312e8126}\n  .seg button:active{transform:scale(.97)}\n\n  .list{margin-top:12px;display:grid;gap:7px}\n  .row{display:flex;align-items:center;gap:9px;background:#fff;border:1px solid #eceef7;border-radius:16px;\n    padding:8px 10px 8px 8px;box-shadow:0 4px 14px #312e810f;position:relative;overflow:hidden;\n    opacity:0;transform:translateY(10px);animation:rise .45s cubic-bezier(.22,1,.36,1) forwards;\n    transition:opacity .45s,transform .45s,height .45s,padding .45s,margin .45s}\n  .row::before{content:\"\";position:absolute;top:0;right:0;bottom:0;width:6px}\n  .row.pg-entry::before{background:linear-gradient(180deg,#f59e0b,var(--amber))}\n  .row.pg-exit::before{background:linear-gradient(180deg,#34d399,var(--emerald))}\n  .row.pg-done-out::before{background:linear-gradient(180deg,#94a3b8,var(--grey))}\n  .row.pg-done-absent::before{background:linear-gradient(180deg,#f87171,var(--red))}\n  .row.leaving{opacity:0!important;transform:translateX(-46px)!important}\n  @keyframes rise{to{opacity:1;transform:none}}\n  .num{flex:none;font-size:12px;font-weight:900;color:var(--indigo);background:#eef0fe;border-radius:9px;\n    padding:5px 7px;font-variant-numeric:tabular-nums}\n  .info{flex:1;min-width:0}\n  .name{font-size:14.5px;font-weight:800;display:flex;align-items:center;gap:6px}\n  .name .nm{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n  .p2{flex:none;font-size:10px;font-weight:900;color:#fff;border-radius:99px;padding:2px 8px;\n    background:linear-gradient(145deg,var(--violet),var(--indigo));box-shadow:0 3px 8px #7c3aed40}\n  .meta{font-size:11px;color:var(--muted);font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n  .meta .late{color:var(--amber);font-weight:800}\n  .meta .dur{color:var(--indigo);font-weight:800}\n  .st{flex:none;display:inline-flex;align-items:center;gap:5px;font-size:11.5px;font-weight:900;border-radius:999px;padding:4px 10px}\n  .st::before{content:\"\";width:6.5px;height:6.5px;border-radius:50%;background:currentColor}\n  .st-in{background:#d1fae5;color:#065f46}.st-out{background:#e2e8f0;color:#475569}\n  .st-none{background:#fef3c7;color:#92400e}.st-absent{background:#fee2e2;color:#991b1b}\n  .acts{flex:none;display:flex;gap:5px}\n  .acts button{min-width:52px;min-height:46px;padding:6px 6px;border-radius:11px;border:0;font-size:12.5px;font-weight:900;\n    color:#fff;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:1px;\n    transition:transform .14s,opacity .2s}\n  .acts button svg{width:16px;height:16px}\n  .acts button:active{transform:scale(.94)}\n  .acts .wide{min-width:74px;flex-direction:row;gap:6px;font-size:14px}\n  .acts .wide svg{width:18px;height:18px}\n  .a-entry{background:linear-gradient(145deg,#10b981,var(--emerald));box-shadow:0 5px 12px #05966938}\n  .a-exit{background:linear-gradient(145deg,#475569,#1e293b);box-shadow:0 5px 12px #1e293b30}\n  .a-absent{background:linear-gradient(145deg,#ef4444,var(--red));box-shadow:0 5px 12px #dc262638}\n\n  .empty{text-align:center;padding:38px 18px;background:#fff;border:2px dashed #c7cbf0;border-radius:20px}\n  .empty svg{width:54px;height:54px;stroke:var(--emerald);margin-bottom:9px}\n  .empty b{display:block;font-size:16px}\n  .empty span{color:var(--muted);font-size:12.5px;font-weight:600}\n  .foot{color:#7c84a3;font-size:11.5px;line-height:1.9;margin-top:15px;text-align:center;font-weight:500}\n  .payload{background:#1e1b4b;border-radius:13px;padding:11px;font-size:11.5px;direction:ltr;text-align:left;\n    word-break:break-all;display:none;margin-top:11px;color:#fde68a}\n\n  /* رسالة الانتقال مع التراجع */\n  .toast{position:fixed;right:11px;left:11px;bottom:calc(14px + env(safe-area-inset-bottom));z-index:30;\n    background:linear-gradient(145deg,#1e1b4b,#312e81);color:#fff;border-radius:17px;padding:12px 14px;\n    display:flex;align-items:center;gap:10px;box-shadow:0 18px 44px #1e1b4b66;\n    opacity:0;transform:translateY(24px);pointer-events:none;transition:all .38s cubic-bezier(.22,1,.36,1)}\n  .toast.show{opacity:1;transform:none;pointer-events:auto}\n  .toast .tic{flex:none;width:38px;height:38px;border-radius:12px;display:flex;align-items:center;justify-content:center;\n    background:#ffffff22;color:#fff}\n  .toast .tic svg{width:20px;height:20px}\n  .toast p{flex:1;font-size:13.5px;font-weight:800;line-height:1.55}\n  .toast p small{display:block;color:#c7d2fe;font-size:11.5px;font-weight:700}\n  .toast button{flex:none;min-height:44px;padding:8px 16px;border:0;border-radius:12px;background:#fbbf24;\n    color:#451a03;font-size:14px;font-weight:900;box-shadow:0 6px 16px #f59e0b55;transition:transform .14s}\n  .toast button:active{transform:scale(.95)}\n\n  .scrim{position:fixed;inset:0;background:#1e1b4b99;backdrop-filter:blur(3px);opacity:0;pointer-events:none;transition:opacity .28s;z-index:9}\n  .scrim.open{opacity:1;pointer-events:auto}\n  .sheet{position:fixed;right:0;left:0;bottom:0;z-index:10;transform:translateY(105%);transition:transform .38s cubic-bezier(.22,1,.36,1);\n    background:#fff;border-radius:28px 28px 0 0;padding:12px 16px calc(20px + env(safe-area-inset-bottom));\n    box-shadow:0 -24px 60px #1e1b4b59}\n  .sheet.open{transform:none}\n  .grab{width:44px;height:5px;border-radius:99px;background:#cbd5e1;margin:0 auto 16px}\n  .confirm-box{text-align:center;padding:4px}\n  .confirm-ic{width:72px;height:72px;margin:2px auto 13px;border-radius:23px;display:flex;align-items:center;justify-content:center;color:#fff}\n  .confirm-ic svg{width:36px;height:36px}\n  .confirm-box p{font-size:17px;font-weight:800;line-height:1.7}\n  .confirm-box p span{color:var(--indigo)}\n  .confirm-box .sub{color:var(--muted);font-size:12.5px;font-weight:600;margin-top:2px;line-height:1.8}\n  .confirm-row{display:grid;grid-template-columns:1fr 1.6fr;gap:10px;margin-top:17px}\n  .confirm-row button{min-height:54px;border-radius:15px;font-size:15.5px;font-weight:900;border:0;transition:transform .14s}\n  .confirm-row button:active{transform:scale(.97)}\n  .btn-back{background:#eef2f7;color:#334155}\n  .btn-go{background:linear-gradient(145deg,var(--indigo2),var(--indigo));color:#fff;box-shadow:0 10px 24px #4f46e545}\n\n  .gate{max-width:420px;margin:12vh auto 0;background:#fff;border:1px solid #e6e8fb;\n    border-radius:22px;padding:34px 24px;text-align:center;box-shadow:var(--shadow)}\n  .gate svg{width:56px;height:56px;stroke:var(--indigo);margin-bottom:12px}\n  .gate b{display:block;font-size:19px;font-weight:900;margin-bottom:8px}\n  .gate span{color:var(--muted);font-size:14px;font-weight:600;line-height:1.9}\n  .offline{margin-top:12px;display:none;align-items:center;gap:8px;background:#fee2e2;\n    border:1px solid #dc262655;color:#991b1b;border-radius:12px;padding:9px 12px;\n    font-size:12.5px;font-weight:800}\n  .offline.show{display:flex}\n  .scope-row{display:grid;grid-template-columns:1fr 1fr;gap:9px;margin-top:14px}\n  .scope-row button{min-height:52px;border-radius:14px;border:1.5px solid #d7daf3;\n    background:#fff;color:#334155;font-size:14.5px;font-weight:900;font-family:inherit}\n  .scope-row button.on{background:linear-gradient(145deg,var(--indigo2),var(--indigo));\n    color:#fff;border-color:transparent}\n  .reason{width:100%;margin-top:12px;min-height:50px;border:2px solid #e2e8f0;\n    border-radius:13px;padding:10px 13px;font-size:15px;font-family:inherit;outline:none}\n  .reason:focus{border-color:var(--indigo2)}\n  .btn-go:disabled{opacity:.45}\n</style>\n</head>\n<body>\n\n<svg width=\"0\" height=\"0\" style=\"position:absolute\">\n  <defs>\n    <symbol id=\"i-users\" viewBox=\"0 0 24 24\" fill=\"none\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><circle cx=\"9\" cy=\"8\" r=\"3.5\"/><path d=\"M2.5 20c.8-3.2 3.4-5 6.5-5s5.7 1.8 6.5 5\"/><path d=\"M16 4.6a3.5 3.5 0 0 1 0 6.8M18.5 15.3c1.6.7 2.7 2.2 3.1 4.7\"/></symbol>\n    <symbol id=\"i-search\" viewBox=\"0 0 24 24\" fill=\"none\" stroke-width=\"2.2\" stroke-linecap=\"round\"><circle cx=\"11\" cy=\"11\" r=\"7\"/><path d=\"m20.5 20.5-4.6-4.6\"/></symbol>\n    <symbol id=\"i-enter\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3\"/><path d=\"M3 12h11M10 7l5 5-5 5\"/></symbol>\n    <symbol id=\"i-exit\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M9 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h3\"/><path d=\"M21 12H10M14 7l-5 5 5 5\"/></symbol>\n    <symbol id=\"i-absent\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\" stroke-linecap=\"round\"><circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"m8.5 8.5 7 7M15.5 8.5l-7 7\"/></symbol>\n    <symbol id=\"i-done\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"m8 12.5 2.7 2.7L16 9.5\"/></symbol>\n    <symbol id=\"i-empty\" viewBox=\"0 0 24 24\" fill=\"none\" stroke-width=\"1.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"m8 12.5 2.7 2.7L16 9.5\"/></symbol>\n    <symbol id=\"i-lock\" viewBox=\"0 0 24 24\" fill=\"none\" stroke-width=\"1.8\" stroke-linecap=\"round\"><rect x=\"4.5\" y=\"10.5\" width=\"15\" height=\"9.5\" rx=\"2.5\"/><path d=\"M8 10.5V7.8a4 4 0 0 1 8 0v2.7\"/><circle cx=\"12\" cy=\"15.2\" r=\"1.4\" fill=\"currentColor\"/></symbol>\n  </defs>\n</svg>\n\n<div id=\"gate\" class=\"gate\">\n  <svg><use href=\"#i-lock\"/></svg>\n  <b id=\"gateTitle\">جارٍ التحقق…</b>\n  <span id=\"gateText\">لحظة واحدة</span>\n</div>\n\n<div id=\"app\" style=\"display:none\">\n<header class=\"top\">\n  <div class=\"logo\"><svg><use href=\"#i-users\"/></svg></div>\n  <div>\n    <h1>حضور اليوم</h1>\n    <div class=\"date\" id=\"dateLine\"></div>\n  </div>\n</header>\n\n<div class=\"offline\" id=\"offlineBar\">برنامج الكمبيوتر غير متصل الآن، فلا تسجيل حتى يتصل. حدّث الصفحة بعد فتحه.</div>\n\n<section class=\"summary\" aria-label=\"ملخص حضور اليوم\">\n  <div class=\"sum-head\"><b>نسبة الحضور اليوم</b><span class=\"pct\" id=\"pct\"><bdi>0%</bdi></span></div>\n  <div class=\"bar\" role=\"img\" id=\"barWrap\" aria-label=\"نسبة الحضور\"><i id=\"barFill\"></i></div>\n  <div class=\"counts\">\n    <div class=\"count g\"><b id=\"cPresent\">0</b><span>حاضر</span></div>\n    <div class=\"count o\"><b id=\"cLate\">0</b><span>متأخر</span></div>\n    <div class=\"count r\"><b id=\"cAbsent\">0</b><span>لم يحضر</span></div>\n  </div>\n</section>\n\n<nav class=\"pages\" id=\"pages\" aria-label=\"صفحات الحضور\">\n  <button data-page=\"entry\" class=\"on\"><svg><use href=\"#i-enter\"/></svg>الدخول <span class=\"n\" id=\"nEntry\">0</span></button>\n  <button data-page=\"exit\"><svg><use href=\"#i-exit\"/></svg>الخروج <span class=\"n\" id=\"nExit\">0</span></button>\n  <button data-page=\"done\"><svg><use href=\"#i-done\"/></svg>انتهى <span class=\"n\" id=\"nDone\">0</span></button>\n</nav>\n<p class=\"page-hint\" id=\"pageHint\"></p>\n\n<div class=\"search-wrap\">\n  <svg><use href=\"#i-search\"/></svg>\n  <input class=\"search\" id=\"q\" type=\"search\" placeholder=\"ابحث برقم العامل أو اسمه…\" aria-label=\"بحث برقم العامل أو اسمه\">\n</div>\n\n<nav class=\"seg\" id=\"shifts\" aria-label=\"تصفية حسب الشفت\">\n  <button data-f=\"all\" class=\"on\">كل الشفتات</button>\n  <button data-f=\"1\">شفت واحد</button>\n  <button data-f=\"2\">شفتان</button>\n</nav>\n\n<main class=\"list\" id=\"list\"></main>\n<p class=\"foot\">كل عامل يظهر في صفحة واحدة فقط: الدخول ثم الخروج ثم انتهى، وعامل الشفتين يرجع بعد خروج الظهر لصفحة الدخول للفترة الثانية.<br>\nشفت واحد <bdi>12–12</bdi>، شفتان <bdi>9–12</bdi> و<bdi>4–12</bdi>، والجمعة <bdi>2–12</bdi>، والسماح 10 دقائق. لا يُقال «تم» إلا بعد حفظ البرنامج على الكمبيوتر وتأكيده.</p>\n</div>\n\n<div class=\"toast\" id=\"toast\" role=\"status\">\n  <span class=\"tic\" id=\"toastIcon\"><svg><use href=\"#i-done\"/></svg></span>\n  <p id=\"toastText\"></p>\n  <button id=\"toastUndo\">تراجع</button>\n</div>\n\n<div class=\"scrim\" id=\"scrim\"></div>\n<div class=\"sheet\" id=\"sheet\" role=\"dialog\" aria-modal=\"true\">\n  <div class=\"grab\"></div>\n  <div id=\"sheetBody\"></div>\n</div>\n\n<script>\n\"use strict\";\nconst tg = window.Telegram && window.Telegram.WebApp;\nif (tg) { tg.ready(); tg.expand(); }\nconst INIT_DATA = tg ? (tg.initData || \"\") : \"\";\nconst $ = id => document.getElementById(id);\nconst ACT = {entry:\"دخول\", exit:\"خروج\", absent:\"غياب\", undo:\"تراجع\"};\nconst ICON = {entry:\"#i-enter\", exit:\"#i-exit\", absent:\"#i-absent\", undo:\"#i-done\"};\nconst HINT = {\n  entry:\"من لم يُسجَّل دخولهم بعد — سجّل دخول العامل فيختفي وينتقل لصفحة الخروج\",\n  exit:\"الداخلون الآن بانتظار الخروج — سجّل خروج العامل فيختفي وينتقل لصفحة انتهى\",\n  done:\"من انتهى يومهم: خرجوا والغائبون، للمراجعة فقط\"\n};\nconst EMPTY = {\n  entry:[\"الكل دخل\",\"لا عامل بانتظار الدخول — انتقل لصفحة الخروج لمتابعة الداخلين\"],\n  exit:[\"لا أحد بالداخل\",\"كل من دخل خرج، أو لم يُسجَّل دخول أحد بعد\"],\n  done:[\"لا أحد انتهى بعد\",\"من يخرج أو يُسجَّل غائباً سيظهر هنا\"]\n};\nlet WORKERS = [], page = \"entry\", shiftF = \"all\", pcOnline = false;\nlet current = null, undoInfo = null, toastTimer = null, busy = false;\n\nfunction esc(s){return String(s==null?\"\":s).replace(/[&<>\"']/g,\n  c=>({\"&\":\"&amp;\",\"<\":\"&lt;\",\">\":\"&gt;\",'\"':\"&quot;\",\"'\":\"&#39;\"}[c]));}\nfunction shiftTxt(s){return s===1?\"شفت واحد\":(s===2?\"شفتان\":\"لم يُحدد شفته\");}\nconst API_BASE =\n  \"https://uobwbzunqwssjsgrojyb.supabase.co/functions/v1/mwzfeen2-attendance/\";\nasync function api(path, body){\n  const r = await fetch(API_BASE + path, {method:\"POST\",\n    headers:{\"content-type\":\"application/json\"},\n    body: JSON.stringify(Object.assign({initData: INIT_DATA}, body||{}))});\n  let data = null;\n  try { data = await r.json(); } catch(e) {}\n  return {status: r.status, data: data};\n}\nfunction showGate(title, text){\n  $(\"app\").style.display = \"none\";\n  $(\"gate\").style.display = \"\";\n  $(\"gateTitle\").textContent = title;\n  $(\"gateText\").textContent = text;\n}\nasync function loadState(first){\n  if (!INIT_DATA) {\n    showGate(\"هذه الصفحة للمشرفين المصرح لهم فقط\",\n      \"افتحها من زر «📱 صفحة الحضور» داخل بوت موظفين 2.\");\n    return;\n  }\n  let res;\n  try { res = await api(\"api/state\"); }\n  catch(e) {\n    if (first) showGate(\"تعذر الاتصال بالخدمة\", \"تحقق من النت ثم أعد فتح الصفحة.\");\n    return;\n  }\n  if (res.status === 403) {\n    showGate(\"هذه الصفحة للمشرفين المصرح لهم فقط\",\n      \"صلاحيتها يمنحها المدير من البوت.\");\n    return;\n  }\n  if (!res.data || !res.data.ok) {\n    if (first) showGate(\"برنامج الكمبيوتر غير متصل بعد\",\n      (res.data && res.data.message) || \"افتح البرنامج ثم أعد فتح الصفحة.\");\n    return;\n  }\n  WORKERS = res.data.workers || [];\n  pcOnline = !!res.data.pc_online;\n  $(\"gate\").style.display = \"none\";\n  $(\"app\").style.display = \"\";\n  $(\"dateLine\").textContent = res.data.date_label || \"\";\n  $(\"offlineBar\").classList.toggle(\"show\", !pcOnline);\n  render();\n}\nfunction summary(){\n  const present = WORKERS.filter(w=>w.entered).length;\n  const late = WORKERS.filter(w=>w.late).length;\n  const notYet = WORKERS.filter(w=>!w.entered).length;\n  const pct = WORKERS.length ? Math.round(present/WORKERS.length*100) : 0;\n  $(\"cPresent\").textContent = present;\n  $(\"cLate\").textContent = late;\n  $(\"cAbsent\").textContent = notYet;\n  $(\"pct\").innerHTML = \"<bdi>\"+pct+\"%</bdi>\";\n  $(\"barFill\").style.width = pct+\"%\";\n  $(\"nEntry\").textContent = WORKERS.filter(w=>w.page===\"entry\").length;\n  $(\"nExit\").textContent = WORKERS.filter(w=>w.page===\"exit\").length;\n  $(\"nDone\").textContent = WORKERS.filter(w=>w.page===\"done\").length;\n}\nfunction rowHTML(w){\n  const badge = (w.shift===2 && w.period===2 && w.page===\"entry\")\n    ? '<span class=\"p2\">الفترة الثانية</span>' : \"\";\n  const absentBadge = (w.page===\"entry\" && w.absent_scope===\"morning\")\n    ? '<span class=\"p2\">غائب صباحاً</span>' : \"\";\n  let meta = shiftTxt(w.shift), chip = \"\", acts = \"\";\n  if (w.page === \"entry\") {\n    if (w.period === 2 && w.out_at) meta += \" · خرج ظهراً <bdi>\"+esc(w.out_at)+\"</bdi>\";\n    if (w.status_text) meta += \" · \" + esc(w.status_text);\n    acts = '<button class=\"a-entry\" data-a=\"entry\" aria-label=\"دخول '+esc(w.name)+'\"><svg><use href=\"#i-enter\"/></svg>دخول</button>' +\n           '<button class=\"a-absent\" data-a=\"absent\" aria-label=\"غياب '+esc(w.name)+'\"><svg><use href=\"#i-absent\"/></svg>غياب</button>';\n  } else if (w.page === \"exit\") {\n    meta += \" · دخل <bdi>\"+esc(w.in_at||\"\")+\"</bdi>\" +\n      (w.late ? ' · <span class=\"late\">متأخر</span>' : \"\") +\n      (w.day_label ? \" · \" + esc(w.day_label) : \"\");\n    acts = '<button class=\"a-exit wide\" data-a=\"exit\" aria-label=\"خروج '+esc(w.name)+'\"><svg><use href=\"#i-exit\"/></svg>خروج</button>';\n  } else {\n    meta += \" · \" + esc(w.status_text || \"\");\n    if (w.in_at) meta += \" · دخل <bdi>\"+esc(w.in_at)+\"</bdi>\";\n    if (w.out_at) meta += \" · خرج <bdi>\"+esc(w.out_at)+\"</bdi>\";\n    if (w.late) meta += ' · <span class=\"late\">متأخر</span>';\n    chip = w.absent\n      ? '<span class=\"st st-absent\">غائب</span>'\n      : '<span class=\"st st-out\">'+esc(w.chip_text||\"خرج\")+'</span>';\n  }\n  const cls = w.page===\"done\" ? (w.absent?\"pg-done-absent\":\"pg-done-out\") : \"pg-\"+w.page;\n  return {cls: cls, html:\n    '<span class=\"num\"><bdi>'+w.id+'</bdi></span>' +\n    '<span class=\"info\"><span class=\"name\"><span class=\"nm\">'+esc(w.name)+'</span>'+badge+absentBadge+'</span>' +\n    '<span class=\"meta\" style=\"display:block\">'+meta+'</span></span>' +\n    chip + (acts ? '<span class=\"acts\">'+acts+'</span>' : \"\")};\n}\nfunction render(){\n  summary();\n  $(\"pageHint\").textContent = HINT[page];\n  const q = $(\"q\").value.trim(), list = $(\"list\");\n  list.innerHTML = \"\";\n  const rows = WORKERS.filter(w => w.page===page &&\n    (shiftF===\"all\" || String(w.shift)===shiftF) &&\n    (!q || w.name.includes(q) || String(w.id).includes(q)));\n  if (!rows.length) {\n    const e = q ? [\"لا عامل يطابق بحثك\",\"جرّب رقماً آخر أو امسح البحث والتصفية\"] : EMPTY[page];\n    list.innerHTML = '<div class=\"empty\"><svg><use href=\"#i-empty\"/></svg><b>'+e[0]+'</b><span>'+e[1]+'</span></div>';\n    return;\n  }\n  rows.forEach((w,i)=>{\n    const r = rowHTML(w);\n    const d = document.createElement(\"article\");\n    d.className = \"row \" + r.cls;\n    d.dataset.id = w.id;\n    d.style.animationDelay = (i*40)+\"ms\";\n    d.innerHTML = r.html;\n    d.querySelectorAll(\".acts button\").forEach(b =>\n      b.onclick = ()=>askConfirm(w, b.dataset.a));\n    list.appendChild(d);\n  });\n}\nfunction destination(w,a){\n  if (a===\"entry\") return \"صفحة الخروج\";\n  if (a===\"absent\") return \"صفحة انتهى\";\n  if (a===\"exit\" && w.shift===2 && w.period===1)\n    return \"صفحة الدخول للفترة الثانية\";\n  return \"صفحة انتهى\";\n}\nlet confirmChoice = {};\nfunction askConfirm(w,a){\n  if (!pcOnline) {\n    showToast(\"برنامج الكمبيوتر غير متصل، فلا تسجيل الآن.\", a, false);\n    return;\n  }\n  current = w;\n  confirmChoice = {};\n  let extra = \"\";\n  if (a===\"absent\" && w.shift===2 && w.period===1 && !w.entered) {\n    confirmChoice.absent_scope = \"morning\";\n    extra = '<div class=\"scope-row\" id=\"scopeRow\">' +\n      '<button data-scope=\"morning\" class=\"on\">غياب صباحي فقط</button>' +\n      '<button data-scope=\"full\">غياب اليوم كاملاً</button></div>';\n  } else if (a===\"absent\" && w.shift===2 && w.period===2) {\n    confirmChoice.absent_scope = \"evening\";\n  } else if (a===\"absent\") {\n    confirmChoice.absent_scope = \"full\";\n  }\n  if (a===\"entry\" && !w.shift) {\n    confirmChoice.set_shift = 1;\n    extra += '<div class=\"scope-row\" id=\"shiftRow\">' +\n      '<button data-shift=\"1\" class=\"on\">شفت واحد</button>' +\n      '<button data-shift=\"2\">شفتان</button></div>' +\n      '<p class=\"sub\">لم يُحدد شفته بعد: اختر شفته فيُحفظ ويُسجل دخوله</p>';\n  }\n  if (a===\"exit\" && w.early_exit) {\n    extra += '<input class=\"reason\" id=\"reasonInput\" type=\"text\" ' +\n      'placeholder=\"خرج قبل انتهاء دوامه — اكتب السبب (اختياري)\">';\n  }\n  $(\"sheetBody\").innerHTML =\n    '<div class=\"confirm-box\">' +\n    '<div class=\"confirm-ic a-'+a+'\"><svg><use href=\"'+ICON[a]+'\"/></svg></div>' +\n    '<p>تسجيل <span>'+ACT[a]+'</span> للعامل<br>'+esc(w.name)+' <bdi>('+w.id+')</bdi>؟</p>' +\n    '<p class=\"sub\">'+shiftTxt(w.shift)+\n      (w.shift===2 && w.period===2 ? \" · الفترة الثانية\" : \"\")+\n      '<br>سيختفي من هذه الصفحة وينتقل إلى '+destination(w,a)+'</p>' +\n    extra +\n    '<div class=\"confirm-row\">' +\n      '<button class=\"btn-back\" id=\"back\">رجوع</button>' +\n      '<button class=\"btn-go\" id=\"go\">تأكيد '+ACT[a]+'</button>' +\n    '</div></div>';\n  const scopeRow = $(\"scopeRow\");\n  if (scopeRow) scopeRow.onclick = e=>{\n    const b = e.target.closest(\"button\"); if (!b) return;\n    scopeRow.querySelectorAll(\"button\").forEach(x=>x.classList.remove(\"on\"));\n    b.classList.add(\"on\");\n    confirmChoice.absent_scope = b.dataset.scope;\n  };\n  const shiftRow = $(\"shiftRow\");\n  if (shiftRow) shiftRow.onclick = e=>{\n    const b = e.target.closest(\"button\"); if (!b) return;\n    shiftRow.querySelectorAll(\"button\").forEach(x=>x.classList.remove(\"on\"));\n    b.classList.add(\"on\");\n    confirmChoice.set_shift = Number(b.dataset.shift);\n  };\n  $(\"back\").onclick = closeSheet;\n  $(\"go\").onclick = ()=>submitOp(w, a);\n  $(\"scrim\").classList.add(\"open\");\n  $(\"sheet\").classList.add(\"open\");\n}\nfunction closeSheet(){\n  $(\"scrim\").classList.remove(\"open\");\n  $(\"sheet\").classList.remove(\"open\");\n}\nfunction newRequestId(){\n  if (window.crypto && crypto.randomUUID) return crypto.randomUUID();\n  return \"r\"+Date.now().toString(36)+Math.random().toString(36).slice(2,12);\n}\nasync function submitOp(w, a, undoOf){\n  if (busy) return;\n  busy = true;\n  const go = $(\"go\");\n  if (go) { go.disabled = true; go.textContent = \"جارٍ التسجيل…\"; }\n  const requestId = newRequestId();\n  const reasonEl = $(\"reasonInput\");\n  const body = {request_id: requestId, action: a, worker_id: w.id,\n    absent_scope: confirmChoice.absent_scope || \"\",\n    set_shift: confirmChoice.set_shift || 0,\n    reason: reasonEl ? reasonEl.value.trim() : \"\",\n    undo_of: undoOf || \"\"};\n  let res = null;\n  try { res = await api(\"api/op\", body); } catch(e) {}\n  if (!res || !res.data || !res.data.ok) {\n    busy = false;\n    closeSheet();\n    showToast((res && res.data && res.data.message) ||\n      \"تعذر إرسال العملية، لم يُسجل شيء. أعد المحاولة.\", a, false);\n    return;\n  }\n  // انتظار تأكيد برنامج الكمبيوتر: لا «تم» قبل حفظه المتحقق\n  const deadline = Date.now() + 45000;\n  while (Date.now() < deadline) {\n    await new Promise(r=>setTimeout(r, 350));\n    let st = null;\n    try { st = await api(\"api/op-status\", {request_id: requestId}); }\n    catch(e) {}\n    const op = st && st.data && st.data.op;\n    if (op && (op.status===\"done\" || op.status===\"failed\")) {\n      busy = false;\n      closeSheet();\n      const result = op.result || {};\n      if (op.status===\"done\" && result.ok) {\n        undoInfo = (a!==\"undo\" && result.undoable)\n          ? {worker: w, request_id: requestId} : null;\n        showToast(result.message || (\"تم تسجيل \"+ACT[a]+\" \"+w.name),\n                  a, !!undoInfo);\n      } else {\n        undoInfo = null;\n        showToast(result.message || \"لم يُسجل شيء.\", a, false);\n      }\n      loadState(false);\n      return;\n    }\n  }\n  busy = false;\n  closeSheet();\n  showToast(\"لم يصل تأكيد البرنامج بعد، فلا تعيد التسجيل. حدّث الصفحة بعد قليل لترى الحالة.\", a, false);\n  loadState(false);\n}\nfunction showToast(msg, a, withUndo){\n  $(\"toastText\").innerHTML = esc(msg) +\n    (withUndo ? \"<small>اضغط «تراجع» إن كانت الضغطة خاطئة</small>\" : \"\");\n  $(\"toastIcon\").innerHTML = '<svg><use href=\"'+(ICON[a]||\"#i-done\")+'\"/></svg>';\n  $(\"toastUndo\").style.display = withUndo ? \"\" : \"none\";\n  $(\"toast\").classList.add(\"show\");\n  clearTimeout(toastTimer);\n  toastTimer = setTimeout(()=>$(\"toast\").classList.remove(\"show\"), 8000);\n}\n$(\"toastUndo\").onclick = ()=>{\n  if (!undoInfo || busy) return;\n  const info = undoInfo;\n  undoInfo = null;\n  $(\"toast\").classList.remove(\"show\");\n  confirmChoice = {};\n  submitOp(info.worker, \"undo\", info.request_id);\n};\n$(\"scrim\").onclick = closeSheet;\n$(\"q\").oninput = render;\n$(\"pages\").onclick = e=>{\n  const b = e.target.closest(\"button\"); if (!b) return;\n  document.querySelectorAll(\"#pages button\").forEach(x=>x.classList.remove(\"on\"));\n  b.classList.add(\"on\");\n  page = b.dataset.page;\n  render();\n};\n$(\"shifts\").onclick = e=>{\n  const b = e.target.closest(\"button\"); if (!b) return;\n  document.querySelectorAll(\"#shifts button\").forEach(x=>x.classList.remove(\"on\"));\n  b.classList.add(\"on\");\n  shiftF = b.dataset.f;\n  render();\n};\nloadState(true);\nsetInterval(()=>{ if (!busy) loadState(false); }, 5000);\n</script>\n\n</body>\n</html>\n";

// ===== محوّل التخزين: عبارات D1 الثابتة في المنطق أعلاه =====
// تُترجم إلى PostgREST بمفتاح خدمة Supabase من بيئة الدالة.
const SB_URL = Deno.env.get("SUPABASE_URL") || "";
const SB_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
async function sb(path, opts = {}) {
  const res = await fetch(SB_URL + "/rest/v1/" + path, {
    method: opts.method || "GET",
    headers: {
      apikey: SB_KEY,
      authorization: "Bearer " + SB_KEY,
      "content-type": "application/json",
      prefer: opts.prefer || "return=representation",
    },
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch (e) {}
  if (!res.ok) throw new Error("storage " + res.status);
  return data;
}
const enc = encodeURIComponent;
function makeDb() {
  return {
    prepare(sql) {
      let params = [];
      const run = async () => {
        const s = sql.replace(/\s+/g, " ").trim();
        if (s.startsWith("CREATE TABLE")) return {rows: [], changes: 0};
        if (s.startsWith("SELECT key, value FROM kv")) {
          const rows = await sb("webapp_kv?key=in.(" +
            enc(params[0]) + "," + enc(params[1]) +
            ")&select=key,value");
          return {rows, changes: 0};
        }
        if (s.startsWith("INSERT INTO kv (key, value) VALUES (?, ?),")) {
          await sb("webapp_kv?on_conflict=key", {method: "POST",
            prefer: "resolution=merge-duplicates,return=minimal",
            body: [{key: params[0], value: params[1]},
                   {key: params[2], value: params[3]}]});
          return {rows: [], changes: 2};
        }
        if (s.startsWith("SELECT value FROM kv")) {
          const rows = await sb("webapp_kv?key=eq." + enc(params[0]) +
            "&select=value");
          return {rows, changes: 0};
        }
        if (s.startsWith("INSERT INTO kv")) {
          await sb("webapp_kv?on_conflict=key", {method: "POST",
            prefer: "resolution=merge-duplicates,return=minimal",
            body: {key: params[0], value: params[1]}});
          return {rows: [], changes: 1};
        }
        if (s.startsWith("SELECT payload, status, result FROM ops")) {
          const rows = await sb("webapp_ops?request_id=eq." +
            enc(params[0]) + "&select=payload,status,result");
          return {rows, changes: 0};
        }
        if (s.startsWith("INSERT INTO ops")) {
          const rows = await sb("webapp_ops?on_conflict=request_id",
            {method: "POST",
             prefer: "resolution=ignore-duplicates,return=representation",
             body: {request_id: params[0], supervisor_id: params[1],
                    payload: params[2], status: "pending",
                    created_at_ms: params[3]}});
          return {rows, changes: rows ? rows.length : 0};
        }
        if (s.startsWith("UPDATE ops SET status = ?, result = ?")) {
          const rows = await sb("webapp_ops?request_id=eq." +
            enc(params[3]), {method: "PATCH",
            body: {status: params[0], result: params[1],
                   finished_at_ms: params[2]}});
          return {rows, changes: rows ? rows.length : 0};
        }
        if (s.startsWith("SELECT request_id, payload FROM ops")) {
          const rows = await sb("webapp_ops?or=(status.eq.pending," +
            "and(status.eq.claimed,claimed_at_ms.lt." + params[0] +
            "))&select=request_id,payload&order=created_at_ms&limit=20");
          return {rows, changes: 0};
        }
        if (s.startsWith("UPDATE ops SET status = 'claimed'")) {
          const rows = await sb("webapp_ops?request_id=eq." +
            enc(params[1]) + "&or=(status.eq.pending," +
            "and(status.eq.claimed,claimed_at_ms.lt." + params[2] + "))",
            {method: "PATCH",
             body: {status: "claimed", claimed_at_ms: params[0]}});
          return {rows, changes: rows ? rows.length : 0};
        }
        if (s.startsWith("DELETE FROM ops")) {
          const rows = await sb("webapp_ops?finished_at_ms=not.is.null" +
            "&finished_at_ms=lt." + params[0], {method: "DELETE"});
          return {rows, changes: rows ? rows.length : 0};
        }
        throw new Error("unknown storage statement");
      };
      return {
        bind(...p) { params = p; return this; },
        async first() { const r = await run(); return r.rows[0] || null; },
        async all() { const r = await run(); return {results: r.rows}; },
        async run() { const r = await run();
                      return {meta: {changes: r.changes}}; },
      };
    },
  };
}
Deno.serve(async (request) => {
  // الدالة تُستدعى تحت /functions/v1/mwzfeen2-attendance/...
  // والمنطق يتوقع / و/api/... فنزيل بادئة اسم الدالة.
  const url = new URL(request.url);
  if (url.pathname.startsWith("/functions/v1/"))
    url.pathname = url.pathname.slice("/functions/v1".length);
  const prefix = "/mwzfeen2-attendance";
  if (url.pathname === prefix) url.pathname = "/";
  else if (url.pathname.startsWith(prefix + "/"))
    url.pathname = url.pathname.slice(prefix.length);
  const inner = new Request(url.toString(), request);
  return handler.fetch(inner, {DB: makeDb()});
});
