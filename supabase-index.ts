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
const ACTIONS = ["entry", "exit", "absent", "undo", "note", "scan", "cancel_last", "bulk"];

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
    workers: state.workers || [], summary: state.summary || {},
    dashboard: state.dashboard || null,
    center: state.center || null,
    summary_text: typeof state.summary_text === "string"
      ? state.summary_text : "",
    day_notes: Array.isArray(state.day_notes) ? state.day_notes : [] });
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
  // ملاحظة اليوم worker_id صفر، وملاحظة العامل برقمه، وبقية
  // الإجراءات برقم عامل حقيقي فقط.
  const workerOk = body.action === "note"
    ? (workerId === 0 || (workerId >= 1001 && workerId <= 1100))
    : body.action === "scan" || body.action === "bulk" ||
      body.action === "undo" ? (workerId === 0 ||
        (workerId >= 1001 && workerId <= 1100))
    : (workerId >= 1001 && workerId <= 1100);
  if (!Number.isInteger(workerId) || !workerOk)
    return json({ ok: false, code: "bad_request",
      message: "رقم عامل غير سليم." }, 400);
  // تحضير جماعي: مجموعة أرقام وإجراء واحد، بتأكيد واحد في
  // الصفحة وتراجع جماعي من البرنامج.
  const bulkAction = ["entry", "exit", "absent"].includes(
    body.bulk_action) ? body.bulk_action : "";
  const workerIds = [];
  if (body.action === "bulk") {
    for (const raw of (Array.isArray(body.worker_ids)
        ? body.worker_ids : [])) {
      const n = Number(raw);
      if (Number.isInteger(n) && n >= 1001 && n <= 1100 &&
          !workerIds.includes(n)) workerIds.push(n);
    }
    if (!bulkAction || !workerIds.length || workerIds.length > 100)
      return json({ ok: false, code: "bad_request",
        message: "حدّد مجموعة عمال وإجراءً جماعياً." }, 400);
  }
  const note = typeof body.note === "string"
    ? body.note.trim().slice(0, 500) : "";
  // مسح البطاقة: إطار كاميرا واحد يقرأه برنامج الكمبيوتر،
  // الرقم المطبوع فقط، بلا كيو آر. الصورة لا تخرج إلا للكمبيوتر.
  const image = typeof body.image === "string" ? body.image : "";
  if (body.action === "scan" &&
      !/^data:image\/(jpeg|png);base64,[A-Za-z0-9+/=]+$/.test(image) ||
      image.length > 450000)
    return json({ ok: false, code: "bad_request",
      message: "صورة المسح غير سليمة." }, 400);
  if (body.action === "note" && !note)
    return json({ ok: false, code: "bad_request",
      message: "اكتب الملاحظة أولاً." }, 400);
  const clientCreated = Number(body.client_created_at_ms);
  const clientCreatedAtMs = Number.isFinite(clientCreated) &&
      clientCreated > 0
    ? Math.min(Math.floor(clientCreated), Date.now() + 5 * 60 * 1000)
    : 0;
  // لا فحص مسبق: الإدخال نفسه يمنع التكرار، وعند التعارض فقط
  // نقرأ العملية الموجودة ونعيد حالتها.
  const op = {
    request_id: requestId,
    action: body.action,
    worker_id: workerId,
    worker_ids: workerIds,
    bulk_action: bulkAction,
    absent_scope: ["morning", "evening", "full"].includes(body.absent_scope)
      ? body.absent_scope : "",
    set_shift: [1, 2].includes(body.set_shift) ? body.set_shift : 0,
    reason: typeof body.reason === "string"
      ? body.reason.slice(0, 200) : "",
    note: note,
    image: body.action === "scan" ? image : "",
    offline: body.offline === true,
    client_created_at_ms: clientCreatedAtMs,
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
      undoable: !!r.undoable,
      worker_id: Number(r.worker_id) || 0,
      worker_name: String(r.worker_name || "").slice(0, 120) };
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
          "font-src https://fonts.gstatic.com; " +
          "connect-src 'self' https://uobwbzunqwssjsgrojyb.supabase.co; " +
          "img-src data: blob:; media-src 'self' blob:; " +
          "base-uri 'none'; form-action 'none'",
      }});
    if (request.method !== "POST")
      return json({ ok: false, code: "not_found" }, 404);
    let body = null;
    try {
      const text = await request.text();
      const maxBody = url.pathname === "/api/pc/sync" ? 2097152
      : url.pathname === "/api/op" ? 700000 : 16384;
      if (text.length > maxBody) throw new Error("too large");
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
const PAGE_HTML = "<!DOCTYPE html>\n<html lang=\"ar\" dir=\"rtl\">\n<head>\n<meta charset=\"UTF-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1, viewport-fit=cover\">\n<title>حضور اليوم — موظفين 2</title>\n<script src=\"https://telegram.org/js/telegram-web-app.js\"></script>\n<style>\n  :root{\n    --indigo:#4f46e5;--indigo2:#6366f1;--violet:#7c3aed;--emerald:#059669;--amber:#d97706;\n    --red:#dc2626;--grey:#64748b;--ink:#0f172a;--muted:#64748b;--line:#e2e8f0;\n    --shadow:0 10px 28px #312e811a,0 2px 6px #312e8112;\n  }\n  *{box-sizing:border-box;margin:0;padding:0;-webkit-tap-highlight-color:transparent}\n  body{font-family:\"Tajawal\",\"Noto Kufi Arabic\",\"Segoe UI\",Tahoma,sans-serif;color:var(--ink);min-height:100vh;\n    background:linear-gradient(180deg,#eef0fe,#f8fafc 300px);padding:16px 11px 110px}\n  button{font-family:inherit;cursor:pointer}\n  button:focus-visible,input:focus-visible{outline:2.5px solid var(--indigo2);outline-offset:2px}\n  @media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}\n\n  .top{display:flex;align-items:center;gap:11px}\n  .logo{width:46px;height:46px;flex:none;border-radius:14px;display:flex;align-items:center;justify-content:center;\n    background:linear-gradient(145deg,var(--indigo2),var(--violet));box-shadow:0 10px 22px #4f46e54d,inset 0 1px 0 #ffffff55}\n  .logo svg{width:25px;height:25px;stroke:#fff}\n  h1{font-size:23px;font-weight:900;line-height:1.15}\n  .date{color:var(--muted);font-size:12.5px;font-weight:500}\n  .trial{margin-top:12px;display:flex;align-items:center;gap:8px;background:#fef3c7;border:1px solid #f59e0b66;\n    color:#92400e;border-radius:12px;padding:8px 11px;font-size:12px;font-weight:800}\n  .trial svg{width:15px;height:15px;flex:none;stroke:#92400e}\n\n  .summary{margin-top:13px;background:#fff;border:1px solid #e6e8fb;border-radius:20px;padding:14px 16px;box-shadow:var(--shadow)}\n  .sum-head{display:flex;align-items:baseline;justify-content:space-between}\n  .sum-head b{font-size:15px;font-weight:900}\n  .sum-head .pct{font-size:22px;font-weight:900;color:var(--indigo);font-variant-numeric:tabular-nums}\n  .bar{height:12px;border-radius:99px;background:#e8eaf6;overflow:hidden;margin:9px 0 12px;box-shadow:inset 0 1px 3px #312e8126}\n  .bar i{display:block;height:100%;width:0;border-radius:99px;\n    background:linear-gradient(90deg,var(--emerald),#34d399 70%,#a3e635);\n    transition:width .8s cubic-bezier(.22,1,.36,1)}\n  .counts{display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;text-align:center}\n  .count{border-radius:13px;padding:8px 2px;font-family:inherit;cursor:pointer;width:100%}\n  .count b{display:block;font-size:21px;font-weight:900;line-height:1.15;font-variant-numeric:tabular-nums}\n  .count span{font-size:11.5px;font-weight:800}\n  .count.g{background:#d1fae5;color:#065f46}.count.o{background:#fef3c7;color:#92400e}.count.r{background:#fee2e2;color:#991b1b}\n\n  /* صفحات قوائم الانتظار */\n  .pages{display:grid;grid-template-columns:1fr 1fr 1fr;gap:7px;margin-top:14px}\n  .pages button{min-height:58px;border-radius:17px;border:1.5px solid #d7daf3;background:#fff;color:#475569;\n    font-size:15px;font-weight:900;display:flex;align-items:center;justify-content:center;gap:7px;\n    transition:all .25s;box-shadow:0 4px 14px #312e810f;position:relative}\n  .pages button svg{width:20px;height:20px}\n  .pages button .n{min-width:25px;height:25px;padding:0 6px;border-radius:99px;background:#eef0fe;color:var(--indigo);\n    font-size:13px;font-weight:900;display:inline-flex;align-items:center;justify-content:center;font-variant-numeric:tabular-nums}\n  .pages button:active{transform:scale(.96)}\n  .pages button.on{color:#fff;border-color:transparent}\n  .pages button.on .n{background:#ffffff30;color:#fff}\n  .pages button[data-page=\"entry\"].on{background:linear-gradient(145deg,#10b981,var(--emerald));box-shadow:0 10px 22px #05966945}\n  .pages button[data-page=\"exit\"].on{background:linear-gradient(145deg,var(--indigo2),var(--indigo));box-shadow:0 10px 22px #4f46e545}\n  .pages button[data-page=\"done\"].on{background:linear-gradient(145deg,#64748b,#334155);box-shadow:0 10px 22px #33415545}\n  .page-hint{margin-top:9px;text-align:center;color:var(--muted);font-size:12px;font-weight:700}\n\n  .search-wrap{position:relative;margin-top:11px}\n  .search-wrap svg{position:absolute;right:14px;top:50%;transform:translateY(-50%);width:19px;height:19px;stroke:var(--muted);pointer-events:none}\n  .search{width:100%;min-height:52px;background:#fff;border:2px solid transparent;border-radius:15px;\n    padding:12px 43px 12px 13px;font-size:15px;font-family:inherit;color:var(--ink);outline:none;\n    box-shadow:var(--shadow);transition:border-color .2s}\n  .search::placeholder{color:#94a3b8}\n  .search:focus{border-color:var(--indigo2)}\n\n  .seg{display:flex;gap:4px;margin-top:9px;background:#e3e6f5;border-radius:14px;padding:4px}\n  .seg button{flex:1;min-height:44px;border:0;border-radius:10px;background:transparent;color:#5b6480;\n    font-size:13.5px;font-weight:800;transition:all .22s}\n  .seg button.on{background:#fff;color:var(--indigo);box-shadow:0 4px 12px #312e8126}\n  .seg button:active{transform:scale(.97)}\n\n  .list{margin-top:12px;display:grid;gap:7px}\n  .row{display:flex;align-items:center;gap:9px;background:#fff;border:1px solid #eceef7;border-radius:16px;\n    padding:8px 10px 8px 8px;box-shadow:0 4px 14px #312e810f;position:relative;overflow:hidden;\n    opacity:0;transform:translateY(10px);animation:rise .45s cubic-bezier(.22,1,.36,1) forwards;\n    transition:opacity .45s,transform .45s,height .45s,padding .45s,margin .45s}\n  .row::before{content:\"\";position:absolute;top:0;right:0;bottom:0;width:6px}\n  .row.pg-entry::before{background:linear-gradient(180deg,#f59e0b,var(--amber))}\n  .row.pg-exit::before{background:linear-gradient(180deg,#34d399,var(--emerald))}\n  .row.pg-done-out::before{background:linear-gradient(180deg,#94a3b8,var(--grey))}\n  .row.pg-done-absent::before{background:linear-gradient(180deg,#f87171,var(--red))}\n  .row.leaving{opacity:0!important;transform:translateX(-46px)!important}\n  @keyframes rise{to{opacity:1;transform:none}}\n  .num{flex:none;font-size:12px;font-weight:900;color:var(--indigo);background:#eef0fe;border-radius:9px;\n    padding:5px 7px;font-variant-numeric:tabular-nums}\n  .info{flex:1;min-width:0}\n  .name{font-size:14.5px;font-weight:800;display:flex;align-items:center;gap:6px}\n  .name .nm{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n  .p2{flex:none;font-size:10px;font-weight:900;color:#fff;border-radius:99px;padding:2px 8px;\n    background:linear-gradient(145deg,var(--violet),var(--indigo));box-shadow:0 3px 8px #7c3aed40}\n  .meta{font-size:11px;color:var(--muted);font-weight:500;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n  .meta .late{color:var(--amber);font-weight:800}\n  .meta .dur{color:var(--indigo);font-weight:800}\n  .st{flex:none;display:inline-flex;align-items:center;gap:5px;font-size:11.5px;font-weight:900;border-radius:999px;padding:4px 10px}\n  .st::before{content:\"\";width:6.5px;height:6.5px;border-radius:50%;background:currentColor}\n  .st-in{background:#d1fae5;color:#065f46}.st-out{background:#e2e8f0;color:#475569}\n  .st-none{background:#fef3c7;color:#92400e}.st-absent{background:#fee2e2;color:#991b1b}\n  .acts{flex:none;display:flex;gap:5px}\n  .acts button{min-width:52px;min-height:46px;padding:6px 6px;border-radius:11px;border:0;font-size:12.5px;font-weight:900;\n    color:#fff;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:1px;\n    transition:transform .14s,opacity .2s}\n  .acts button svg{width:16px;height:16px}\n  .acts button:active{transform:scale(.94)}\n  .acts .wide{min-width:74px;flex-direction:row;gap:6px;font-size:14px}\n  .acts .wide svg{width:18px;height:18px}\n  .a-entry{background:linear-gradient(145deg,#10b981,var(--emerald));box-shadow:0 5px 12px #05966938}\n  .a-exit{background:linear-gradient(145deg,#475569,#1e293b);box-shadow:0 5px 12px #1e293b30}\n  .a-absent{background:linear-gradient(145deg,#ef4444,var(--red));box-shadow:0 5px 12px #dc262638}\n\n  .empty{text-align:center;padding:38px 18px;background:#fff;border:2px dashed #c7cbf0;border-radius:20px}\n  .empty svg{width:54px;height:54px;stroke:var(--emerald);margin-bottom:9px}\n  .empty b{display:block;font-size:16px}\n  .empty span{color:var(--muted);font-size:12.5px;font-weight:600}\n  .foot{color:#7c84a3;font-size:11.5px;line-height:1.9;margin-top:15px;text-align:center;font-weight:500}\n  .payload{background:#1e1b4b;border-radius:13px;padding:11px;font-size:11.5px;direction:ltr;text-align:left;\n    word-break:break-all;display:none;margin-top:11px;color:#fde68a}\n\n  /* رسالة الانتقال مع التراجع */\n  .toast{position:fixed;right:11px;left:11px;bottom:calc(14px + env(safe-area-inset-bottom));z-index:30;\n    background:linear-gradient(145deg,#1e1b4b,#312e81);color:#fff;border-radius:17px;padding:12px 14px;\n    display:flex;align-items:center;gap:10px;box-shadow:0 18px 44px #1e1b4b66;\n    opacity:0;transform:translateY(24px);pointer-events:none;transition:all .38s cubic-bezier(.22,1,.36,1)}\n  .toast.show{opacity:1;transform:none;pointer-events:auto}\n  .toast .tic{flex:none;width:38px;height:38px;border-radius:12px;display:flex;align-items:center;justify-content:center;\n    background:#ffffff22;color:#fff}\n  .toast .tic svg{width:20px;height:20px}\n  .toast p{flex:1;font-size:13.5px;font-weight:800;line-height:1.55}\n  .toast p small{display:block;color:#c7d2fe;font-size:11.5px;font-weight:700}\n  .toast button{flex:none;min-height:44px;padding:8px 16px;border:0;border-radius:12px;background:#fbbf24;\n    color:#451a03;font-size:14px;font-weight:900;box-shadow:0 6px 16px #f59e0b55;transition:transform .14s}\n  .toast button:active{transform:scale(.95)}\n\n  .scrim{position:fixed;inset:0;background:#1e1b4b99;backdrop-filter:blur(3px);opacity:0;pointer-events:none;transition:opacity .28s;z-index:9}\n  .scrim.open{opacity:1;pointer-events:auto}\n  .sheet{position:fixed;right:0;left:0;bottom:0;z-index:10;transform:translateY(105%);transition:transform .38s cubic-bezier(.22,1,.36,1);\n    background:#fff;border-radius:28px 28px 0 0;padding:12px 16px calc(20px + env(safe-area-inset-bottom));\n    box-shadow:0 -24px 60px #1e1b4b59}\n  .sheet.open{transform:none}\n  .grab{width:44px;height:5px;border-radius:99px;background:#cbd5e1;margin:0 auto 16px}\n  .confirm-box{text-align:center;padding:4px}\n  .confirm-ic{width:72px;height:72px;margin:2px auto 13px;border-radius:23px;display:flex;align-items:center;justify-content:center;color:#fff}\n  .confirm-ic svg{width:36px;height:36px}\n  .confirm-box p{font-size:17px;font-weight:800;line-height:1.7}\n  .confirm-box p span{color:var(--indigo)}\n  .confirm-box .sub{color:var(--muted);font-size:12.5px;font-weight:600;margin-top:2px;line-height:1.8}\n  .confirm-row{display:grid;grid-template-columns:1fr 1.6fr;gap:10px;margin-top:17px}\n  .confirm-row button{min-height:54px;border-radius:15px;font-size:15.5px;font-weight:900;border:0;transition:transform .14s}\n  .confirm-row button:active{transform:scale(.97)}\n  .btn-back{background:#eef2f7;color:#334155}\n  .btn-go{background:linear-gradient(145deg,var(--indigo2),var(--indigo));color:#fff;box-shadow:0 10px 24px #4f46e545}\n\n  .gate{max-width:420px;margin:12vh auto 0;background:#fff;border:1px solid #e6e8fb;\n    border-radius:22px;padding:34px 24px;text-align:center;box-shadow:var(--shadow)}\n  .gate svg{width:56px;height:56px;stroke:var(--indigo);margin-bottom:12px}\n  .gate b{display:block;font-size:19px;font-weight:900;margin-bottom:8px}\n  .gate span{color:var(--muted);font-size:14px;font-weight:600;line-height:1.9}\n  .offline{margin-top:12px;display:none;align-items:center;gap:8px;background:#fee2e2;\n    border:1px solid #dc262655;color:#991b1b;border-radius:12px;padding:9px 12px;\n    font-size:12.5px;font-weight:800}\n  .offline.show{display:flex}\n  .scope-row{display:grid;grid-template-columns:1fr 1fr;gap:9px;margin-top:14px}\n  .scope-row button{min-height:52px;border-radius:14px;border:1.5px solid #d7daf3;\n    background:#fff;color:#334155;font-size:14.5px;font-weight:900;font-family:inherit}\n  .scope-row button.on{background:linear-gradient(145deg,var(--indigo2),var(--indigo));\n    color:#fff;border-color:transparent}\n  .reason{width:100%;margin-top:12px;min-height:50px;border:2px solid #e2e8f0;\n    border-radius:13px;padding:10px 13px;font-size:15px;font-family:inherit;outline:none}\n  .reason:focus{border-color:var(--indigo2)}\n  .btn-go:disabled{opacity:.45}\n  .dash{margin-top:13px;background:linear-gradient(150deg,#1e1b4b,#312e81);color:#fff;\n    border-radius:20px;padding:15px 16px;box-shadow:var(--shadow)}\n  .dash h2{font-size:15px;font-weight:900}\n  .dash .sub2{color:#c7d2fe;font-size:11.5px;font-weight:700;margin-top:2px}\n  .dash-counts{display:grid;grid-template-columns:repeat(4,1fr);gap:7px;margin-top:11px;text-align:center}\n  .dash-counts div{background:#ffffff1c;border-radius:12px;padding:7px 2px}\n  .dash-counts b{display:block;font-size:18px;font-weight:900;font-variant-numeric:tabular-nums}\n  .dash-counts span{font-size:10.5px;font-weight:800;color:#c7d2fe}\n  .hourly{display:flex;align-items:flex-end;gap:4px;height:86px;margin-top:13px;direction:ltr;overflow:hidden;width:100%}\n  .hourly .col{flex:1 1 0;min-width:0;display:flex;flex-direction:column;align-items:center;justify-content:flex-end;height:100%;gap:3px;overflow:hidden}\n  .hourly .col i{display:block;width:100%;max-width:26px;border-radius:7px 7px 3px 3px;min-height:4px;\n    background:linear-gradient(180deg,#a78bfa,var(--indigo2))}\n  .hourly .col b{font-size:10px;font-variant-numeric:tabular-nums}\n  .hourly .col span{font-size:9px;color:#c7d2fe;font-variant-numeric:tabular-nums;white-space:nowrap}\n  .next-exit{margin-top:12px;background:#ffffff14;border:1px solid #ffffff2e;border-radius:14px;\n    padding:10px 12px;display:flex;align-items:center;gap:10px}\n  .next-exit .ne-info{flex:1;min-width:0}\n  .next-exit b{font-size:14px}\n  .next-exit small{display:block;color:#c7d2fe;font-size:11.5px;font-weight:700}\n  .countdown{font-size:19px;font-weight:900;color:#fbbf24;font-variant-numeric:tabular-nums;white-space:nowrap}\n  .tools-main{grid-template-columns:1fr 1fr}.tools-secondary{grid-template-columns:1fr 1fr 1fr}.tools-secondary button{font-size:12px}.tools{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:12px}\n  .tools button{min-height:52px;border-radius:15px;border:1.5px solid #d7daf3;background:#fff;\n    color:#312e81;font-size:13.5px;font-weight:900;box-shadow:0 4px 14px #312e810f;padding:6px}\n  .tools button.on{background:linear-gradient(145deg,#f59e0b,var(--amber));color:#fff;border-color:transparent}\n  .tools button:active{transform:scale(.97)}\n  .queue-bar{margin-top:11px;display:none;align-items:center;gap:9px;background:#fef3c7;\n    border:1px solid #f59e0b66;color:#92400e;border-radius:13px;padding:9px 12px;font-size:12.5px;font-weight:800}\n  .queue-bar.show{display:flex}\n  .queue-bar p{flex:1;line-height:1.6}\n  .queue-bar button{min-height:42px;padding:7px 14px;border:0;border-radius:11px;background:#f59e0b;color:#451a03;font-weight:900}\n  .panel{margin-top:12px;background:#fff;border:1px solid #e6e8fb;border-radius:20px;\n    padding:14px 15px;box-shadow:var(--shadow);display:none}\n  .panel.show{display:block}\n  .panel h2{font-size:16px;font-weight:900;margin-bottom:9px}\n  .panel .seg{margin:0 0 10px}\n  .citem{display:flex;align-items:center;gap:9px;background:#f8fafc;border:1px solid #eceef7;\n    border-radius:14px;padding:9px 11px;margin-top:7px;width:100%;text-align:right;font-family:inherit}\n  .citem .ci{flex:1;min-width:0}\n  .citem b{font-size:13.5px;display:block}\n  .citem small{color:var(--muted);font-size:11.5px;font-weight:600;line-height:1.6}\n  .citem .amt{font-weight:900;color:var(--red);font-variant-numeric:tabular-nums}\n  .deduct{margin-top:11px;background:#fef2f2;border-radius:14px;padding:11px;text-align:center}\n  .deduct b{font-size:21px;color:var(--red);font-variant-numeric:tabular-nums}\n  .deduct span{display:block;font-size:11.5px;font-weight:800;color:#991b1b}\n  .row{cursor:pointer}\n  .sheet{max-height:92vh;overflow-y:auto}\n  .whead{background:linear-gradient(150deg,#1e1b4b,#312e81);color:#fff;border-radius:19px;padding:15px}\n  .whead b{font-size:18px;font-weight:900}\n  .whead small{display:block;color:#c7d2fe;font-size:12px;font-weight:700;margin-top:3px;line-height:1.7}\n  .whead .chips{display:flex;gap:7px;flex-wrap:wrap;margin-top:10px}\n  .whead .chips span{background:#059669;border-radius:99px;padding:4px 11px;font-size:11.5px;font-weight:900}\n  .whead .chips span.amber{background:var(--amber)}\n  .wsec{margin-top:13px}\n  .wsec h3{font-size:14px;font-weight:900;color:var(--indigo);margin-bottom:7px}\n  .wsec .none{color:var(--muted);font-size:12.5px;font-weight:600}\n  .month{display:grid;grid-template-columns:repeat(7,1fr);gap:5px}\n  .month button{min-height:40px;border:0;border-radius:10px;font-size:12.5px;font-weight:900;\n    font-family:inherit;font-variant-numeric:tabular-nums;background:#e2e8f0;color:#475569}\n  .month button.present{background:#d1fae5;color:#065f46}\n  .month button.absent{background:#fee2e2;color:#991b1b}\n  .month button.leave{background:#ede9fe;color:#5b21b6}\n  .month button.late{background:#fef3c7;color:#92400e}\n  .month button.off{background:#f1f5f9;color:#94a3b8}\n  .month button.sel{outline:2.5px solid var(--indigo);outline-offset:1px}\n  .day-detail{margin-top:8px;background:#eef0fe;border-radius:11px;padding:9px 12px;\n    font-size:13px;font-weight:800;color:#312e81;min-height:40px}\n  .note-box{width:100%;min-height:64px;border:2px solid #e2e8f0;border-radius:13px;padding:10px 12px;\n    font-size:15px;font-family:inherit;outline:none;resize:vertical}\n  .note-box:focus{border-color:var(--indigo2)}\n  .sheet-actions{display:grid;grid-template-columns:1fr 1fr;gap:9px;margin-top:12px}\n  .sheet-actions button{min-height:52px;border-radius:14px;border:0;font-size:14.5px;font-weight:900}\n  .sheet-actions .one{grid-column:1/-1}\n  .scan-view{position:relative;background:#1e1b4b;border-radius:19px;overflow:hidden;min-height:210px;\n    display:flex;align-items:center;justify-content:center;color:#c7d2fe;text-align:center;padding:16px}\n  .scan-view video{position:absolute;inset:0;width:100%;height:100%;object-fit:cover}\n  .scan-frame{position:relative;z-index:2;border:3px solid #34d399;border-radius:16px;\n    width:78%;height:118px;display:flex;align-items:center;justify-content:center;\n    color:#fff;font-weight:900;text-shadow:0 1px 6px #000}\n  .scan-found{margin-top:12px;background:#ecfdf5;border:1.5px solid #6ee7b7;border-radius:15px;padding:12px}\n  .scan-found b{font-size:16px}\n  .scan-found small{display:block;color:#065f46;font-weight:700;font-size:12px;margin-top:2px}\n  .bulk-list{max-height:46vh;overflow:auto;display:grid;gap:7px;margin-top:10px}\n  .bulk-row{display:flex;align-items:center;gap:10px;background:#f8fafc;\n    border:1.5px solid #e2e8f0;border-radius:14px;padding:9px 11px;\n    width:100%;text-align:right;font-family:inherit}\n  .bulk-row .who{flex:1;min-width:0}\n  .bulk-row b{display:block;font-size:14.5px;white-space:nowrap;\n    overflow:hidden;text-overflow:ellipsis}\n  .bulk-row small{color:var(--grey);font-weight:700;font-size:11.5px}\n  .bulk-check{flex:none;width:27px;height:27px;border-radius:8px;\n    border:2px solid #cbd5e1;background:#fff;color:#fff;\n    display:flex;align-items:center;justify-content:center;\n    font-weight:900;font-size:16px}\n  .bulk-row.on{border-color:#6ee7b7;background:#ecfdf5}\n  .bulk-row.on .bulk-check{background:#059669;border-color:#059669}\n  .bulk-bar{margin-top:12px;background:linear-gradient(145deg,#312e81,#1e1b4b);\n    color:#fff;border-radius:17px;padding:13px 14px}\n  .bulk-bar b{font-size:16px}\n  .bulk-bar small{display:block;color:#c7d2fe;font-weight:700;\n    font-size:12px;margin-top:2px}\n  .summary-text{width:100%;min-height:150px;border:2px solid #e2e8f0;border-radius:13px;padding:11px;\n    font-size:14px;font-family:inherit;line-height:1.9;outline:none;resize:vertical;background:#f8fafc}\n</style>\n</head>\n<body>\n\n<svg width=\"0\" height=\"0\" style=\"position:absolute\">\n  <defs>\n    <symbol id=\"i-users\" viewBox=\"0 0 24 24\" fill=\"none\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><circle cx=\"9\" cy=\"8\" r=\"3.5\"/><path d=\"M2.5 20c.8-3.2 3.4-5 6.5-5s5.7 1.8 6.5 5\"/><path d=\"M16 4.6a3.5 3.5 0 0 1 0 6.8M18.5 15.3c1.6.7 2.7 2.2 3.1 4.7\"/></symbol>\n    <symbol id=\"i-search\" viewBox=\"0 0 24 24\" fill=\"none\" stroke-width=\"2.2\" stroke-linecap=\"round\"><circle cx=\"11\" cy=\"11\" r=\"7\"/><path d=\"m20.5 20.5-4.6-4.6\"/></symbol>\n    <symbol id=\"i-enter\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3\"/><path d=\"M3 12h11M10 7l5 5-5 5\"/></symbol>\n    <symbol id=\"i-exit\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M9 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h3\"/><path d=\"M21 12H10M14 7l-5 5 5 5\"/></symbol>\n    <symbol id=\"i-absent\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\" stroke-linecap=\"round\"><circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"m8.5 8.5 7 7M15.5 8.5l-7 7\"/></symbol>\n    <symbol id=\"i-done\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"m8 12.5 2.7 2.7L16 9.5\"/></symbol>\n    <symbol id=\"i-empty\" viewBox=\"0 0 24 24\" fill=\"none\" stroke-width=\"1.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"m8 12.5 2.7 2.7L16 9.5\"/></symbol>\n    <symbol id=\"i-lock\" viewBox=\"0 0 24 24\" fill=\"none\" stroke-width=\"1.8\" stroke-linecap=\"round\"><rect x=\"4.5\" y=\"10.5\" width=\"15\" height=\"9.5\" rx=\"2.5\"/><path d=\"M8 10.5V7.8a4 4 0 0 1 8 0v2.7\"/><circle cx=\"12\" cy=\"15.2\" r=\"1.4\" fill=\"currentColor\"/></symbol>\n  </defs>\n</svg>\n\n<div id=\"gate\" class=\"gate\">\n  <svg><use href=\"#i-lock\"/></svg>\n  <b id=\"gateTitle\">جارٍ التحقق…</b>\n  <span id=\"gateText\">لحظة واحدة</span>\n</div>\n\n<div id=\"app\" style=\"display:none\">\n<header class=\"top\">\n  <div class=\"logo\"><svg><use href=\"#i-users\"/></svg></div>\n  <div>\n    <h1>حضور اليوم</h1>\n    <div class=\"date\" id=\"dateLine\"></div>\n  </div>\n</header>\n\n<div class=\"offline\" id=\"offlineBar\">برنامج الكمبيوتر غير متصل الآن، فلا تسجيل حتى يتصل. حدّث الصفحة بعد فتحه.</div>\n\n<section class=\"summary\" aria-label=\"ملخص حضور اليوم\">\n  <div class=\"sum-head\"><b>نسبة الحضور اليوم</b><span class=\"pct\" id=\"pct\"><bdi>0%</bdi></span></div>\n  <div class=\"bar\" role=\"img\" id=\"barWrap\" aria-label=\"نسبة الحضور\"><i id=\"barFill\"></i></div>\n  <div class=\"counts\">\n    <button type=\"button\" class=\"count g\" id=\"statPresent\"><b id=\"cPresent\">0</b><span>حاضر</span></button>\n    <button type=\"button\" class=\"count o\" id=\"statLate\"><b id=\"cLate\">0</b><span>متأخر</span></button>\n    <button type=\"button\" class=\"count r\" id=\"statAbsent\"><b id=\"cAbsent\">0</b><span>لم يحضر</span></button>\n  </div>\n</section>\n\n<section class=\"dash\" id=\"dash\" aria-label=\"لوحة قيادة اليوم\">\n  <h2>لوحة قيادة اليوم</h2>\n  <div class=\"sub2\">حركة اليوم بالساعة والخروج القادم في نظرة واحدة</div>\n  <div class=\"dash-counts\">\n    <div><b id=\"dInside\">0</b><span>بالداخل</span></div>\n    <div><b id=\"dDone\">0</b><span>انتهى</span></div>\n    <div><b id=\"dAbsent\">0</b><span>غائب</span></div>\n    <div><b id=\"dLeave\">0</b><span>إجازة</span></div>\n  </div>\n  <div class=\"hourly\" id=\"hourly\" aria-label=\"حركة اليوم بالساعة\"></div>\n  <div class=\"next-exit\" id=\"nextExitBox\">\n    <div class=\"ne-info\"><b id=\"nextExitLabel\">الخروج القادم</b>\n    <small id=\"nextExitMeta\">لا خروج قادم مسجل الآن</small></div>\n    <span class=\"countdown\" id=\"nextExitCountdown\"></span>\n  </div>\n</section>\n\n<div class=\"queue-bar\" id=\"queueBar\">\n  <p id=\"queueText\"></p>\n  <button id=\"queueFlush\">إرسال الآن</button>\n</div>\n\n\n\n<nav class=\"pages\" id=\"pages\" aria-label=\"صفحات الحضور\">\n  <button data-page=\"entry\" class=\"on\"><svg><use href=\"#i-enter\"/></svg>الدخول <span class=\"n\" id=\"nEntry\">0</span></button>\n  <button data-page=\"exit\"><svg><use href=\"#i-exit\"/></svg>الخروج <span class=\"n\" id=\"nExit\">0</span></button>\n  <button data-page=\"done\"><svg><use href=\"#i-done\"/></svg>انتهى <span class=\"n\" id=\"nDone\">0</span></button>\n</nav>\n<p class=\"page-hint\" id=\"pageHint\"></p>\n\n<div class=\"search-wrap\">\n  <svg><use href=\"#i-search\"/></svg>\n  <input class=\"search\" id=\"q\" type=\"search\" placeholder=\"ابحث برقم العامل أو اسمه…\" aria-label=\"بحث برقم العامل أو اسمه\">\n</div>\n\n<nav class=\"tools tools-main\" aria-label=\"أدوات التحضير\">\n  <button id=\"scanBtn\">مسح بطاقة بالكاميرا</button>\n  <button id=\"quickBtn\" aria-pressed=\"false\">تحضير سريع: مطفي</button>\n  <button id=\"bulkBtn\">تحضير جماعي</button>\n</nav>\n\n<nav class=\"seg\" id=\"shifts\" aria-label=\"تصفية حسب الشفت\">\n  <button data-f=\"all\" class=\"on\">كل الشفتات</button>\n  <button data-f=\"1\">شفت واحد</button>\n  <button data-f=\"2\">شفتان</button>\n</nav>\n\n<main class=\"list\" id=\"list\"></main>\n<nav class=\"tools tools-secondary\" aria-label=\"أدوات إضافية\">\n  <button id=\"centerBtn\">مركز الإجازات والمخالفات</button>\n  <button id=\"dayNoteBtn\">ملاحظة لليوم</button>\n  <button id=\"shareBtn\">مشاركة ملخص اليوم</button>\n</nav>\n\n<section class=\"panel\" id=\"centerPanel\" aria-label=\"مركز الإجازات والمخالفات\">\n  <h2>مركز الإجازات والمخالفات</h2>\n  <nav class=\"seg\" id=\"centerTabs\">\n    <button data-tab=\"leaves\" class=\"on\">إجازات</button>\n    <button data-tab=\"violations\">مخالفات</button>\n  </nav>\n  <div id=\"centerList\"></div>\n  <div class=\"deduct\" id=\"deductBox\" style=\"display:none\">\n    <span>إجمالي خصومات الشهر</span><b id=\"deductTotal\">0</b>\n  </div>\n</section>\n\n<p class=\"foot\">اضغط صف أي عامل لعرض بطاقته وخريطة شهره وإجازاته ومخالفاته وملاحظاته.<br>\nكل عامل يظهر في صفحة واحدة فقط: الدخول ثم الخروج ثم انتهى، وعامل الشفتين يرجع بعد خروج الظهر لصفحة الدخول للفترة الثانية.<br>\nشفت واحد <bdi>12–12</bdi>، شفتان <bdi>9–12</bdi> و<bdi>4–12</bdi>، والجمعة <bdi>2–12</bdi>، والسماح 10 دقائق. لا يُقال «تم» إلا بعد حفظ البرنامج على الكمبيوتر وتأكيده.</p>\n</div>\n\n<div class=\"toast\" id=\"toast\" role=\"status\">\n  <span class=\"tic\" id=\"toastIcon\"><svg><use href=\"#i-done\"/></svg></span>\n  <p id=\"toastText\"></p>\n  <button id=\"toastUndo\">تراجع</button>\n</div>\n\n<div class=\"scrim\" id=\"scrim\"></div>\n<div class=\"sheet\" id=\"sheet\" role=\"dialog\" aria-modal=\"true\">\n  <div class=\"grab\"></div>\n  <div id=\"sheetBody\"></div>\n</div>\n\n<script>\n\"use strict\";\nconst tg = window.Telegram && window.Telegram.WebApp;\nif (tg) { tg.ready(); tg.expand(); }\nconst INIT_DATA = tg ? (tg.initData || \"\") : \"\";\nconst $ = id => document.getElementById(id);\nconst ACT = {entry:\"دخول\", exit:\"خروج\", absent:\"غياب\", undo:\"تراجع\", note:\"ملاحظة\", cancel_last:\"إلغاء آخر تحضيرة\", bulk:\"تحضير جماعي\"};\nconst ICON = {entry:\"#i-enter\", exit:\"#i-exit\", absent:\"#i-absent\", undo:\"#i-done\", note:\"#i-done\", cancel_last:\"#i-absent\", bulk:\"#i-users\"};\nconst QUEUE_KEY = \"mwzfeen2_offline_queue_v1\";\nconst QUICK_KEY = \"mwzfeen2_quick_mode_v1\";\nconst HINT = {\n  entry:\"من لم يُسجَّل دخولهم بعد — سجّل دخول العامل فيختفي وينتقل لصفحة الخروج\",\n  exit:\"الداخلون الآن بانتظار الخروج — سجّل خروج العامل فيختفي وينتقل لصفحة انتهى\",\n  done:\"من انتهى يومهم: خرجوا والغائبون، للمراجعة فقط\"\n};\nconst EMPTY = {\n  entry:[\"الكل دخل\",\"لا عامل بانتظار الدخول — انتقل لصفحة الخروج لمتابعة الداخلين\"],\n  exit:[\"لا أحد بالداخل\",\"كل من دخل خرج، أو لم يُسجَّل دخول أحد بعد\"],\n  done:[\"لا أحد انتهى بعد\",\"من يخرج أو يُسجَّل غائباً سيظهر هنا\"]\n};\nlet WORKERS = [], page = \"entry\", shiftF = \"all\", pcOnline = false;\nlet DASHBOARD = null, CENTER = null, SUMMARY_TEXT = \"\", DAY_NOTES = [];\nlet centerTab = \"leaves\", flushing = false, lastFlushAt = 0;\nlet quickMode = false;\ntry { quickMode = localStorage.getItem(QUICK_KEY) === \"1\"; } catch(e) {}\nlet current = null, undoInfo = null, toastTimer = null, busy = false;\n\nfunction esc(s){return String(s==null?\"\":s).replace(/[&<>\"']/g,\n  c=>({\"&\":\"&amp;\",\"<\":\"&lt;\",\">\":\"&gt;\",'\"':\"&quot;\",\"'\":\"&#39;\"}[c]));}\nfunction shiftTxt(s){return s===1?\"شفت واحد\":(s===2?\"شفتان\":\"لم يُحدد شفته\");}\nconst API_BASE =\n  \"https://uobwbzunqwssjsgrojyb.supabase.co/functions/v1/mwzfeen2-attendance/\";\nasync function api(path, body){\n  const r = await fetch(API_BASE + path, {method:\"POST\",\n    headers:{\"content-type\":\"application/json\"},\n    body: JSON.stringify(Object.assign({initData: INIT_DATA}, body||{}))});\n  let data = null;\n  try { data = await r.json(); } catch(e) {}\n  return {status: r.status, data: data};\n}\nfunction showGate(title, text){\n  $(\"app\").style.display = \"none\";\n  $(\"gate\").style.display = \"\";\n  $(\"gateTitle\").textContent = title;\n  $(\"gateText\").textContent = text;\n}\nasync function loadState(first){\n  if (!INIT_DATA) {\n    showGate(\"هذه الصفحة للمشرفين المصرح لهم فقط\",\n      \"افتحها من زر «📱 صفحة الحضور» داخل بوت موظفين 2.\");\n    return;\n  }\n  let res;\n  try { res = await api(\"api/state\"); }\n  catch(e) {\n    if (first) showGate(\"تعذر الاتصال بالخدمة\", \"تحقق من النت ثم أعد فتح الصفحة.\");\n    return;\n  }\n  if (res.status === 403) {\n    showGate(\"هذه الصفحة للمشرفين المصرح لهم فقط\",\n      \"صلاحيتها يمنحها المدير من البوت.\");\n    return;\n  }\n  if (!res.data || !res.data.ok) {\n    if (first) showGate(\"برنامج الكمبيوتر غير متصل بعد\",\n      (res.data && res.data.message) || \"افتح البرنامج ثم أعد فتح الصفحة.\");\n    return;\n  }\n  WORKERS = res.data.workers || [];\n  DASHBOARD = res.data.dashboard || null;\n  CENTER = res.data.center || null;\n  SUMMARY_TEXT = res.data.summary_text || \"\";\n  DAY_NOTES = res.data.day_notes || [];\n  pcOnline = !!res.data.pc_online;\n  $(\"gate\").style.display = \"none\";\n  $(\"app\").style.display = \"\";\n  $(\"dateLine\").textContent = res.data.date_label || \"\";\n  $(\"offlineBar\").classList.toggle(\"show\", !pcOnline);\n  render();\n  renderDashboard();\n  renderCenter();\n  updateQueueBar();\n  flushQueue();\n}\n\nfunction textOf(item){\n  if (item == null) return \"\";\n  if (typeof item === \"string\") return item;\n  const parts = [];\n  if (item.kind) parts.push(item.kind);\n  if (item.text) parts.push(item.text);\n  if (item.label) parts.push(item.label);\n  if (item.note) parts.push(item.note);\n  if (item.date) parts.push(item.date);\n  if (item.amount) parts.push(item.amount + \" ريال\");\n  return parts.join(\" · \") || JSON.stringify(item);\n}\nfunction hourLabel(h){\n  const n = Number(h);\n  if (!Number.isFinite(n)) return String(h == null ? \"\" : h);\n  const hh = ((Math.floor(n) % 24) + 24) % 24;\n  return hh + \":00\";\n}\nfunction nextExitDate(at){\n  if (!at) return null;\n  const s = String(at);\n  if (s.includes(\"T\") || s.includes(\"-\")) {\n    const d = new Date(s);\n    return isNaN(d) ? null : d;\n  }\n  const m = s.match(/(\\d{1,2}):(\\d{2})/);\n  if (!m) return null;\n  const d = new Date();\n  d.setHours(Number(m[1]), Number(m[2]), 0, 0);\n  return d;\n}\nfunction tickCountdown(){\n  const ne = DASHBOARD && DASHBOARD.next_exit;\n  const el = $(\"nextExitCountdown\");\n  if (!el) return;\n  if (!ne || !ne.at) { el.textContent = \"\"; return; }\n  const target = nextExitDate(ne.at);\n  if (!target) { el.textContent = String(ne.at); return; }\n  let diff = Math.floor((target - Date.now()) / 1000);\n  const past = diff < 0;\n  diff = Math.abs(diff);\n  const h = Math.floor(diff / 3600), m = Math.floor(diff % 3600 / 60),\n        sec = diff % 60;\n  const pad = n => String(n).padStart(2, \"0\");\n  el.textContent = (past ? \"منذ \" : \"بعد \") +\n    (h ? h + \":\" + pad(m) + \":\" + pad(sec) : m + \":\" + pad(sec));\n}\nfunction renderDashboard(){\n  const d = DASHBOARD || {};\n  const inside = d.inside != null ? d.inside\n    : WORKERS.filter(w=>w.page===\"exit\").length;\n  const done = d.done != null ? d.done\n    : WORKERS.filter(w=>w.page===\"done\" && !w.absent).length;\n  const absent = d.absent != null ? d.absent\n    : WORKERS.filter(w=>w.absent).length;\n  $(\"dInside\").textContent = inside;\n  $(\"dDone\").textContent = done;\n  $(\"dAbsent\").textContent = absent;\n  $(\"dLeave\").textContent = d.leave != null ? d.leave : 0;\n  const hourly = (Array.isArray(d.hourly) ? d.hourly : [])\n    .filter(x=>Number(x.count) > 0);\n  const max = Math.max(1, ...hourly.map(x=>Number(x.count) || 0));\n  $(\"hourly\").innerHTML = hourly.length ? hourly.map(x=>{\n    const c = Number(x.count) || 0;\n    return '<div class=\"col\" title=\"' + esc(hourLabel(x.hour)) + '\"><b>' + c +\n      '</b><i style=\"height:' + Math.max(6, Math.round(c / max * 52)) +\n      'px\"></i><span>' + esc(hourLabel(x.hour)) + '</span></div>';\n  }).join(\"\") : '<div class=\"col\"><span>لا حركة مسجلة بالساعة بعد</span></div>';\n  const ne = d.next_exit || null;\n  $(\"nextExitLabel\").textContent =\n    ne && ne.label ? ne.label : \"الخروج القادم\";\n  $(\"nextExitMeta\").textContent = ne\n    ? ((ne.count != null ? ne.count + \" عاملاً\" : \"\") +\n       (ne.at ? \" · \" + ne.at : \"\"))\n    : \"لا خروج قادم مسجل الآن\";\n  tickCountdown();\n}\nfunction renderCenter(){\n  const list = $(\"centerList\");\n  if (!list) return;\n  const c = CENTER || {};\n  const items = centerTab === \"leaves\"\n    ? (Array.isArray(c.leaves) ? c.leaves : [])\n    : (Array.isArray(c.violations) ? c.violations : []);\n  if (!items.length) {\n    list.innerHTML = '<p class=\"none\" style=\"color:var(--muted);font-size:12.5px;font-weight:700\">' +\n      (centerTab === \"leaves\" ? \"لا إجازات مسجلة\" : \"لا مخالفات مسجلة\") + '</p>';\n  } else {\n    list.innerHTML = \"\";\n    items.forEach(it=>{\n      const b = document.createElement(\"button\");\n      b.className = \"citem\";\n      const title = (it.name || \"\") +\n        (it.id ? \" (\" + it.id + \")\" : \"\");\n      b.innerHTML = '<span class=\"ci\"><b>' + esc(title || textOf(it)) +\n        '</b><small>' + esc(textOf(it)) + '</small></span>' +\n        (it.amount ? '<span class=\"amt\">' + esc(it.amount) + ' ريال</span>' : \"\");\n      b.onclick = ()=>{\n        const w = WORKERS.find(x=>String(x.id) === String(it.id));\n        if (w) openWorker(w);\n      };\n      list.appendChild(b);\n    });\n  }\n  const total = c.deduction_total;\n  $(\"deductBox\").style.display =\n    centerTab === \"violations\" && total != null ? \"\" : \"none\";\n  if (total != null) $(\"deductTotal\").textContent = total + \" ريال\";\n}\nfunction summary(){\n  const present = WORKERS.filter(w=>w.entered).length;\n  const late = WORKERS.filter(w=>w.late).length;\n  const notYet = WORKERS.filter(w=>!w.entered).length;\n  const pct = WORKERS.length ? Math.round(present/WORKERS.length*100) : 0;\n  $(\"cPresent\").textContent = present;\n  $(\"cLate\").textContent = late;\n  $(\"cAbsent\").textContent = notYet;\n  $(\"pct\").innerHTML = \"<bdi>\"+pct+\"%</bdi>\";\n  $(\"barFill\").style.width = pct+\"%\";\n  $(\"nEntry\").textContent = WORKERS.filter(w=>w.page===\"entry\").length;\n  $(\"nExit\").textContent = WORKERS.filter(w=>w.page===\"exit\").length;\n  $(\"nDone\").textContent = WORKERS.filter(w=>w.page===\"done\").length;\n}\nfunction rowHTML(w){\n  const badge = (w.shift===2 && w.period===2 && w.page===\"entry\")\n    ? '<span class=\"p2\">الفترة الثانية</span>' : \"\";\n  const absentBadge = (w.page===\"entry\" && w.absent_scope===\"morning\")\n    ? '<span class=\"p2\">غائب صباحاً</span>' : \"\";\n  let meta = shiftTxt(w.shift), chip = \"\", acts = \"\";\n  if (w.page === \"entry\") {\n    if (w.period === 2 && w.out_at) meta += \" · خرج ظهراً <bdi>\"+esc(w.out_at)+\"</bdi>\";\n    if (w.status_text) meta += \" · \" + esc(w.status_text);\n    acts = '<button class=\"a-entry\" data-a=\"entry\" aria-label=\"دخول '+esc(w.name)+'\"><svg><use href=\"#i-enter\"/></svg>دخول</button>' +\n           '<button class=\"a-absent\" data-a=\"absent\" aria-label=\"غياب '+esc(w.name)+'\"><svg><use href=\"#i-absent\"/></svg>غياب</button>';\n  } else if (w.page === \"exit\") {\n    meta += \" · دخل <bdi>\"+esc(w.in_at||\"\")+\"</bdi>\" +\n      (w.late ? ' · <span class=\"late\">متأخر</span>' : \"\") +\n      (w.day_label ? \" · \" + esc(w.day_label) : \"\");\n    acts = '<button class=\"a-exit wide\" data-a=\"exit\" aria-label=\"خروج '+esc(w.name)+'\"><svg><use href=\"#i-exit\"/></svg>خروج</button>';\n  } else {\n    meta += \" · \" + esc(w.status_text || \"\");\n    if (w.in_at) meta += \" · دخل <bdi>\"+esc(w.in_at)+\"</bdi>\";\n    if (w.out_at) meta += \" · خرج <bdi>\"+esc(w.out_at)+\"</bdi>\";\n    if (w.late) meta += ' · <span class=\"late\">متأخر</span>';\n    chip = w.absent\n      ? '<span class=\"st st-absent\">غائب</span>'\n      : '<span class=\"st st-out\">'+esc(w.chip_text||\"خرج\")+'</span>';\n  }\n  const cls = w.page===\"done\" ? (w.absent?\"pg-done-absent\":\"pg-done-out\") : \"pg-\"+w.page;\n  return {cls: cls, html:\n    '<span class=\"num\"><bdi>'+w.id+'</bdi></span>' +\n    '<span class=\"info\"><span class=\"name\"><span class=\"nm\">'+esc(w.name)+'</span>'+badge+absentBadge+'</span>' +\n    '<span class=\"meta\" style=\"display:block\">'+meta+'</span></span>' +\n    chip + (acts ? '<span class=\"acts\">'+acts+'</span>' : \"\")};\n}\nfunction render(){\n  summary();\n  $(\"pageHint\").textContent = HINT[page];\n  const q = $(\"q\").value.trim(), list = $(\"list\");\n  list.innerHTML = \"\";\n  const rows = WORKERS.filter(w => w.page===page &&\n    (shiftF===\"all\" || String(w.shift)===shiftF) &&\n    (!q || w.name.includes(q) || String(w.id).includes(q)));\n  if (!rows.length) {\n    const e = q ? [\"لا عامل يطابق بحثك\",\"جرّب رقماً آخر أو امسح البحث والتصفية\"] : EMPTY[page];\n    list.innerHTML = '<div class=\"empty\"><svg><use href=\"#i-empty\"/></svg><b>'+e[0]+'</b><span>'+e[1]+'</span></div>';\n    return;\n  }\n  rows.forEach((w,i)=>{\n    const r = rowHTML(w);\n    const d = document.createElement(\"article\");\n    d.className = \"row \" + r.cls;\n    d.dataset.id = w.id;\n    d.style.animationDelay = (i*40)+\"ms\";\n    d.innerHTML = r.html;\n    d.querySelectorAll(\".acts button\").forEach(b =>\n      b.onclick = e=>{ e.stopPropagation(); actOn(w, b.dataset.a); });\n    d.onclick = ()=>openWorker(w);\n    list.appendChild(d);\n  });\n}\n\nfunction defaultChoice(w, a){\n  const c = {};\n  if (a === \"absent\" && w.shift === 2 && w.period === 1 && !w.entered)\n    c.absent_scope = \"morning\";\n  else if (a === \"absent\" && w.shift === 2 && w.period === 2)\n    c.absent_scope = \"evening\";\n  else if (a === \"absent\") c.absent_scope = \"full\";\n  return c;\n}\nfunction actOn(w, a){\n  // وضع التحضير السريع الاختياري: ضغطة واحدة بلا تأكيد، مع تراجع\n  // بعد تأكيد الكمبيوتر. عامل بلا شفت يحتاج اختيار شفته فيبقى التأكيد.\n  if (quickMode && !(a === \"entry\" && !w.shift)) {\n    if (!pcOnline && navigator.onLine) {\n      showToast(\"برنامج الكمبيوتر غير متصل، فلا تسجيل الآن.\", a, false);\n      return;\n    }\n    confirmChoice = defaultChoice(w, a);\n    submitOp(w, a);\n    return;\n  }\n  askConfirm(w, a);\n}\nfunction monthClass(code){\n  const c = String(code || \"\").toLowerCase();\n  if ([\"present\",\"in\",\"entry\",\"حاضر\",\"دخول\"].includes(c)) return \"present\";\n  if ([\"absent\",\"غياب\",\"غائب\"].includes(c)) return \"absent\";\n  if ([\"leave\",\"إجازة\",\"اجازة\"].includes(c)) return \"leave\";\n  if ([\"late\",\"متأخر\",\"تأخير\"].includes(c)) return \"late\";\n  return \"off\";\n}\nfunction listHTML(items, empty){\n  if (!Array.isArray(items) || !items.length)\n    return '<p class=\"none\">' + empty + '</p>';\n  return items.map(it=>'<div class=\"citem\"><span class=\"ci\"><small>' +\n    esc(textOf(it)) + '</small></span></div>').join(\"\");\n}\nfunction openStatList(kind){\n  const defs = {\n    present: [\"الحاضرون\", w=>w.entered],\n    late: [\"المتأخرون\", w=>w.late],\n    absent: [\"من لم يحضر\", w=>!w.entered]};\n  const def = defs[kind] || defs.present;\n  const rows = WORKERS.filter(def[1]);\n  $(\"sheetBody\").innerHTML =\n    '<h3 style=\"font-size:16px;font-weight:900;margin-bottom:9px\">' +\n      def[0] + ' (' + rows.length + ')</h3>' +\n    (rows.length ? rows.map(w=>\n      '<button class=\"citem stat-row\" data-id=\"' + w.id + '\">' +\n      '<span class=\"ci\"><b>' + esc(w.name) + '</b><small>رقم ' + w.id +\n      ' · ' + shiftTxt(w.shift) +\n      (w.in_at ? ' · دخل ' + esc(w.in_at) : '') +\n      (w.out_at ? ' · خرج ' + esc(w.out_at) : '') +\n      (w.status_text ? ' · ' + esc(w.status_text) : '') +\n      '</small></span></button>').join(\"\")\n      : '<p class=\"none\">لا أحد في هذه الخانة الآن</p>') +\n    '<div class=\"sheet-actions\"><button class=\"btn-back one\" ' +\n      'id=\"statClose\">إغلاق</button></div>';\n  $(\"sheetBody\").querySelectorAll(\".stat-row\").forEach(b=>{\n    b.onclick = ()=>{\n      const w = WORKERS.find(x=>String(x.id) === b.dataset.id);\n      if (w) openWorker(w);\n    };\n  });\n  $(\"statClose\").onclick = closeSheet;\n  $(\"scrim\").classList.add(\"open\");\n  $(\"sheet\").classList.add(\"open\");\n}\nfunction openWorker(w){\n  const detail = w.detail || {};\n  const month = Array.isArray(detail.month) ? detail.month : [];\n  const status = w.page === \"exit\" ? \"داخل الآن\"\n    : w.page === \"done\" ? (w.absent ? \"غائب\" : \"انتهى يومه\")\n    : \"لم يدخل بعد\";\n  let acts = \"\";\n  if (w.page === \"entry\")\n    acts = '<button class=\"a-entry\" id=\"wEntry\">تسجيل دخول</button>' +\n           '<button class=\"a-absent\" id=\"wAbsent\">تسجيل غياب</button>';\n  else if (w.page === \"exit\")\n    acts = '<button class=\"a-exit one\" id=\"wExit\">تسجيل خروج</button>';\n  $(\"sheetBody\").innerHTML =\n    '<div class=\"whead\"><b>' + esc(w.name) + '</b>' +\n    '<small>رقم <bdi>' + w.id + '</bdi> · ' + shiftTxt(w.shift) +\n      (w.shift === 2 && w.period === 2 ? \" · الفترة الثانية\" : \"\") +\n      ' · ' + status + '</small>' +\n    '<div class=\"chips\">' +\n      (w.in_at ? '<span>دخل <bdi>' + esc(w.in_at) + '</bdi></span>' : \"\") +\n      (w.out_at ? '<span>خرج <bdi>' + esc(w.out_at) + '</bdi></span>' : \"\") +\n      (w.late ? '<span class=\"amber\">متأخر</span>' : \"\") +\n    '</div></div>' +\n    (w.last_op ? '<div class=\"sheet-actions\" style=\"margin-top:11px\">' +\n      '<button class=\"btn-back one\" id=\"wCancelLast\" ' +\n      'style=\"color:#b91c1c;border-color:#fecaca\">إلغاء آخر تحضيرة (' +\n      esc(w.last_op) + ')</button></div>' : \"\") +\n    '<div class=\"wsec\"><h3>خريطة الشهر</h3>' +\n    (month.length\n      ? '<div class=\"month\" id=\"monthMap\">' + month.map((d,i)=>\n          '<button data-i=\"' + i + '\" class=\"' + monthClass(d.code) +\n          '\" aria-label=\"يوم ' + esc(d.day) + '\">' + esc(d.day) +\n          '</button>').join(\"\") + '</div>' +\n        '<div class=\"day-detail\" id=\"dayDetail\">اضغط أي يوم لعرض حالته</div>'\n      : '<p class=\"none\">لا خريطة شهر مرسلة من البرنامج بعد</p>') +\n    '</div>' +\n    '<div class=\"wsec\"><h3>الإجازات</h3>' +\n      listHTML(detail.leaves, \"لا إجازات مسجلة\") + '</div>' +\n    '<div class=\"wsec\"><h3>المخالفات</h3>' +\n      listHTML(detail.violations, \"لا مخالفات مسجلة\") + '</div>' +\n    '<div class=\"wsec\"><h3>ملاحظات المشرف</h3>' +\n      listHTML(detail.notes, \"لا ملاحظات بعد\") +\n      '<textarea class=\"note-box\" id=\"workerNote\" ' +\n        'placeholder=\"اكتب ملاحظة لهذا العامل…\"></textarea>' +\n      '<div class=\"sheet-actions\"><button class=\"btn-go one\" ' +\n        'id=\"workerNoteGo\">حفظ الملاحظة</button></div></div>' +\n    (acts ? '<div class=\"sheet-actions\">' + acts + '</div>' : \"\") +\n    '<div class=\"sheet-actions\"><button class=\"btn-back one\" ' +\n      'id=\"wClose\">إغلاق</button></div>';\n  const map = $(\"monthMap\");\n  if (map) map.onclick = e=>{\n    const b = e.target.closest(\"button\"); if (!b) return;\n    map.querySelectorAll(\"button\").forEach(x=>x.classList.remove(\"sel\"));\n    b.classList.add(\"sel\");\n    const d = month[Number(b.dataset.i)] || {};\n    $(\"dayDetail\").textContent = \"يوم \" + d.day + \": \" +\n      (d.label || d.code || \"بلا حالة مسجلة\");\n  };\n  $(\"workerNoteGo\").onclick = ()=>{\n    const text = $(\"workerNote\").value.trim();\n    if (!text) { showToast(\"اكتب الملاحظة أولاً.\", \"note\", false); return; }\n    confirmChoice = {note: text};\n    submitOp(w, \"note\");\n  };\n  if ($(\"wCancelLast\")) $(\"wCancelLast\").onclick =\n    ()=>askConfirm(w, \"cancel_last\");\n  if ($(\"wEntry\")) $(\"wEntry\").onclick = ()=>actOn(w, \"entry\");\n  if ($(\"wAbsent\")) $(\"wAbsent\").onclick = ()=>actOn(w, \"absent\");\n  if ($(\"wExit\")) $(\"wExit\").onclick = ()=>actOn(w, \"exit\");\n  $(\"wClose\").onclick = closeSheet;\n  $(\"scrim\").classList.add(\"open\");\n  $(\"sheet\").classList.add(\"open\");\n}\nfunction openDayNote(){\n  $(\"sheetBody\").innerHTML =\n    '<div class=\"wsec\" style=\"margin-top:0\"><h3>ملاحظات اليوم</h3>' +\n    listHTML(DAY_NOTES, \"لا ملاحظات لليوم بعد\") +\n    '<textarea class=\"note-box\" id=\"dayNote\" ' +\n      'placeholder=\"اكتب ملاحظة لليوم كله…\"></textarea>' +\n    '<div class=\"sheet-actions\">' +\n      '<button class=\"btn-back\" id=\"dayNoteBack\">رجوع</button>' +\n      '<button class=\"btn-go\" id=\"dayNoteGo\">حفظ ملاحظة اليوم</button>' +\n    '</div></div>';\n  $(\"dayNoteBack\").onclick = closeSheet;\n  $(\"dayNoteGo\").onclick = ()=>{\n    const text = $(\"dayNote\").value.trim();\n    if (!text) { showToast(\"اكتب الملاحظة أولاً.\", \"note\", false); return; }\n    confirmChoice = {note: text};\n    submitOp({id: 0, name: \"اليوم\"}, \"note\");\n  };\n  $(\"scrim\").classList.add(\"open\");\n  $(\"sheet\").classList.add(\"open\");\n}\nlet scanStream = null, scanTimer = null, scanGen = 0;\nfunction stopScan(){\n  scanGen++;\n  if (scanTimer) { clearInterval(scanTimer); scanTimer = null; }\n  if (scanStream) {\n    scanStream.getTracks().forEach(t=>t.stop());\n    scanStream = null;\n  }\n}\nfunction digitsOnly(text){\n  return String(text || \"\")\n    .replace(/[٠-٩]/g, d=>\"٠١٢٣٤٥٦٧٨٩\".indexOf(d))\n    .replace(/[۰-۹]/g, d=>\"۰۱۲۳۴۵۶۷۸۹\".indexOf(d));\n}\nfunction findWorkerByText(text){\n  const found = digitsOnly(text).match(/\\d{4}/g) || [];\n  for (const f of found) {\n    const w = WORKERS.find(x=>String(x.id) === f);\n    if (w) return w;\n  }\n  return null;\n}\nfunction showScanFound(w){\n  // فور قراءة الرقم تُغلق نافذة المسح ويظهر العامل باسمه وشفته\n  // وحالته مع زر تأكيد التحضير المناسب وزر إلغاء، ولا تسجيل\n  // قبل التأكيد.\n  stopScan();\n  const a = w.page === \"entry\" ? \"entry\"\n    : w.page === \"exit\" ? \"exit\" : \"\";\n  const status = w.page === \"exit\" ? \"داخل الآن بانتظار الخروج\"\n    : w.page === \"done\" ? (w.absent ? \"غائب اليوم\" : \"انتهى يومه\")\n    : \"لم يُسجَّل دخوله بعد\";\n  $(\"sheetBody\").innerHTML =\n    '<h3 style=\"font-size:16px;font-weight:900;margin-bottom:9px\">' +\n      'قُرئت البطاقة</h3>' +\n    '<div class=\"scan-found\" style=\"margin-top:0\"><b>' + esc(w.name) +\n    ' <bdi>(' + w.id + ')</bdi></b><small>' + shiftTxt(w.shift) +\n    (w.shift === 2 && w.period === 2 ? \" · الفترة الثانية\" : \"\") +\n    ' · ' + status +\n    (w.in_at ? ' · دخل ' + esc(w.in_at) : \"\") +\n    (w.out_at ? ' · خرج ' + esc(w.out_at) : \"\") +\n    (w.late ? ' · متأخر' : \"\") +\n    '</small><small>تأكيد قبل التسجيل: لا تسجيل إلا بعد ضغطك.</small></div>' +\n    '<div class=\"sheet-actions\">' +\n    '<button class=\"btn-back\" id=\"scanCancel\">إلغاء</button>' +\n    (a ? '<button class=\"btn-go\" id=\"scanGo\">تأكيد ' + ACT[a] + '</button>'\n       : '<button class=\"btn-go\" id=\"scanCard\">عرض بطاقته</button>') +\n    '</div>' +\n    '<div class=\"sheet-actions\">' +\n    '<button class=\"btn-back one\" id=\"scanAgain\">مسح بطاقة أخرى</button>' +\n    '</div>';\n  $(\"scrim\").classList.add(\"open\");\n  $(\"sheet\").classList.add(\"open\");\n  if ($(\"scanGo\")) $(\"scanGo\").onclick = ()=>askConfirm(w, a);\n  if ($(\"scanCard\")) $(\"scanCard\").onclick = ()=>openWorker(w);\n  $(\"scanCancel\").onclick = closeSheet;\n  $(\"scanAgain\").onclick = openScan;\n}\nasync function startCamera(){\n  const msg = $(\"scanMsg\");\n  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {\n    msg.textContent = \"الكاميرا غير متاحة هنا، اكتب الرقم المطبوع يدوياً بالأسفل.\";\n    return;\n  }\n  try {\n    scanStream = await navigator.mediaDevices.getUserMedia(\n      {video: {facingMode: \"environment\"}, audio: false});\n  } catch(e) {\n    msg.textContent = \"لم تُفتح الكاميرا، اكتب الرقم المطبوع يدوياً بالأسفل.\";\n    return;\n  }\n  const video = $(\"scanVideo\");\n  if (!video) { stopScan(); return; }\n  video.srcObject = scanStream;\n  await video.play().catch(()=>{});\n  msg.textContent = \"وجّه الكاميرا إلى الرقم المطبوع على البطاقة \" +\n    \"داخل الإطار الأخضر…\";\n  // قراءة الرقم المطبوع فقط: بنص الكاميرا إن توفرت في الجهاز\n  // (بعض أندرويد)، وإلا يُلتقط إطار ويقرأه برنامج الكمبيوتر\n  // (آيفون لا يدعم TextDetector). بلا كيو آر نهائياً.\n  if (\"TextDetector\" in window) {\n    const detector = new window.TextDetector();\n    scanTimer = setInterval(async ()=>{\n      if (!scanStream || !video.videoWidth) return;\n      try {\n        const texts = await detector.detect(video);\n        const joined = texts.map(t=>t.rawValue || \"\").join(\" \");\n        const w = findWorkerByText(joined);\n        if (w) showScanFound(w);\n      } catch(e) {}\n    }, 700);\n    return;\n  }\n  scanViaPc(video, ++scanGen);\n}\nfunction captureScanFrame(video){\n  // قصّ منطقة الإطار الأخضر نفسها من إطار الكاميرا مع مراعاة\n  // object-fit: cover، فلا تدخل أرقام الخلفية في القراءة.\n  const view = video.parentElement.getBoundingClientRect();\n  const frame = video.parentElement.querySelector(\".scan-frame\")\n    .getBoundingClientRect();\n  const scale = Math.max(view.width / video.videoWidth,\n                         view.height / video.videoHeight);\n  const offX = (view.width - video.videoWidth * scale) / 2;\n  const offY = (view.height - video.videoHeight * scale) / 2;\n  let sx = (frame.left - view.left - offX) / scale;\n  let sy = (frame.top - view.top - offY) / scale;\n  let sw = frame.width / scale, sh = frame.height / scale;\n  sx = Math.max(0, sx); sy = Math.max(0, sy);\n  sw = Math.min(sw, video.videoWidth - sx);\n  sh = Math.min(sh, video.videoHeight - sy);\n  if (sw < 80 || sh < 40) return \"\";\n  const outW = Math.min(1000, Math.round(sw));\n  const canvas = document.createElement(\"canvas\");\n  canvas.width = outW;\n  canvas.height = Math.round(sh * outW / sw);\n  canvas.getContext(\"2d\").drawImage(video, sx, sy, sw, sh,\n                                    0, 0, canvas.width, canvas.height);\n  return canvas.toDataURL(\"image/jpeg\", 0.78);\n}\nasync function scanViaPc(video, gen){\n  const msg = $(\"scanMsg\");\n  while (gen === scanGen && scanStream) {\n    if (!video.videoWidth) {\n      await new Promise(r=>setTimeout(r, 400));\n      continue;\n    }\n    let image = \"\";\n    try { image = captureScanFrame(video); } catch(e) {}\n    if (!image) { await new Promise(r=>setTimeout(r, 600)); continue; }\n    const requestId = newRequestId();\n    let res = null;\n    try {\n      res = await api(\"api/op\", {request_id: requestId, action: \"scan\",\n        worker_id: 0, image: image, client_created_at_ms: Date.now()});\n    } catch(e) {}\n    if (gen !== scanGen || !scanStream) return;\n    if (!res || !res.data || !res.data.ok) {\n      if (msg) msg.textContent = \"تعذر إرسال صورة المسح، \" +\n        \"تحقق من النت أو اكتب الرقم يدوياً بالأسفل.\";\n      await new Promise(r=>setTimeout(r, 2500));\n      continue;\n    }\n    if (msg) msg.textContent = \"يقرأ البرنامج الرقم المطبوع… \" +\n      \"ثبّت البطاقة داخل الإطار.\";\n    const deadline = Date.now() + 20000;\n    let result = null;\n    while (gen === scanGen && scanStream && Date.now() < deadline) {\n      await new Promise(r=>setTimeout(r, 350));\n      let st = null;\n      try { st = await api(\"api/op-status\", {request_id: requestId}); }\n      catch(e) { break; }\n      const op = st && st.data && st.data.op;\n      if (op && (op.status === \"done\" || op.status === \"failed\")) {\n        result = op.result || {};\n        break;\n      }\n    }\n    if (gen !== scanGen || !scanStream) return;\n    if (result && result.ok && result.worker_id) {\n      let w = WORKERS.find(\n        x=>String(x.id) === String(result.worker_id));\n      if (!w) {\n        await loadState(false);\n        w = WORKERS.find(\n          x=>String(x.id) === String(result.worker_id));\n      }\n      if (w) { showScanFound(w); return; }\n      if (msg) msg.textContent = \"قُرئ الرقم \" + result.worker_id +\n        \" لكنه غير ظاهر في قائمة اليوم، حدّث الصفحة أو اكتبه يدوياً.\";\n      await new Promise(r=>setTimeout(r, 2500));\n      continue;\n    }\n    if (msg) msg.textContent = (result && result.message) ||\n      \"لم يُقرأ الرقم بعد، قرّب البطاقة وثبّتها داخل الإطار الأخضر…\";\n    await new Promise(r=>setTimeout(r, 500));\n  }\n}\nfunction openScan(){\n  stopScan();\n  $(\"sheetBody\").innerHTML =\n    '<h3 style=\"font-size:16px;font-weight:900;margin-bottom:9px\">' +\n      'مسح بطاقة العامل</h3>' +\n    '<div class=\"scan-view\"><video id=\"scanVideo\" playsinline muted></video>' +\n      '<div class=\"scan-frame\">الرقم المطبوع هنا</div></div>' +\n    '<p class=\"sub\" id=\"scanMsg\" style=\"color:var(--muted);font-size:12.5px;' +\n      'font-weight:700;margin-top:9px;line-height:1.8\">يُقرأ الرقم المطبوع فقط، ' +\n      'وتأكيدك لازم قبل أي تسجيل.</p>' +\n    '<div id=\"scanResult\"></div>' +\n    '<input class=\"reason\" id=\"scanManual\" inputmode=\"numeric\" ' +\n      'placeholder=\"أو اكتب رقم البطاقة يدوياً (1001–1100)\">' +\n    '<div class=\"sheet-actions\">' +\n      '<button class=\"btn-back\" id=\"scanBack\">رجوع</button>' +\n      '<button class=\"btn-go\" id=\"scanManualGo\">عرض العامل</button>' +\n    '</div>';\n  $(\"scanBack\").onclick = closeSheet;\n  $(\"scanManualGo\").onclick = ()=>{\n    const w = findWorkerByText($(\"scanManual\").value);\n    if (!w) {\n      showToast(\"لا عامل بهذا الرقم في قائمة اليوم.\", \"note\", false);\n      return;\n    }\n    showScanFound(w);\n  };\n  $(\"scrim\").classList.add(\"open\");\n  $(\"sheet\").classList.add(\"open\");\n  startCamera();\n}\nlet bulkAction = \"entry\", bulkSel = new Set(), bulkShiftF = \"all\";\nlet bulkQuery = \"\";\nfunction bulkEligible(){\n  const want = bulkAction === \"exit\" ? \"exit\" : \"entry\";\n  return WORKERS.filter(w=>w.page === want &&\n    (bulkShiftF === \"all\" || String(w.shift) === bulkShiftF));\n}\nfunction openBulk(){\n  bulkAction = page === \"exit\" ? \"exit\" : \"entry\";\n  bulkSel = new Set();\n  bulkShiftF = \"all\";\n  bulkQuery = \"\";\n  paintBulk();\n  $(\"scrim\").classList.add(\"open\");\n  $(\"sheet\").classList.add(\"open\");\n}\nfunction paintBulk(){\n  const rows = bulkEligible();\n  const verb = ACT[bulkAction];\n  $(\"sheetBody\").innerHTML =\n    '<h3 style=\"font-size:16px;font-weight:900;margin-bottom:4px\">' +\n      'إجراءات جماعية</h3>' +\n    '<p class=\"sub\" style=\"color:var(--muted);font-size:12.5px;' +\n      'font-weight:700\">حدّد مجموعة ونفّذ مرة واحدة بتأكيد واحد، ' +\n      'ولا يُسجَّل شيء قبل التأكيد.</p>' +\n    '<nav class=\"seg\" id=\"bulkActs\" style=\"margin-top:10px\">' +\n      [\"entry\", \"exit\", \"absent\"].map(a=>\n        '<button data-a=\"' + a + '\"' +\n        (a === bulkAction ? ' class=\"on\"' : \"\") + '>' +\n        ACT[a] + ' الكل</button>').join(\"\") +\n    '</nav>' +\n    '<div class=\"search-wrap\" style=\"margin-top:10px\">' +\n      '<svg><use href=\"#i-search\"/></svg>' +\n      '<input class=\"search\" id=\"bulkQ\" type=\"search\" ' +\n      'placeholder=\"إن لم تجد العامل اكتب اسمه أو رقمه واختره…\" ' +\n      'aria-label=\"بحث بالاسم أو الرقم لإضافة عامل للمجموعة\" ' +\n      'value=\"' + esc(bulkQuery) + '\"></div>' +\n    '<div id=\"bulkSearch\"></div>' +\n    '<nav class=\"seg\" id=\"bulkShifts\" style=\"margin-top:8px\">' +\n      '<button data-f=\"all\"' + (bulkShiftF === \"all\" ?\n        ' class=\"on\"' : \"\") + '>تحديد الكل</button>' +\n      '<button data-f=\"1\"' + (bulkShiftF === \"1\" ?\n        ' class=\"on\"' : \"\") + '>شفت واحد فقط</button>' +\n      '<button data-f=\"2\"' + (bulkShiftF === \"2\" ?\n        ' class=\"on\"' : \"\") + '>شفتان فقط</button>' +\n    '</nav>' +\n    '<div class=\"bulk-list\" id=\"bulkList\">' +\n    (rows.length ? rows.map(w=>\n      '<button class=\"bulk-row' + (bulkSel.has(w.id) ? \" on\" : \"\") +\n      '\" data-id=\"' + w.id + '\"><span class=\"who\"><b>' +\n      esc(w.name) + '</b><small><bdi>' + w.id + '</bdi> · ' +\n      shiftTxt(w.shift) +\n      (w.shift === 2 && w.period === 2 ? \" · الفترة الثانية\" : \"\") +\n      '</small></span><span class=\"bulk-check\">' +\n      (bulkSel.has(w.id) ? \"✓\" : \"\") + '</span></button>').join(\"\")\n      : '<p class=\"sub\" style=\"text-align:center;padding:14px;' +\n        'color:var(--muted);font-weight:700\">لا عامل يصلح لـ' +\n        verb + ' الآن.</p>') +\n    '</div>' +\n    '<div class=\"bulk-bar\"><b>تم تحديد ' + bulkSel.size +\n      ' عاملاً</b><small>لا يُسجَّل شيء قبل التأكيد، ' +\n      'ومع تراجع جماعي بعد التنفيذ.</small>' +\n      '<div class=\"sheet-actions\">' +\n      '<button class=\"btn-back\" id=\"bulkBack\">رجوع</button>' +\n      '<button class=\"btn-go\" id=\"bulkGo\"' +\n      (bulkSel.size ? \"\" : \" disabled\") + '>تأكيد ' + verb +\n      ' الكل</button></div></div>';\n  $(\"bulkActs\").onclick = e=>{\n    const b = e.target.closest(\"button\"); if (!b) return;\n    bulkAction = b.dataset.a;\n    bulkSel = new Set();\n    paintBulk();\n  };\n  $(\"bulkShifts\").onclick = e=>{\n    const b = e.target.closest(\"button\"); if (!b) return;\n    bulkShiftF = b.dataset.f;\n    bulkSel = new Set(bulkEligible().map(w=>w.id));\n    paintBulk();\n  };\n  $(\"bulkList\").onclick = e=>{\n    const b = e.target.closest(\".bulk-row\"); if (!b) return;\n    const id = Number(b.dataset.id);\n    if (bulkSel.has(id)) bulkSel.delete(id); else bulkSel.add(id);\n    paintBulk();\n  };\n  $(\"bulkBack\").onclick = closeSheet;\n  $(\"bulkGo\").onclick = confirmBulk;\n  $(\"bulkQ\").oninput = e=>{\n    bulkQuery = e.target.value;\n    paintBulkSearch();\n  };\n  paintBulkSearch();\n}\nfunction paintBulkSearch(){\n  const box = $(\"bulkSearch\");\n  if (!box) return;\n  const q = digitsOnly(bulkQuery).trim();\n  if (!q) { box.innerHTML = \"\"; return; }\n  const found = WORKERS.filter(w=>\n    w.name.includes(q) || String(w.id).includes(q)).slice(0, 8);\n  box.innerHTML = '<div class=\"bulk-list\" style=\"max-height:none\">' +\n    (found.length ? found.map(w=>{\n      const status = w.page === \"exit\" ? \"داخل الآن\"\n        : w.page === \"done\" ? (w.absent ? \"غائب\" : \"انتهى يومه\")\n        : \"لم يدخل بعد\";\n      return '<button class=\"bulk-row' +\n        (bulkSel.has(w.id) ? \" on\" : \"\") + '\" data-id=\"' + w.id +\n        '\"><span class=\"who\"><b>' + esc(w.name) +\n        '</b><small><bdi>' + w.id + '</bdi> · ' +\n        shiftTxt(w.shift) + ' · ' + status +\n        (bulkSel.has(w.id) ? \" · مضاف للمجموعة\" :\n          \" · اضغط لإضافته للمجموعة\") +\n        '</small></span><span class=\"bulk-check\">' +\n        (bulkSel.has(w.id) ? \"✓\" : \"+\") + '</span></button>';\n    }).join(\"\")\n    : '<p class=\"sub\" style=\"text-align:center;padding:10px;' +\n      'color:var(--muted);font-weight:700\">لا عامل يطابق «' +\n      esc(q) + '».</p>') + '</div>';\n  box.onclick = e=>{\n    const b = e.target.closest(\".bulk-row\"); if (!b) return;\n    const id = Number(b.dataset.id);\n    if (bulkSel.has(id)) bulkSel.delete(id); else bulkSel.add(id);\n    bulkQuery = \"\";\n    paintBulk();\n  };\n}\nfunction confirmBulk(){\n  if (!bulkSel.size) return;\n  if (!pcOnline && navigator.onLine) {\n    showToast(\"برنامج الكمبيوتر غير متصل، فلا تسجيل الآن.\",\n              \"bulk\", false);\n    return;\n  }\n  const chosen = WORKERS.filter(w=>bulkSel.has(w.id));\n  $(\"sheetBody\").innerHTML =\n    '<div class=\"confirm-box\">' +\n    '<div class=\"confirm-ic a-' + bulkAction + '\"><svg><use href=\"' +\n    ICON[bulkAction] + '\"/></svg></div>' +\n    '<p>تسجيل <span>' + ACT[bulkAction] + '</span> جماعياً لـ' +\n    chosen.length + ' عاملاً؟</p>' +\n    '<p class=\"sub\">' + chosen.map(w=>esc(w.name) +\n      ' <bdi>(' + w.id + ')</bdi>').join(\"، \") +\n    '<br>تأكيد واحد للمجموعة كلها، ولا «تم» إلا بعد حفظ ' +\n    'البرنامج على الكمبيوتر، والتراجع جماعي.</p>' +\n    '<div class=\"confirm-row\">' +\n    '<button class=\"btn-back\" id=\"bulkConfirmBack\">رجوع</button>' +\n    '<button class=\"btn-go\" id=\"go\">تأكيد ' + ACT[bulkAction] +\n    ' الكل</button></div></div>';\n  $(\"bulkConfirmBack\").onclick = paintBulk;\n  $(\"go\").onclick = submitBulk;\n}\nasync function submitBulk(){\n  if (busy) return;\n  busy = true;\n  const go = $(\"go\");\n  if (go) { go.disabled = true; go.textContent = \"جارٍ التسجيل…\"; }\n  const requestId = newRequestId();\n  const body = {request_id: requestId, action: \"bulk\", worker_id: 0,\n    worker_ids: [...bulkSel], bulk_action: bulkAction,\n    offline: !navigator.onLine, client_created_at_ms: Date.now()};\n  const w = {id: 0, name: \"المجموعة\"};\n  let res = null, netFail = false;\n  try { res = await api(\"api/op\", body); } catch(e) { netFail = true; }\n  if (netFail || !navigator.onLine && (!res || !res.data)) {\n    body.offline = true;\n    enqueueOffline(body, w, \"bulk\");\n    busy = false;\n    closeSheet();\n    showToast(\"حُفظت العملية الجماعية في طابور دون اتصال ولم \" +\n      \"تُسجل نهائياً بعد، وتُرسل عند عودة النت.\", \"bulk\", false);\n    return;\n  }\n  if (!res || !res.data || !res.data.ok) {\n    busy = false;\n    closeSheet();\n    showToast((res && res.data && res.data.message) ||\n      \"تعذر إرسال العملية الجماعية، لم يُسجل شيء. أعد المحاولة.\",\n      \"bulk\", false);\n    return;\n  }\n  const outcome = await pollOp(requestId, w, \"bulk\");\n  busy = false;\n  closeSheet();\n  if (outcome === \"offline\") {\n    body.offline = true;\n    enqueueOffline(body, w, \"bulk\");\n    showToast(\"انقطع النت قبل تأكيد الكمبيوتر، فالعملية الجماعية \" +\n      \"في الطابور ولم تُسجل نهائياً بعد.\", \"bulk\", false);\n    return;\n  }\n  loadState(false);\n}\nfunction openShare(){\n  const text = SUMMARY_TEXT ||\n    \"لا ملخص مرسل من البرنامج بعد.\";\n  $(\"sheetBody\").innerHTML =\n    '<h3 style=\"font-size:16px;font-weight:900;margin-bottom:9px\">' +\n      'ملخص اليوم</h3>' +\n    '<textarea class=\"summary-text\" id=\"summaryText\" readonly>' +\n      esc(text) + '</textarea>' +\n    '<div class=\"sheet-actions\">' +\n      '<button class=\"btn-go\" id=\"shareGo\">مشاركة</button>' +\n      '<button class=\"btn-back\" id=\"copyGo\">نسخ</button>' +\n      '<button class=\"btn-back\" id=\"downloadGo\">تنزيل ملف</button>' +\n      '<button class=\"btn-back\" id=\"shareBack\">رجوع</button>' +\n    '</div>';\n  $(\"shareBack\").onclick = closeSheet;\n  $(\"shareGo\").onclick = async ()=>{\n    if (navigator.share) {\n      try { await navigator.share({title: \"ملخص حضور اليوم\", text: text}); }\n      catch(e) {}\n    } else {\n      $(\"copyGo\").click();\n    }\n  };\n  $(\"copyGo\").onclick = async ()=>{\n    try {\n      await navigator.clipboard.writeText(text);\n      showToast(\"نُسخ ملخص اليوم.\", \"note\", false);\n    } catch(e) {\n      $(\"summaryText\").select();\n      document.execCommand && document.execCommand(\"copy\");\n      showToast(\"نُسخ ملخص اليوم.\", \"note\", false);\n    }\n  };\n  $(\"downloadGo\").onclick = ()=>{\n    const blob = new Blob([text], {type: \"text/plain;charset=utf-8\"});\n    const a = document.createElement(\"a\");\n    a.href = URL.createObjectURL(blob);\n    a.download = \"ملخص-حضور-اليوم.txt\";\n    a.click();\n    setTimeout(()=>URL.revokeObjectURL(a.href), 4000);\n  };\n  $(\"scrim\").classList.add(\"open\");\n  $(\"sheet\").classList.add(\"open\");\n}\nfunction loadQueue(){\n  try {\n    const q = JSON.parse(localStorage.getItem(QUEUE_KEY) || \"[]\");\n    return Array.isArray(q) ? q : [];\n  } catch(e) { return []; }\n}\nfunction saveQueue(q){\n  try { localStorage.setItem(QUEUE_KEY, JSON.stringify(q)); } catch(e) {}\n  updateQueueBar();\n}\nfunction updateQueueBar(){\n  const q = loadQueue();\n  const bar = $(\"queueBar\");\n  if (!bar) return;\n  bar.classList.toggle(\"show\", q.length > 0);\n  if (q.length)\n    $(\"queueText\").textContent = q.length +\n      \" عملية محفوظة دون اتصال، لم تُسجل نهائياً بعد، \" +\n      \"وتُرسل عند عودة النت ولا «تم» إلا بعد تأكيد الكمبيوتر.\";\n}\nfunction enqueueOffline(body, w, a){\n  const q = loadQueue();\n  if (!q.some(x=>x.body.request_id === body.request_id))\n    q.push({body: body, name: w.name || \"\", action: a});\n  saveQueue(q);\n}\nasync function pollOp(requestId, w, a){\n  const deadline = Date.now() + 45000;\n  while (Date.now() < deadline) {\n    await new Promise(r=>setTimeout(r, 350));\n    let st = null;\n    try { st = await api(\"api/op-status\", {request_id: requestId}); }\n    catch(e) { return \"offline\"; }\n    const op = st && st.data && st.data.op;\n    if (op && (op.status === \"done\" || op.status === \"failed\")) {\n      const result = op.result || {};\n      if (op.status === \"done\" && result.ok) {\n        undoInfo = (a !== \"undo\" && a !== \"note\" && result.undoable)\n          ? {worker: w, request_id: requestId} : null;\n        showToast(result.message ||\n          (\"تم تسجيل \" + ACT[a] + \" \" + (w.name || \"\")), a, !!undoInfo);\n        return \"done\";\n      }\n      undoInfo = null;\n      showToast(result.message || \"لم يُسجل شيء.\", a, false);\n      return \"failed\";\n    }\n  }\n  showToast(\"لم يصل تأكيد البرنامج بعد، فلا تعيد التسجيل. \" +\n    \"حدّث الصفحة بعد قليل لترى الحالة.\", a, false);\n  return \"timeout\";\n}\nasync function flushQueue(force){\n  if (flushing || !navigator.onLine) return;\n  if (!force && Date.now() - lastFlushAt < 15000) return;\n  let q = loadQueue();\n  if (!q.length) return;\n  const startLen = q.length;\n  lastFlushAt = Date.now();\n  flushing = true;\n  try {\n    for (const item of [...q]) {\n      let res = null;\n      try { res = await api(\"api/op\", item.body); } catch(e) {}\n      if (!res || !res.data) break;  // النت ما زال مقطوعاً: تبقى بالطابور\n      if (!res.data.ok) {\n        q = q.filter(x=>x.body.request_id !== item.body.request_id);\n        saveQueue(q);\n        showToast(res.data.message || \"عملية دون اتصال لم تُقبل.\",\n                  item.action, false);\n        continue;\n      }\n      const outcome = await pollOp(item.body.request_id,\n        {id: item.body.worker_id, name: item.name}, item.action);\n      if (outcome === \"offline\") break;\n      if (outcome === \"done\" || outcome === \"failed\") {\n        q = q.filter(x=>x.body.request_id !== item.body.request_id);\n        saveQueue(q);\n      } else break;\n    }\n  } finally {\n    flushing = false;\n    updateQueueBar();\n    if (!busy && loadQueue().length !== startLen) loadState(false);\n  }\n}\nfunction destination(w,a){\n  if (a===\"entry\") return \"صفحة الخروج\";\n  if (a===\"absent\") return \"صفحة انتهى\";\n  if (a===\"exit\" && w.shift===2 && w.period===1)\n    return \"صفحة الدخول للفترة الثانية\";\n  return \"صفحة انتهى\";\n}\nlet confirmChoice = {};\nfunction askConfirm(w,a){\n  if (!pcOnline && navigator.onLine) {\n    showToast(\"برنامج الكمبيوتر غير متصل، فلا تسجيل الآن.\", a, false);\n    return;\n  }\n  current = w;\n  confirmChoice = {};\n  let extra = \"\";\n  if (a===\"absent\" && w.shift===2 && w.period===1 && !w.entered) {\n    confirmChoice.absent_scope = \"morning\";\n    extra = '<div class=\"scope-row\" id=\"scopeRow\">' +\n      '<button data-scope=\"morning\" class=\"on\">غياب صباحي فقط</button>' +\n      '<button data-scope=\"full\">غياب اليوم كاملاً</button></div>';\n  } else if (a===\"absent\" && w.shift===2 && w.period===2) {\n    confirmChoice.absent_scope = \"evening\";\n  } else if (a===\"absent\") {\n    confirmChoice.absent_scope = \"full\";\n  }\n  if (a===\"entry\" && !w.shift) {\n    confirmChoice.set_shift = 1;\n    extra += '<div class=\"scope-row\" id=\"shiftRow\">' +\n      '<button data-shift=\"1\" class=\"on\">شفت واحد</button>' +\n      '<button data-shift=\"2\">شفتان</button></div>' +\n      '<p class=\"sub\">لم يُحدد شفته بعد: اختر شفته فيُحفظ ويُسجل دخوله</p>';\n  }\n  if (a===\"exit\" && w.early_exit) {\n    extra += '<input class=\"reason\" id=\"reasonInput\" type=\"text\" ' +\n      'placeholder=\"خرج قبل انتهاء دوامه — اكتب السبب (اختياري)\">';\n  }\n  $(\"sheetBody\").innerHTML =\n    '<div class=\"confirm-box\">' +\n    '<div class=\"confirm-ic a-'+a+'\"><svg><use href=\"'+ICON[a]+'\"/></svg></div>' +\n    (a===\"cancel_last\"\n      ? '<p><span>إلغاء آخر تحضيرة</span> للعامل<br>'+esc(w.name)+\n        ' <bdi>('+w.id+')</bdi>؟</p>' +\n        '<p class=\"sub\">تُلغى آخر عملية فقط ('+esc(w.last_op||\"\")+\n        ') وتبقى بقية يومه كما هي</p>'\n      : '<p>تسجيل <span>'+ACT[a]+'</span> للعامل<br>'+esc(w.name)+\n        ' <bdi>('+w.id+')</bdi>؟</p>' +\n        '<p class=\"sub\">'+shiftTxt(w.shift)+\n        (w.shift===2 && w.period===2 ? \" · الفترة الثانية\" : \"\")+\n        '<br>سيختفي من هذه الصفحة وينتقل إلى '+destination(w,a)+'</p>') +\n    extra +\n    '<div class=\"confirm-row\">' +\n      '<button class=\"btn-back\" id=\"back\">رجوع</button>' +\n      '<button class=\"btn-go\" id=\"go\">تأكيد '+ACT[a]+'</button>' +\n    '</div></div>';\n  const scopeRow = $(\"scopeRow\");\n  if (scopeRow) scopeRow.onclick = e=>{\n    const b = e.target.closest(\"button\"); if (!b) return;\n    scopeRow.querySelectorAll(\"button\").forEach(x=>x.classList.remove(\"on\"));\n    b.classList.add(\"on\");\n    confirmChoice.absent_scope = b.dataset.scope;\n  };\n  const shiftRow = $(\"shiftRow\");\n  if (shiftRow) shiftRow.onclick = e=>{\n    const b = e.target.closest(\"button\"); if (!b) return;\n    shiftRow.querySelectorAll(\"button\").forEach(x=>x.classList.remove(\"on\"));\n    b.classList.add(\"on\");\n    confirmChoice.set_shift = Number(b.dataset.shift);\n  };\n  $(\"back\").onclick = closeSheet;\n  $(\"go\").onclick = ()=>submitOp(w, a);\n  $(\"scrim\").classList.add(\"open\");\n  $(\"sheet\").classList.add(\"open\");\n}\nfunction closeSheet(){\n  stopScan();\n  $(\"scrim\").classList.remove(\"open\");\n  $(\"sheet\").classList.remove(\"open\");\n}\nfunction newRequestId(){\n  if (window.crypto && crypto.randomUUID) return crypto.randomUUID();\n  return \"r\"+Date.now().toString(36)+Math.random().toString(36).slice(2,12);\n}\nasync function submitOp(w, a, undoOf){\n  if (busy) return;\n  busy = true;\n  const go = $(\"go\");\n  if (go) { go.disabled = true; go.textContent = \"جارٍ التسجيل…\"; }\n  const requestId = newRequestId();\n  const reasonEl = $(\"reasonInput\");\n  const body = {request_id: requestId, action: a, worker_id: w.id,\n    absent_scope: confirmChoice.absent_scope || \"\",\n    set_shift: confirmChoice.set_shift || 0,\n    reason: reasonEl ? reasonEl.value.trim() : \"\",\n    note: confirmChoice.note || \"\",\n    offline: !navigator.onLine,\n    client_created_at_ms: Date.now(),\n    undo_of: undoOf || \"\"};\n  let res = null, netFail = false;\n  try { res = await api(\"api/op\", body); } catch(e) { netFail = true; }\n  if (netFail || !navigator.onLine && (!res || !res.data)) {\n    // دون اتصال: طابور محلي بنفس رقم الطلب، ولا «تم» نهائية الآن.\n    body.offline = true;\n    enqueueOffline(body, w, a);\n    busy = false;\n    closeSheet();\n    showToast(\"حُفظت العملية في طابور دون اتصال ولم تُسجل نهائياً بعد، \" +\n      \"وتُرسل عند عودة النت.\", a, false);\n    return;\n  }\n  if (!res || !res.data || !res.data.ok) {\n    busy = false;\n    closeSheet();\n    showToast((res && res.data && res.data.message) ||\n      \"تعذر إرسال العملية، لم يُسجل شيء. أعد المحاولة.\", a, false);\n    return;\n  }\n  // انتظار تأكيد برنامج الكمبيوتر: لا «تم» قبل حفظه المتحقق\n  const outcome = await pollOp(requestId, w, a);\n  busy = false;\n  closeSheet();\n  if (outcome === \"offline\") {\n    body.offline = true;\n    enqueueOffline(body, w, a);\n    showToast(\"انقطع النت قبل تأكيد الكمبيوتر، فالعملية في الطابور \" +\n      \"ولم تُسجل نهائياً بعد.\", a, false);\n    return;\n  }\n  loadState(false);\n}\nfunction showToast(msg, a, withUndo){\n  $(\"toastText\").innerHTML = esc(msg) +\n    (withUndo ? \"<small>اضغط «تراجع» إن كانت الضغطة خاطئة</small>\" : \"\");\n  $(\"toastIcon\").innerHTML = '<svg><use href=\"'+(ICON[a]||\"#i-done\")+'\"/></svg>';\n  $(\"toastUndo\").style.display = withUndo ? \"\" : \"none\";\n  $(\"toast\").classList.add(\"show\");\n  clearTimeout(toastTimer);\n  toastTimer = setTimeout(()=>$(\"toast\").classList.remove(\"show\"), 8000);\n}\n$(\"toastUndo\").onclick = ()=>{\n  if (!undoInfo || busy) return;\n  const info = undoInfo;\n  undoInfo = null;\n  $(\"toast\").classList.remove(\"show\");\n  confirmChoice = {};\n  submitOp(info.worker, \"undo\", info.request_id);\n};\n$(\"scrim\").onclick = closeSheet;\n$(\"q\").oninput = render;\n$(\"pages\").onclick = e=>{\n  const b = e.target.closest(\"button\"); if (!b) return;\n  document.querySelectorAll(\"#pages button\").forEach(x=>x.classList.remove(\"on\"));\n  b.classList.add(\"on\");\n  page = b.dataset.page;\n  render();\n};\n$(\"shifts\").onclick = e=>{\n  const b = e.target.closest(\"button\"); if (!b) return;\n  document.querySelectorAll(\"#shifts button\").forEach(x=>x.classList.remove(\"on\"));\n  b.classList.add(\"on\");\n  shiftF = b.dataset.f;\n  render();\n};\nfunction paintQuick(){\n  const b = $(\"quickBtn\");\n  b.classList.toggle(\"on\", quickMode);\n  b.setAttribute(\"aria-pressed\", quickMode ? \"true\" : \"false\");\n  b.textContent = quickMode\n    ? \"تحضير سريع: يعمل (ضغطة واحدة)\" : \"تحضير سريع: مطفي\";\n}\n$(\"quickBtn\").onclick = ()=>{\n  quickMode = !quickMode;\n  try { localStorage.setItem(QUICK_KEY, quickMode ? \"1\" : \"0\"); } catch(e) {}\n  paintQuick();\n  showToast(quickMode\n    ? \"التحضير السريع يعمل: ضغطة واحدة بلا تأكيد، والتراجع متاح بعد التسجيل.\"\n    : \"التحضير السريع مطفي: التأكيد قبل كل تسجيل.\", \"note\", false);\n};\n$(\"scanBtn\").onclick = openScan;\n$(\"bulkBtn\").onclick = openBulk;\n$(\"statPresent\").onclick = ()=>openStatList(\"present\");\n$(\"statLate\").onclick = ()=>openStatList(\"late\");\n$(\"statAbsent\").onclick = ()=>openStatList(\"absent\");\n$(\"centerBtn\").onclick = ()=>{\n  $(\"centerPanel\").classList.toggle(\"show\");\n  renderCenter();\n};\n$(\"centerTabs\").onclick = e=>{\n  const b = e.target.closest(\"button\"); if (!b) return;\n  document.querySelectorAll(\"#centerTabs button\")\n    .forEach(x=>x.classList.remove(\"on\"));\n  b.classList.add(\"on\");\n  centerTab = b.dataset.tab;\n  renderCenter();\n};\n$(\"dayNoteBtn\").onclick = openDayNote;\n$(\"shareBtn\").onclick = openShare;\n$(\"queueFlush\").onclick = ()=>flushQueue(true);\nwindow.addEventListener(\"online\", ()=>{ flushQueue(true); loadState(false); });\nwindow.addEventListener(\"offline\", updateQueueBar);\npaintQuick();\nupdateQueueBar();\nloadState(true);\nsetInterval(()=>{ if (!busy) loadState(false); }, 5000);\nsetInterval(tickCountdown, 1000);\n</script>\n\n</body>\n</html>\n";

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
