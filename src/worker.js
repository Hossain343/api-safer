// ─────────────────────────────────────────────────────────────
//  نام کاربری و رمز پیش‌فرض پنل. حتماً عوضشان کن؛ اگر خالی باشند ورود غیرفعال است.
//  اگر ریپو عمومی است، به‌جای اینجا از Secret های کلادفلر با همین نام‌ها استفاده کن.
const ADMIN_USER = "admin";
const ADMIN_PASS = "admin12345";
// ─────────────────────────────────────────────────────────────

const TELEGRAM_API = "https://api.telegram.org";
const SESSION_MS = 12 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_TRIES = 5;
const LOG_PAGE = 100;
const COOKIE = "__Host-session";
const FORWARD_HEADERS = [
  "accept", "accept-encoding", "content-type", "user-agent",
  "range", "if-none-match", "if-modified-since",
];

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS keys (
     id INTEGER PRIMARY KEY, token TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
     active INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL,
     total INTEGER NOT NULL DEFAULT 0, day TEXT NOT NULL DEFAULT '', today INTEGER NOT NULL DEFAULT 0,
     last_ip TEXT, last_at INTEGER)`,
  `CREATE TABLE IF NOT EXISTS logs (
     id INTEGER PRIMARY KEY, key_id INTEGER NOT NULL, key_name TEXT NOT NULL,
     method TEXT NOT NULL, ip TEXT NOT NULL, at INTEGER NOT NULL, day TEXT NOT NULL,
     forwarded INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS login_attempts (
     ip TEXT PRIMARY KEY, count INTEGER NOT NULL, reset_at INTEGER NOT NULL) WITHOUT ROWID`,
];

let schemaReady;
function ensureSchema(env) {
  schemaReady ??= env.DB.batch(SCHEMA.map((sql) => env.DB.prepare(sql))).catch((e) => {
    schemaReady = undefined;
    throw e;
  });
  return schemaReady;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const bot = url.pathname.match(/^\/(file\/)?bot([^/]+)\/(.+)$/);
    try {
      if (!env.DB) throw new Error("D1 binding named DB is missing");
      await ensureSchema(env);
      if (bot) return await proxy(request, env, ctx, url, bot);
      return await panel(request, env, ctx, url);
    } catch (e) {
      console.error(e);
      if (bot) return telegramError(500, "Internal Server Error");
      return json({ error: env.DB ? "خطای داخلی سرور" : "دیتابیس D1 با نام DB به ورکر وصل نشده است" }, 500);
    }
  },

  async scheduled(_event, env) {
    await ensureSchema(env);
    await cleanup(env);
  },
};

// ───────────────────────────── پراکسی تلگرام ─────────────────────────────

async function proxy(request, env, ctx, url, [, file = "", rawToken, rest]) {
  let token;
  try {
    token = decodeURIComponent(rawToken);
  } catch {
    return telegramError(401, "Unauthorized");
  }
  const [keys, main] = await env.DB.batch([
    env.DB.prepare("SELECT id, name, active FROM keys WHERE token = ?").bind(token),
    env.DB.prepare("SELECT value FROM settings WHERE name = 'main_token'"),
  ]);
  const key = keys.results[0];
  if (!key) return telegramError(401, "Unauthorized");

  // قبل از فوروارد ثبت می‌شود تا قطع شدن کلاینت وسط long polling لاگ را از بین نبرد.
  const label = file ? "file" : rest.slice(0, 64);
  ctx.waitUntil(record(env, key, label, clientIp(request)).catch((e) => console.error(e)));

  if (!key.active) return telegramError(403, "Forbidden: this API key is paused");
  const mainToken = main.results[0]?.value;
  if (!mainToken) return telegramError(503, "Main API token is not configured");

  const headers = new Headers();
  for (const h of FORWARD_HEADERS) {
    const v = request.headers.get(h);
    if (v) headers.set(h, v);
  }
  let upstream;
  try {
    upstream = await fetch(`${telegramBase(env)}/${file}bot${mainToken}/${rest}${url.search}`, {
      method: request.method,
      headers,
      body: request.body,
      redirect: "manual",
    });
  } catch {
    // متن خطا عمداً لاگ نمی‌شود، ممکن است آدرس حاوی توکن اصلی را داشته باشد.
    return telegramError(502, "Bad Gateway");
  }
  const response = new Response(upstream.body, upstream);
  // فایل‌های کاربران تلگرام روی دامنه‌ی پنل سرو می‌شوند؛ نباید بتوانند اسکریپت اجرا کنند.
  response.headers.set("content-security-policy", "sandbox; default-src 'none'");
  response.headers.set("x-content-type-options", "nosniff");
  return response;
}

function record(env, key, method, ip) {
  const now = Date.now();
  const day = today(now);
  return env.DB.batch([
    env.DB.prepare(
      "INSERT INTO logs (key_id, key_name, method, ip, at, day, forwarded) VALUES (?, ?, ?, ?, ?, ?, ?)",
    ).bind(key.id, key.name, method, ip, now, day, key.active),
    env.DB.prepare(
      `UPDATE keys SET total = total + 1, today = CASE WHEN day = ?1 THEN today + 1 ELSE 1 END,
       day = ?1, last_ip = ?2, last_at = ?3 WHERE id = ?4`,
    ).bind(day, ip, now, key.id),
  ]);
}

function telegramError(code, description) {
  return json({ ok: false, error_code: code, description }, code);
}

const telegramBase = (env) => env.TELEGRAM_API || TELEGRAM_API;

// ───────────────────────────── پنل ─────────────────────────────

async function panel(request, env, ctx, url) {
  const local = url.hostname === "localhost" || url.hostname === "127.0.0.1";
  if (url.protocol === "http:" && !local) {
    url.protocol = "https:";
    return Response.redirect(url.href, 308);
  }
  const { method } = request;
  const path = url.pathname;

  if (method !== "GET" && method !== "HEAD") {
    const origin = request.headers.get("origin");
    if (origin && URL.parse(origin)?.host !== url.host) return json({ error: "درخواست نامعتبر" }, 403);
  }
  if (path === "/api/login" && method === "POST") return login(request, env, ctx);

  const session = await getSession(request, env);
  if (path === "/" && method === "GET") return html(session ? PANEL_HTML : LOGIN_HTML);
  if (!path.startsWith("/api/")) return new Response("Not found", { status: 404 });
  if (!session) return json({ error: "ابتدا وارد شوید" }, 401);

  if (path === "/api/logout" && method === "POST") {
    await env.DB.prepare("DELETE FROM sessions WHERE id = ?").bind(session).run();
    return json({ ok: true }, 200, { "set-cookie": cookie("", 0) });
  }
  if (path === "/api/state" && method === "GET") return state(env);
  if (path === "/api/main" && method === "PUT") return setMain(request, env);
  if (path === "/api/keys" && method === "POST") return createKey(request, env);
  if (path === "/api/logs" && method === "GET") return listLogs(env, url);

  const id = path.match(/^\/api\/keys\/(\d+)$/)?.[1];
  if (id && method === "PATCH") return updateKey(request, env, Number(id));
  if (id && method === "DELETE") {
    const r = await env.DB.prepare("DELETE FROM keys WHERE id = ?").bind(Number(id)).run();
    return r.meta.changes ? json({ ok: true }) : json({ error: "پیدا نشد" }, 404);
  }
  return json({ error: "پیدا نشد" }, 404);
}

async function login(request, env, ctx) {
  const [user, pass] = credentials(env);
  if (!user || !pass) {
    return json({ error: "نام کاربری و رمز هنوز در کد ورکر تنظیم نشده است" }, 503);
  }
  const now = Date.now();
  const ip = rateLimitKey(clientIp(request));
  const blocked = () => json({ error: "تلاش زیاد بود. ۱۵ دقیقه دیگر دوباره امتحان کن" }, 429);

  const prev = await env.DB.prepare("SELECT count, reset_at FROM login_attempts WHERE ip = ?").bind(ip).first();
  if (prev && prev.reset_at > now && prev.count >= LOGIN_MAX_TRIES) return blocked();
  // شمارش اتمیک قبل از بررسی رمز، تا درخواست‌های هم‌زمان محدودیت را دور نزنند.
  const { count } = await env.DB.prepare(
    `INSERT INTO login_attempts (ip, count, reset_at) VALUES (?1, 1, ?2)
     ON CONFLICT (ip) DO UPDATE SET
       count = CASE WHEN reset_at <= ?3 THEN 1 ELSE count + 1 END,
       reset_at = CASE WHEN reset_at <= ?3 THEN ?2 ELSE reset_at END
     RETURNING count`,
  ).bind(ip, now + LOGIN_WINDOW_MS, now).first();
  if (count > LOGIN_MAX_TRIES) return blocked();

  const body = await readJson(request);
  const userOk = await safeEqual(String(body.username ?? ""), user);
  const passOk = await safeEqual(String(body.password ?? ""), pass);
  if (!userOk || !passOk) return json({ error: "نام کاربری یا رمز اشتباه است" }, 401);

  const token = randomString(43);
  await env.DB.batch([
    env.DB.prepare("INSERT INTO sessions (id, expires_at) VALUES (?, ?)")
      .bind(await sessionId(token, env), now + SESSION_MS),
    env.DB.prepare("DELETE FROM login_attempts WHERE ip = ?").bind(ip),
  ]);
  // اگر Cron تنظیم نشده باشد، لاگ‌های قدیمی موقع ورود پاک می‌شوند.
  ctx.waitUntil(cleanup(env).catch((e) => console.error(e)));
  return json({ ok: true }, 200, { "set-cookie": cookie(token, SESSION_MS / 1000) });
}

async function state(env) {
  const [settings, keys] = await env.DB.batch([
    env.DB.prepare("SELECT name, value FROM settings"),
    env.DB.prepare(
      `SELECT id, token, name, active, created_at, total, last_ip, last_at,
       CASE WHEN day = ? THEN today ELSE 0 END AS today FROM keys ORDER BY id DESC`,
    ).bind(today()),
  ]);
  const s = Object.fromEntries(settings.results.map((r) => [r.name, r.value]));
  // توکن اصلی هیچ‌وقت کامل به مرورگر برنمی‌گردد.
  const main = s.main_token
    ? { username: s.main_username, masked: `${s.main_token.split(":")[0]}:••••••${s.main_token.slice(-4)}` }
    : null;
  return json({ main, keys: keys.results });
}

async function setMain(request, env) {
  const token = String((await readJson(request)).token ?? "").trim();
  if (!/^\d{5,20}:[\w-]{30,64}$/.test(token)) return json({ error: "فرمت توکن درست نیست" }, 400);
  let me;
  try {
    me = await (await fetch(`${telegramBase(env)}/bot${token}/getMe`)).json();
  } catch {
    return json({ error: "ارتباط با تلگرام برقرار نشد، دوباره امتحان کن" }, 502);
  }
  if (!me.ok) return json({ error: "تلگرام این توکن را قبول نکرد" }, 400);
  const save = env.DB.prepare(
    "INSERT INTO settings (name, value) VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value",
  );
  await env.DB.batch([
    save.bind("main_token", token),
    save.bind("main_username", String(me.result.username ?? "")),
  ]);
  return json({ ok: true });
}

async function createKey(request, env) {
  const name = cleanName((await readJson(request)).name);
  if (!name) return json({ error: "یک اسم وارد کن" }, 400);
  const main = await env.DB.prepare("SELECT value FROM settings WHERE name = 'main_token'").first("value");
  if (!main) return json({ error: "اول API اصلی را ذخیره کن" }, 400);
  // شناسه‌ی عددی بات محرمانه نیست و بعضی کتابخانه‌ها (مثل aiogram) آن را از توکن می‌خوانند.
  const token = `${main.split(":")[0]}:AA${randomString(33)}`;
  await env.DB.prepare("INSERT INTO keys (token, name, created_at) VALUES (?, ?, ?)")
    .bind(token, name, Date.now()).run();
  return json({ ok: true, token }, 201);
}

async function updateKey(request, env, id) {
  const body = await readJson(request);
  const name = body.name === undefined ? null : cleanName(body.name);
  if (name === "") return json({ error: "اسم نمی‌تواند خالی باشد" }, 400);
  const active = typeof body.active === "boolean" ? Number(body.active) : null;
  const r = await env.DB.prepare(
    "UPDATE keys SET name = COALESCE(?, name), active = COALESCE(?, active) WHERE id = ?",
  ).bind(name, active, id).run();
  return r.meta.changes ? json({ ok: true }) : json({ error: "پیدا نشد" }, 404);
}

async function listLogs(env, url) {
  const key = Number(url.searchParams.get("key")) || null;
  const before = Number(url.searchParams.get("before")) || null;
  const { results } = await env.DB.prepare(
    `SELECT l.id, COALESCE(k.name, l.key_name) AS name, k.id IS NULL AS deleted,
       l.method, l.ip, l.at, l.forwarded
     FROM logs l LEFT JOIN keys k ON k.id = l.key_id
     WHERE l.day = ?1 AND (?2 IS NULL OR l.key_id = ?2) AND (?3 IS NULL OR l.id < ?3)
     ORDER BY l.id DESC LIMIT ?4`,
  ).bind(today(), key, before, LOG_PAGE + 1).all();
  return json({ logs: results.slice(0, LOG_PAGE), more: results.length > LOG_PAGE });
}

// ───────────────────────────── ابزارها ─────────────────────────────

function cleanup(env) {
  const now = Date.now();
  return env.DB.batch([
    env.DB.prepare("DELETE FROM logs WHERE day < ?").bind(today(now)),
    env.DB.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(now),
    env.DB.prepare("DELETE FROM login_attempts WHERE reset_at <= ?").bind(now),
  ]);
}

const today = (now = Date.now()) => new Date(now).toISOString().slice(0, 10);
const credentials = (env) => [env.ADMIN_USER || ADMIN_USER, env.ADMIN_PASS || ADMIN_PASS];
const clientIp = (request) => request.headers.get("cf-connecting-ip") || "unknown";
const cleanName = (v) => String(v ?? "").trim().slice(0, 60);
const cookie = (value, maxAge) =>
  `${COOKIE}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Strict`;

// هر کاربر IPv6 معمولاً یک /64 کامل دارد؛ محدودیت ورود باید روی کل آن باشد.
function rateLimitKey(ip) {
  if (!ip.includes(":")) return ip;
  const [head, tail] = ip.split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const zeros = tail === undefined ? [] : Array(Math.max(0, 8 - left.length - right.length)).fill("0");
  return [...left, ...zeros, ...right].slice(0, 4).join(":") + "::/64";
}

async function getSession(request, env) {
  const token = request.headers.get("cookie")?.match(/(?:^|;\s*)__Host-session=([\w-]{43})(?:;|$)/)?.[1];
  if (!token || credentials(env).includes("")) return null;
  const id = await sessionId(token, env);
  const row = await env.DB.prepare("SELECT id FROM sessions WHERE id = ? AND expires_at > ?")
    .bind(id, Date.now()).first();
  return row ? id : null;
}

// رمز هم در هش هست، پس با عوض شدن رمز همه‌ی نشست‌های قبلی باطل می‌شوند.
async function sessionId(token, env) {
  const hash = await sha256(JSON.stringify([token, ...credentials(env)]));
  return Array.from(hash, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256(text) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}

async function safeEqual(a, b) {
  const [x, y] = await Promise.all([sha256(a), sha256(b)]);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

function randomString(length) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  return Array.from(crypto.getRandomValues(new Uint8Array(length)), (b) => alphabet[b & 63]).join("");
}

async function readJson(request) {
  try {
    const body = await request.json();
    return body && typeof body === "object" ? body : {};
  } catch {
    return {};
  }
}

function json(data, status = 200, headers = {}) {
  return Response.json(data, {
    status,
    headers: { "cache-control": "no-store", "x-content-type-options": "nosniff", ...headers },
  });
}

function html(page) {
  const nonce = randomString(24);
  return new Response(page.replaceAll("__NONCE__", nonce), {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "content-security-policy":
        `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; ` +
        "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
      "strict-transport-security": "max-age=31536000",
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
      "referrer-policy": "no-referrer",
      "x-robots-tag": "noindex",
    },
  });
}

// ───────────────────────────── صفحه‌ها ─────────────────────────────

const HEAD = `<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>API Safer</title>
<style nonce="__NONCE__">
  :root { color-scheme: light dark;
    --bg: light-dark(#f4f6f7, #14191c); --card: light-dark(#fff, #1d2428);
    --line: light-dark(#d8dfe2, #344047); --text: light-dark(#182329, #e6ecef);
    --muted: light-dark(#586871, #9dadb5); --accent: light-dark(#08677f, #63c1d8);
    --on-accent: light-dark(#fff, #0d2027); --bad: light-dark(#b3261e, #ff9a90); --good: light-dark(#1c7040, #7fd3a0); }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--text); font: 15px/1.7 Vazirmatn, Tahoma, system-ui, sans-serif; }
  main { max-width: 1040px; margin: 0 auto; padding: 24px 16px 64px; }
  main.login { max-width: 380px; padding-top: 14vh; }
  header, .row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  header { justify-content: space-between; margin-bottom: 20px; }
  h1 { font-size: 21px; margin: 0; } h2 { font-size: 17px; margin: 0; }
  section { background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: 18px; margin-bottom: 18px; }
  section > .row:first-child { justify-content: space-between; margin-bottom: 10px; }
  p { margin: 0 0 12px; } .muted { color: var(--muted); font-size: 13px; }
  label { display: block; margin-bottom: 14px; }
  input, select, button { font: inherit; color: inherit; border: 1px solid var(--line); border-radius: 6px; padding: 7px 12px; background: var(--bg); }
  label input { width: 100%; margin-top: 4px; }
  form.row input { flex: 1; min-width: 200px; }
  button { cursor: pointer; } button:hover { border-color: var(--accent); }
  button:disabled { opacity: .5; cursor: default; }
  button.primary { background: var(--accent); color: var(--on-accent); border-color: var(--accent); }
  td button { padding: 3px 9px; font-size: 13px; }
  :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .bad { color: var(--bad); } .good { color: var(--good); }
  .scroll { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: start; padding: 9px 8px; border-bottom: 1px solid var(--line); vertical-align: top; white-space: nowrap; }
  th { color: var(--muted); font-weight: normal; font-size: 13px; }
  tr:last-child td { border-bottom: 0; }
  .ltr { direction: ltr; unicode-bidi: isolate; } input.ltr { text-align: left; }
  code { font: 13px ui-monospace, Consolas, monospace; }
  .actions { display: flex; gap: 6px; }
  #msg { position: fixed; bottom: 18px; left: 50%; transform: translateX(-50%); max-width: 90vw; padding: 9px 18px;
    background: var(--text); color: var(--bg); border-radius: 6px; }
  [hidden] { display: none !important; }
</style>
</head>
<body>`;

const LOGIN_HTML = `${HEAD}
<main class="login">
  <section>
    <h1>ورود به پنل</h1><br>
    <form id="form">
      <label>نام کاربری<input class="ltr" name="username" autocomplete="username" required autofocus></label>
      <label>رمز عبور<input class="ltr" name="password" type="password" autocomplete="current-password" required></label>
      <p id="error" class="bad" role="alert" hidden></p>
      <button class="primary">ورود</button>
    </form>
  </section>
</main>
<script nonce="__NONCE__">
const form = document.getElementById("form"), error = document.getElementById("error");
form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const button = form.querySelector("button");
  button.disabled = true;
  error.hidden = true;
  try {
    const r = await fetch("/api/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(Object.fromEntries(new FormData(form))),
    });
    if (r.ok) return location.reload();
    error.textContent = (await r.json()).error;
  } catch {
    error.textContent = "ارتباط با سرور برقرار نشد";
  }
  error.hidden = false;
  button.disabled = false;
});
</script>
</body></html>`;

const PANEL_HTML = `${HEAD}
<main>
  <header><h1>API Safer</h1><button id="logout">خروج</button></header>

  <section>
    <div class="row"><h2>API اصلی</h2></div>
    <p id="main-info"></p>
    <form id="main-form" class="row">
      <input class="ltr" name="token" type="password" autocomplete="off" required aria-label="توکن اصلی بات" placeholder="123456789:AA...">
      <button class="primary">ذخیره</button>
    </form>
  </section>

  <section>
    <div class="row"><h2>API های فیک</h2></div>
    <form id="key-form" class="row">
      <input name="name" maxlength="60" autocomplete="off" required aria-label="اسم API" placeholder="اسم، مثلاً سرور فروشگاه">
      <button class="primary">ساخت API</button>
    </form>
    <br>
    <p class="muted">در برنامه‌ات به‌جای <code class="ltr">https://api.telegram.org</code> این آدرس را بگذار:
      <code class="ltr" id="base"></code> <button id="copy-base">کپی آدرس</button></p>
    <div class="scroll"><table>
      <thead><tr><th>اسم</th><th>توکن فیک</th><th>وضعیت</th><th>امروز</th><th>کل</th><th>آخرین درخواست</th><th></th></tr></thead>
      <tbody id="keys"></tbody>
    </table></div>
  </section>

  <section>
    <div class="row"><h2>لاگ امروز</h2>
      <div class="row"><select id="filter" aria-label="فیلتر API"></select><button id="refresh">تازه‌سازی</button></div>
    </div>
    <p class="muted">لاگ‌ها هر روز ساعت <span id="reset"></span> به وقت شما پاک می‌شوند.</p>
    <div class="scroll"><table>
      <thead><tr><th>زمان</th><th>API</th><th>IP</th><th>متد</th><th>نتیجه</th></tr></thead>
      <tbody id="logs"></tbody>
    </table></div>
    <button id="more" hidden>موارد قدیمی‌تر</button>
  </section>
</main>
<div id="msg" role="status" hidden></div>
<script nonce="__NONCE__">
const $ = (id) => document.getElementById(id);
const num = (n) => n.toLocaleString("fa-IR");
const time = (t) => new Date(t).toLocaleString("fa-IR", { dateStyle: "short", timeStyle: "medium" });
const midnight = new Date(); midnight.setUTCHours(0, 0, 0, 0);
$("reset").textContent = midnight.toLocaleTimeString("fa-IR", { timeStyle: "short" });
$("base").textContent = location.origin;

let msgTimer;
function say(text) {
  $("msg").textContent = text;
  $("msg").hidden = false;
  clearTimeout(msgTimer);
  msgTimer = setTimeout(() => { $("msg").hidden = true; }, 3500);
}

async function api(method, path, body) {
  let r, data;
  try {
    r = await fetch("/api/" + path, {
      method,
      headers: body && { "content-type": "application/json" },
      body: body && JSON.stringify(body),
    });
    data = await r.json();
  } catch {
    throw new Error("ارتباط با سرور برقرار نشد");
  }
  if (r.status === 401) location.reload();
  if (!r.ok) throw new Error(data.error);
  return data;
}

// همه‌ی داده‌ها با textContent نوشته می‌شوند، نه innerHTML.
function el(tag, text, className) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (className) e.className = className;
  return e;
}
function cell(tr, ...children) {
  const td = el("td");
  td.append(...children);
  tr.append(td);
  return td;
}
function emptyRow(body, cols, text) {
  const td = cell(body.appendChild(el("tr")), text);
  td.colSpan = cols;
  td.className = "muted";
}
function on(node, event, fn) {
  node.addEventListener(event, async (e) => {
    e.preventDefault();
    const button = e.submitter || (node.tagName === "BUTTON" ? node : null);
    if (button) button.disabled = true;
    try { await fn(e); } catch (err) { say(err.message); }
    if (button) button.disabled = false;
  });
  return node;
}
async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    say("کپی شد");
  } catch {
    prompt("مرورگر اجازه‌ی کپی خودکار نداد؛ دستی کپی کن:", text);
  }
}

async function loadState() {
  const { main, keys } = await api("GET", "state");
  $("main-info").textContent = "";
  if (main) $("main-info").append("متصل به ", el("span", "@" + main.username, "ltr good"), " — ", el("code", main.masked, "ltr"));
  else $("main-info").append(el("span", "هنوز توکنی ذخیره نشده است.", "muted"));

  const body = $("keys");
  body.textContent = "";
  if (!keys.length) emptyRow(body, 7, "هنوز API فیکی نساخته‌ای.");
  for (const k of keys) {
    const tr = body.appendChild(el("tr"));
    cell(tr, k.name);
    cell(tr, el("code", k.token.slice(0, 16) + "…", "ltr"), " ", on(el("button", "کپی"), "click", () => copy(k.token)));
    cell(tr, el("span", k.active ? "فعال" : "متوقف", k.active ? "good" : "bad"));
    cell(tr, num(k.today));
    cell(tr, num(k.total));
    if (k.last_at) cell(tr, el("div", time(k.last_at)), el("code", k.last_ip, "ltr muted"));
    else cell(tr, "—");
    const actions = el("div", undefined, "actions");
    actions.append(
      on(el("button", k.active ? "توقف" : "فعال‌سازی"), "click", async () => {
        await api("PATCH", "keys/" + k.id, { active: !k.active });
        await loadState();
      }),
      on(el("button", "تغییر اسم"), "click", async () => {
        const name = prompt("اسم جدید:", k.name);
        if (name === null) return;
        await api("PATCH", "keys/" + k.id, { name });
        await refresh();
      }),
      on(el("button", "حذف", "bad"), "click", async () => {
        if (!confirm("«" + k.name + "» برای همیشه حذف شود؟")) return;
        await api("DELETE", "keys/" + k.id);
        await refresh();
      }),
    );
    cell(tr, actions);
  }

  const selected = $("filter").value;
  $("filter").replaceChildren(new Option("همه‌ی API ها", ""), ...keys.map((k) => new Option(k.name, k.id)));
  if (keys.some((k) => String(k.id) === selected)) $("filter").value = selected;
}

let oldest;
async function loadLogs(append) {
  const query = new URLSearchParams({ key: $("filter").value, before: append ? oldest : "" });
  const { logs, more } = await api("GET", "logs?" + query);
  const body = $("logs");
  if (!append) body.textContent = "";
  if (!append && !logs.length) emptyRow(body, 5, "امروز درخواستی ثبت نشده است.");
  for (const l of logs) {
    const tr = body.appendChild(el("tr"));
    cell(tr, time(l.at));
    cell(tr, l.name + (l.deleted ? " (حذف‌شده)" : ""));
    cell(tr, el("code", l.ip, "ltr"));
    cell(tr, el("code", l.method, "ltr"));
    cell(tr, el("span", l.forwarded ? "فوروارد شد" : "رد شد (متوقف)", l.forwarded ? "good" : "bad"));
    oldest = l.id;
  }
  $("more").hidden = !more;
}
async function refresh() { await loadState(); await loadLogs(); }

on($("main-form"), "submit", async (e) => {
  await api("PUT", "main", { token: e.target.token.value });
  e.target.reset();
  say("API اصلی ذخیره شد");
  await loadState();
});
on($("key-form"), "submit", async (e) => {
  await api("POST", "keys", { name: e.target.elements.name.value });
  e.target.reset();
  say("API فیک ساخته شد");
  await loadState();
});
on($("logout"), "click", async () => { await api("POST", "logout"); location.reload(); });
on($("copy-base"), "click", () => copy(location.origin));
on($("refresh"), "click", refresh);
on($("filter"), "change", () => loadLogs());
on($("more"), "click", () => loadLogs(true));
refresh().catch((err) => say(err.message));
</script>
</body></html>`;
