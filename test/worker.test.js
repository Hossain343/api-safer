import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { readFileSync } from "node:fs";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";

const REAL = "123456789:AAreal_token_only_known_to_worker_0";
const script = readFileSync(new URL("../src/worker.js", import.meta.url), "utf8");
const seen = [];
let mf, db, telegram, telegramUrl, cookie;

const make = (bindings, source = script) =>
  new Miniflare(convertV4MiniflareOptions({
    modules: true, script: source, compatibilityDate: "2025-09-01", d1Databases: ["DB"],
    bindings: { TELEGRAM_API: telegramUrl, ...bindings },
  }));
const call = (path, init = {}) =>
  mf.dispatchFetch("https://panel.test" + path, { redirect: "manual", ...init });
const api = (method, path, body, headers = {}) =>
  call("/api/" + path, { method, headers: { cookie, ...headers }, body: body && JSON.stringify(body) });
const login = (username, password, ip = "10.0.0.1") =>
  call("/api/login", { method: "POST", headers: { "cf-connecting-ip": ip }, body: JSON.stringify({ username, password }) });
const keys = async () => (await (await api("GET", "state")).json()).keys;
const logs = async (q = "") => (await (await api("GET", "logs" + q)).json()).logs;
async function newKey(name) {
  const { token } = await (await api("POST", "keys", { name })).json();
  return { token, ...(await keys()).find((k) => k.token === token) };
}
// لاگ‌ها در waitUntil نوشته می‌شوند
async function eventually(fn) {
  for (let i = 0; ; i++) {
    try { return await fn(); } catch (e) { if (i > 50) throw e; }
    await new Promise((r) => setTimeout(r, 40));
  }
}

before(async () => {
  telegram = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks);
    seen.push({ url: req.url, method: req.method, headers: req.headers, body });
    if (!req.url.includes(`bot${REAL}/`)) {
      res.writeHead(401).end(JSON.stringify({ ok: false, error_code: 401 }));
    } else if (req.url.startsWith("/file/")) {
      res.writeHead(200, { "content-type": "text/html" }).end("<script>1</script>");
    } else if (req.url.endsWith("/flood")) {
      res.writeHead(429, { "retry-after": "7" }).end(JSON.stringify({ ok: false, error_code: 429 }));
    } else {
      res.writeHead(200, { "content-type": "application/json" })
        .end(JSON.stringify({ ok: true, result: { username: "my_bot" } }));
    }
  });
  await new Promise((r) => telegram.listen(0, "127.0.0.1", r));
  telegramUrl = `http://127.0.0.1:${telegram.address().port}`;
  mf = make({ ADMIN_USER: "admin", ADMIN_PASS: "s3cret" });
  db = await mf.getD1Database("DB");
});
after(async () => { await mf?.dispose(); telegram.close(); telegram.closeAllConnections(); });

test("با رمز خالی، ورود کاملاً بسته است", async () => {
  const empty = make({}, script.replace(/^(const ADMIN_(?:USER|PASS) = ).*$/gm, '$1"";'));
  try {
    const r = await empty.dispatchFetch("https://panel.test/api/login", {
      method: "POST", body: JSON.stringify({ username: "", password: "" }),
    });
    assert.equal(r.status, 503);
    assert.equal(r.headers.get("set-cookie"), null);
  } finally { await empty.dispose(); }
});

test("رمز پیش‌فرض کار می‌کند و Secret جایش را می‌گیرد", async () => {
  const defaults = JSON.stringify({ username: "admin", password: "admin12345" });
  const fresh = make({});
  try {
    const r = await fresh.dispatchFetch("https://panel.test/api/login", { method: "POST", body: defaults });
    assert.equal(r.status, 200);
  } finally { await fresh.dispose(); }
  assert.equal((await login("admin", "admin12345", "10.0.0.9")).status, 401);
});

test("پنل و API بدون ورود در دسترس نیستند", async () => {
  const page = await call("/");
  const body = await page.text();
  assert.match(body, /name="password"/);
  assert.doesNotMatch(body, /key-form/);
  assert.match(page.headers.get("content-security-policy"), /frame-ancestors 'none'/);
  for (const [m, p] of [["GET", "state"], ["GET", "logs"], ["PUT", "main"], ["POST", "keys"], ["PATCH", "keys/1"], ["DELETE", "keys/1"]])
    assert.equal((await call("/api/" + p, { method: m })).status, 401, p);
  const http = await mf.dispatchFetch("http://panel.test/", { redirect: "manual" });
  assert.equal(http.status, 308);
});

test("همه‌ی متن‌ها و کد خطاها هر دو زبان را دارند", async () => {
  const TEXT = JSON.parse((await (await call("/")).text()).match(/const TEXT = (.*);/)[1]);
  for (const [key, pair] of Object.entries(TEXT)) {
    assert.equal(pair.length, 2, key);
    assert.ok(pair.every(Boolean), key);
    assert.doesNotMatch(pair[1], /[\u0600-\u06ff]/, key);
    assert.equal(pair[0].includes("{}"), pair[1].includes("{}"), key);
  }
  const used = [
    ...script.matchAll(/\bt\("(\w+)"|data-(?:t|label|hint)="(\w+)"|error: "(\w+)"/g),
  ].map((m) => m[1] || m[2] || m[3]);
  assert.ok(used.length > 50);
  for (const key of used) assert.ok(TEXT[key], "ترجمه ندارد: " + key);
});

test("ورود، کوکی امن و محدودیت تلاش", async () => {
  assert.equal((await login("admin", "wrong")).status, 401);
  assert.equal((await login("wrong", "s3cret")).status, 401);
  const ok = await login("admin", "s3cret");
  assert.equal(ok.status, 200);
  const set = ok.headers.get("set-cookie");
  for (const flag of ["HttpOnly", "Secure", "SameSite=Strict"]) assert.ok(set.includes(flag));
  cookie = set.split(";")[0];
  assert.match(await (await call("/", { headers: { cookie } })).text(), /key-form/);

  const tries = await Promise.all(Array.from({ length: 12 }, () => login("admin", "x", "2001:db8:1:2::5")));
  assert.equal(tries.filter((r) => r.status === 401).length, 5);
  assert.equal((await login("admin", "s3cret", "2001:db8:1:2::9")).status, 429, "کل /64 بسته است");
  assert.equal((await login("admin", "s3cret", "10.0.0.2")).status, 200);
});

test("درخواست از سایت دیگر رد می‌شود", async () => {
  assert.equal((await api("POST", "keys", { name: "x" }, { origin: "https://evil.test" })).status, 403);
});

test("توکن اصلی اعتبارسنجی می‌شود و به مرورگر برنمی‌گردد", async () => {
  assert.equal((await api("POST", "keys", { name: "زود" })).status, 400);
  assert.equal((await api("PUT", "main", { token: "bad" })).status, 400);
  assert.equal((await api("PUT", "main", { token: "123456789:AAwrong_wrong_wrong_wrong_wrong_wr" })).status, 400);
  assert.equal((await api("PUT", "main", { token: REAL })).status, 200);
  const text = await (await api("GET", "state")).text();
  assert.ok(text.includes("my_bot"));
  assert.ok(!text.includes(REAL));
});

test("فوروارد به API اصلی با متد، کوئری و بدنه", async () => {
  const k = await newKey("فروشگاه");
  assert.match(k.token, /^123456789:[\w-]{35}$/);
  const payload = Buffer.from([0, 255, 1, 254, 10, 13]);
  seen.length = 0;
  const r = await call(`/bot${k.token}/sendDocument?chat_id=5&text=a%20b`, {
    method: "POST", body: payload,
    headers: { "content-type": "application/x-test", cookie, "cf-connecting-ip": "5.6.7.8" },
  });
  assert.equal(r.status, 200);
  assert.equal((await r.json()).ok, true);
  assert.equal(seen[0].url, `/bot${REAL}/sendDocument?chat_id=5&text=a%20b`);
  assert.equal(seen[0].method, "POST");
  assert.deepEqual(seen[0].body, payload);
  assert.equal(seen[0].headers["content-type"], "application/x-test");
  assert.equal(seen[0].headers.cookie, undefined);

  const flood = await call(`/bot${k.token}/flood`);
  assert.equal(flood.status, 429);
  assert.equal(flood.headers.get("retry-after"), "7");
  assert.equal((await call(`/bot${encodeURIComponent(k.token)}/getMe`)).status, 200);

  const file = await call(`/file/bot${k.token}/photos/a.html`);
  assert.equal(await file.text(), "<script>1</script>");
  assert.match(file.headers.get("content-security-policy"), /sandbox/);

  const [entry] = await eventually(async () => {
    const l = await logs("?key=" + k.id);
    assert.equal(l.length, 4);
    return l.filter((x) => x.method === "sendDocument");
  });
  assert.equal(entry.ip, "5.6.7.8");
  assert.ok(Math.abs(entry.at - Date.now()) < 60000);
  const row = (await keys()).find((x) => x.id === k.id);
  assert.equal(row.today, 4);
  assert.equal(row.total, 4);
});

test("توکن ناشناس به تلگرام نمی‌رسد", async () => {
  seen.length = 0;
  assert.equal((await call(`/bot${REAL}/getMe`)).status, 401);
  assert.equal((await call("/bot%/getMe")).status, 401);
  assert.equal(seen.length, 0);
});

test("توقف، فعال‌سازی، تغییر اسم و حذف", async () => {
  const a = await newKey("الف"), b = await newKey("ب");
  const hit = async (k) => (await call(`/bot${k.token}/getMe`)).status;
  await api("PATCH", "keys/" + a.id, { active: false });
  seen.length = 0;
  assert.equal(await hit(a), 403);
  assert.equal(seen.length, 0);
  assert.equal(await hit(b), 200, "بقیه کار می‌کنند");
  await api("PATCH", "keys/" + a.id, { name: "الف جدید" });
  const row = (await keys()).find((k) => k.id === a.id);
  assert.equal(row.name, "الف جدید");
  assert.equal(row.active, 0, "تغییر اسم وضعیت را عوض نمی‌کند");
  await api("PATCH", "keys/" + a.id, { active: true });
  assert.equal(await hit(a), 200);
  await eventually(async () => assert.equal((await logs("?key=" + a.id)).length, 2));
  assert.equal((await api("DELETE", "keys/" + a.id)).status, 200);
  assert.equal(await hit(a), 401);
  assert.equal((await logs()).find((l) => l.name === "الف جدید").deleted, 1);
});

test("درخواست‌های هم‌زمان دقیق شمرده و صفحه‌بندی می‌شوند", async () => {
  const k = await newKey("شلوغ");
  await Promise.all(Array.from({ length: 120 }, () => call(`/bot${k.token}/getMe`).then((r) => r.text())));
  await eventually(async () => assert.equal((await keys()).find((x) => x.id === k.id).today, 120));
  const first = await logs("?key=" + k.id);
  const second = await logs(`?key=${k.id}&before=${first.at(-1).id}`);
  assert.deepEqual([first.length, second.length], [100, 20]);
});

test("Cron فقط لاگ روزهای قبل را پاک می‌کند", async () => {
  const count = () => db.prepare("SELECT COUNT(*) c FROM logs").first("c");
  const current = await count();
  const k = (await keys())[0];
  await db.prepare("INSERT INTO logs (key_id,key_name,method,ip,at,day,forwarded) VALUES (?,'x','old','1.1.1.1',1,'2020-01-01',1)").bind(k.id).run();
  await db.prepare("UPDATE keys SET day='2020-01-01' WHERE id=?").bind(k.id).run();
  assert.ok(!(await logs()).some((l) => l.method === "old"));
  assert.equal((await keys()).find((x) => x.id === k.id).today, 0);
  await (await mf.getWorker()).scheduled({ cron: "0 0 * * *" });
  assert.equal(await count(), current);
});

test("خروج، نشست را در سرور باطل می‌کند", async () => {
  assert.equal((await api("POST", "logout")).status, 200);
  assert.equal((await api("GET", "state")).status, 401);
});
