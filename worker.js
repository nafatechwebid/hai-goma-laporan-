// HAI GOMA - Laporan Admin & Keuangan | Cloudflare Worker + D1
// Secrets yang wajib diisi: TEAM_PASSWORD, FINANCE_PASSWORD, SESSION_SECRET
// Opsional: FINANCE_USER (kalau diisi, halaman /finance tetap minta user; kosong = cukup password)

const COLS = { reports: "team", exp: "finance", inc: "finance" };
const TEAM_TTL = 30 * 86400;
const FIN_TTL = 8 * 3600;
const MAX_BODY = 1_800_000;
const SYNC_LIMIT = 200;
const SYNC_BYTES = 3_000_000;
// Kolom milik finance di dalam dokumen "reports". Tim tidak boleh melihat / mengubahnya.
const FIN_FIELDS = ["pemasukan", "tglTransfer", "rekening"];
const stripFin = (txt) => {
  try { const o = JSON.parse(txt); FIN_FIELDS.forEach((k) => delete o[k]); return JSON.stringify(o); }
  catch { return "{}"; }
};
const enc = new TextEncoder();

const json = (o, status = 200, headers = {}) =>
  new Response(JSON.stringify(o), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...headers },
  });

async function hmac(secret, msg) {
  const k = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(msg)));
  let s = "";
  for (const b of sig) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function safeEq(a, b) {
  a = String(a); b = String(b);
  let r = a.length ^ b.length;
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) r |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return r === 0;
}

async function pwOk(env, given, expected) {
  return safeEq(await hmac(env.SESSION_SECRET, "pw:" + given), await hmac(env.SESSION_SECRET, "pw:" + expected));
}

function getCookie(req, name) {
  const m = (req.headers.get("cookie") || "").match(new RegExp("(?:^|; )" + name + "=([^;]*)"));
  return m ? m[1] : "";
}

async function makeToken(env, role, ttl) {
  const exp = Math.floor(Date.now() / 1000) + ttl;
  const p = role + "." + exp;
  return p + "." + (await hmac(env.SESSION_SECRET, p));
}

async function checkToken(env, tok, role) {
  const [r, e, s] = String(tok).split(".");
  if (r !== role || !e || !s || +e < Date.now() / 1000) return false;
  return safeEq(s, await hmac(env.SESSION_SECRET, r + "." + e));
}

const setCookie = (n, v, ttl) => `${n}=${v}; Path=/; Max-Age=${ttl}; HttpOnly; Secure; SameSite=Strict`;

async function session(req, env) {
  const team = await checkToken(env, getCookie(req, "gm_t"), "team");
  const finance = await checkToken(env, getCookie(req, "gm_f"), "finance");
  return { team, finance };
}

async function readJson(req) {
  const t = await req.text();
  if (t.length > MAX_BODY) throw Object.assign(new Error("Data terlalu besar"), { status: 413 });
  try { return JSON.parse(t || "{}"); } catch { throw Object.assign(new Error("Format salah"), { status: 400 }); }
}

const validId = (s) => typeof s === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(s);

async function handleApi(req, env, url) {
  if (!env.SESSION_SECRET || !env.TEAM_PASSWORD || !env.FINANCE_PASSWORD)
    return json({ error: "Secret belum diisi di Worker" }, 500);

  const path = url.pathname;
  const method = req.method;

  if (path === "/api/me" && method === "GET") {
    const s = await session(req, env);
    return json({ team: s.team, finance: s.finance });
  }

  if (path === "/api/login" && method === "POST") {
    const ip = req.headers.get("CF-Connecting-IP") || "x";
    const now = Date.now();
    const f = await env.DB.prepare("SELECT COUNT(*) AS c FROM login_fail WHERE ip=? AND ts>?").bind(ip, now - 900000).first();
    if (f && f.c >= 8) return json({ error: "Terlalu banyak percobaan. Coba lagi 15 menit." }, 429);

    const b = await readJson(req);
    const fail = async (status) => {
      await env.DB.batch([
        env.DB.prepare("INSERT INTO login_fail (ip, ts) VALUES (?, ?)").bind(ip, now),
        env.DB.prepare("DELETE FROM login_fail WHERE ts<?").bind(now - 86400000),
      ]);
      return json({ error: "Password salah" }, status);
    };

    if (b.role === "team") {
      if (!(await pwOk(env, String(b.password || ""), env.TEAM_PASSWORD))) return fail(401);
      const tok = await makeToken(env, "team", TEAM_TTL);
      return json({ ok: true }, 200, { "set-cookie": setCookie("gm_t", tok, TEAM_TTL) });
    }
    if (b.role === "finance") {
      // Finance login sendiri lewat halaman /finance (cukup password). Kalau FINANCE_USER diisi, user ikut dicek.
      const wantUser = String(env.FINANCE_USER || "").trim().toLowerCase();
      const userOk = !wantUser || String(b.user || "").trim().toLowerCase() === wantUser;
      const passOk = await pwOk(env, String(b.password || ""), env.FINANCE_PASSWORD);
      if (!userOk || !passOk) return fail(403);
      const tok = await makeToken(env, "finance", FIN_TTL);
      return json({ ok: true }, 200, { "set-cookie": setCookie("gm_f", tok, FIN_TTL) });
    }
    return json({ error: "Role tidak dikenal" }, 400);
  }

  if (path === "/api/lock" && method === "POST")
    return json({ ok: true }, 200, { "set-cookie": setCookie("gm_f", "", 0) });

  if (path === "/api/logout" && method === "POST") {
    const h = new Headers({ "content-type": "application/json", "cache-control": "no-store" });
    h.append("set-cookie", setCookie("gm_t", "", 0));
    h.append("set-cookie", setCookie("gm_f", "", 0));
    return new Response('{"ok":true}', { headers: h });
  }

  // Semua endpoint di bawah ini butuh login tim ATAU login finance
  const s = await session(req, env);
  if (!s.team && !s.finance) return json({ error: "Belum login" }, 401);

  if (path === "/api/sync" && method === "GET") {
    const since = Math.max(0, +url.searchParams.get("since") || 0);
    const cols = Object.keys(COLS).filter((c) => COLS[c] === "team" || s.finance);
    const ph = cols.map(() => "?").join(",");
    const rs = await env.DB.prepare(
      `SELECT col, id, data, deleted, updated_at FROM docs WHERE updated_at>=? AND col IN (${ph}) ORDER BY updated_at LIMIT ${SYNC_LIMIT}`
    ).bind(since, ...cols).all();
    let rows = rs.results || [];
    // Baris bisa memuat gambar bukti (base64). Batasi ukuran respons agar tidak membengkak.
    let size = 0, cut = rows.length;
    for (let i = 0; i < rows.length; i++) {
      size += (rows[i].data || "").length;
      if (size > SYNC_BYTES && i > 0) { cut = i; break; }
    }
    const more = cut < rows.length || rows.length >= SYNC_LIMIT;
    rows = rows.slice(0, cut);
    if (!s.finance) rows = rows.map((r) => (r.col === "reports" && !r.deleted ? { ...r, data: stripFin(r.data) } : r));
    return json({ rows, more });
  }

  if (path === "/api/doc" && method === "POST") {
    const b = await readJson(req);
    const need = COLS[b.col];
    if (!need) return json({ error: "Koleksi tidak valid" }, 400);
    if (need === "finance" && !s.finance) return json({ error: "Akses finance diperlukan" }, 403);
    if (!validId(b.id) || !b.data || typeof b.data !== "object" || Array.isArray(b.data))
      return json({ error: "Data tidak valid" }, 400);
    b.data.id = b.id;
    if (b.col === "reports" && !s.finance) {
      // Tim tidak boleh mengisi/mengubah data keuangan; nilai lama dari database dipertahankan.
      FIN_FIELDS.forEach((k) => delete b.data[k]);
      const old = await env.DB.prepare("SELECT data FROM docs WHERE col=? AND id=? AND deleted=0").bind(b.col, b.id).first();
      if (old) {
        try { const o = JSON.parse(old.data); FIN_FIELDS.forEach((k) => { if (o[k] !== undefined) b.data[k] = o[k]; }); } catch {}
      }
    }
    await env.DB.prepare(
      `INSERT INTO docs (col, id, data, deleted, updated_at) VALUES (?, ?, ?, 0, ?)
       ON CONFLICT(col, id) DO UPDATE SET data=excluded.data, deleted=0, updated_at=excluded.updated_at`
    ).bind(b.col, b.id, JSON.stringify(b.data), Date.now()).run();
    return json({ ok: true });
  }

  if (path === "/api/del" && method === "POST") {
    const b = await readJson(req);
    const need = COLS[b.col];
    if (!need) return json({ error: "Koleksi tidak valid" }, 400);
    if (need === "finance" && !s.finance) return json({ error: "Akses finance diperlukan" }, 403);
    if (!validId(b.id)) return json({ error: "Data tidak valid" }, 400);
    await env.DB.prepare("UPDATE docs SET deleted=1, data='{}', updated_at=? WHERE col=? AND id=?")
      .bind(Date.now(), b.col, b.id).run();
    return json({ ok: true });
  }

  return json({ error: "Tidak ditemukan" }, 404);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname.startsWith("/api/")) {
      try {
        return await handleApi(req, env, url);
      } catch (e) {
        return json({ error: e.message || "Server error" }, e.status || 500);
      }
    }
    // Halaman khusus keuangan: /finance memuat aplikasi yang sama, tapi hanya menampilkan bagian Keuangan
    const page = url.pathname === "/finance" || url.pathname === "/finance/"
      ? await env.ASSETS.fetch(new Request(new URL("/", req.url), req))
      : await env.ASSETS.fetch(req);
    // Jangan simpan halaman di cache browser/Cloudflare supaya versi terbaru langsung tampil
    const ct = page.headers.get("content-type") || "";
    if (!ct.includes("text/html")) return page;
    const h = new Headers(page.headers);
    h.set("cache-control", "no-store");
    return new Response(page.body, { status: page.status, headers: h });
  },
};
