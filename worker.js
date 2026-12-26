// LSR Keys 3 - server and private page (Cloudflare Worker + D1 database)
//
//   POST /v1/app    the Windows app asks: is this PC active, is there a new keymap, is there a new app?
//                   Every answer is signed, so nobody can fake this server.
//   GET  /v1/file   the parts of an app update (the app checks your seal before it uses them).
//   /admin          your private page (password = ADMIN_KEY).
//
// Settings in Cloudflare (the Worker > Settings):
//   D1 database binding named  DB
//   Secret  SIGN_KEY    (LSR Owner Tool > Copy server key)
//   Secret  ADMIN_KEY   (your own password for the private page, 10 letters or more)
// The tables are made automatically the first time.

const APP = "LSR Keys";
const DAY = 86400;
const now = () => Math.floor(Date.now() / 1000);
const MODES = [["5", "720P"], ["43096", "1080P"], ["43097", "2K"]];
const modeName = (m) => (MODES.find((x) => x[0] === m) || [m, m])[1];

/* ---------- database ---------- */
const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS pcs (
     code TEXT PRIMARY KEY, tok TEXT, first_seen INTEGER, last_seen INTEGER, ver TEXT, win TEXT, country TEXT,
     status TEXT NOT NULL DEFAULT 'new', until INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL DEFAULT '',
     note TEXT NOT NULL DEFAULT '', test INTEGER NOT NULL DEFAULT 0, puts INTEGER NOT NULL DEFAULT 0,
     mode TEXT NOT NULL DEFAULT '', got INTEGER NOT NULL DEFAULT 0, got_at INTEGER)`,
  `CREATE TABLE IF NOT EXISTS maps (id INTEGER PRIMARY KEY AUTOINCREMENT, mode TEXT, app TEXT, xml TEXT, nkeys INTEGER, note TEXT, made INTEGER)`,
  `CREATE TABLE IF NOT EXISTS apps (id INTEGER PRIMARY KEY AUTOINCREMENT, ver TEXT, size INTEGER, sha TEXT, sig TEXT, pub TEXT, parts INTEGER, note TEXT, made INTEGER, done INTEGER NOT NULL DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS appparts (id INTEGER, n INTEGER, data TEXT, PRIMARY KEY(id,n))`,
  `CREATE TABLE IF NOT EXISTS slots (slot TEXT PRIMARY KEY, live INTEGER NOT NULL DEFAULT 0, test INTEGER NOT NULL DEFAULT 0, prev INTEGER NOT NULL DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS hist (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER, code TEXT, what TEXT)`,
  `CREATE INDEX IF NOT EXISTS hist_code ON hist(code, id)`,
  `CREATE TABLE IF NOT EXISTS fails (who TEXT, at INTEGER)`,
];
let ready = false;
async function prepare(env) {
  if (ready) return;
  for (const s of SCHEMA) await env.DB.prepare(s).run();
  ready = true;
}
const run = (env, sql, ...a) => env.DB.prepare(sql).bind(...a).run();
const one = (env, sql, ...a) => env.DB.prepare(sql).bind(...a).first();
const all = async (env, sql, ...a) => (await env.DB.prepare(sql).bind(...a).all()).results || [];
const note = (env, code, what) => run(env, "INSERT INTO hist(at,code,what) VALUES(?,?,?)", now(), code, what);
/* ---------- small helpers ---------- */
const enc = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b)));
const unb64 = (s) => Uint8Array.from(atob(s.trim()), (c) => c.charCodeAt(0));
const sha = async (t) => hex(await crypto.subtle.digest("SHA-256", enc.encode(t)));
async function hmac(key, text) {
  const k = await crypto.subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(text)));
}
function same(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const plain = (v, n) => String(v ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, n);
const CODE = /^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){2}$/;

/* ---------- the hidden buyer mark ----------
 * Every position has 6 decimals. The last one (0.002 of a pixel) is made odd or even in a pattern that
 * only this server can work out for each device code. It is tied to the key it belongs to, not to its place in
 * the file, so it survives if somebody moves or deletes a few keys. */
function fnv(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
  return h;
}
async function pattern(env, code) {
  const a = await hmac(env.SIGN_KEY, "mark1|" + code);
  return (key) => { const n = fnv(key) & 255; return (a[n >> 3] >> (n & 7)) & 1; };
}
function eachPoint(xml, fn) {      // fn(key, "0.123456") -> text to put there
  let item = "";
  return xml.replace(/<([A-Za-z]+)\b[^>]*>/g, (tag, el) => {
    const at = (n) => (tag.match(new RegExp(`\\b${n}="([^"]*)"`)) || [])[1] || "";
    if (el.startsWith("KeyMapping")) item = at("ItemName");
    const id = [item, el, at("EnableSwitch"), at("DisableSwitch"), at("AsciiCode")].join("|");
    return tag.replace(/\b(Point_[XY])="(0\.\d{6})"/g, (m, ax, v) => (Number(v) < 0.001 ? m : `${ax}="${fn(id + "|" + ax, v)}"`));
  });
}
async function mark(env, xml, code) {
  const bit = await pattern(env, code);
  return eachPoint(xml, (k, v) => {
    const d = v.charCodeAt(7) - 48;
    return (d & 1) === bit(k) ? v : v.slice(0, 7) + (d < 9 ? d + 1 : d - 1);
  });
}
async function whoseFile(env, xml) {
  const pts = [];
  eachPoint(xml, (k, v) => { pts.push([k, (v.charCodeAt(7) - 48) & 1]); return v; });
  const out = [];
  if (pts.length >= 60)
    for (const d of await all(env, "SELECT code,name FROM pcs WHERE puts>0")) {
      const bit = await pattern(env, d.code);
      out.push({ ...d, score: pts.filter(([k, b]) => bit(k) === b).length / pts.length });
    }
  return { points: pts.length, list: out.sort((a, b) => b.score - a.score).slice(0, 3) };
}

/* ---------- reading a GameLoop layout file ---------- */
function readLayout(text) {
  const t = String(text || "").replace(/^\ufeff/, "").replace(/\r\n/g, "\n");
  if (t.length > 600000) return { bad: "The file is too big to be a key layout." };
  const app = [...t.matchAll(/<Item\b[^>]*\bApkName="([A-Za-z0-9_.]{3,80})"/g)];
  const mode = [...t.matchAll(/<KeyMapMode\b[^>]*\bModeID="(\d{1,9})"[^>]*>/g)];
  const sol = [...t.matchAll(/<KeyMapSolution\b[^>]*>[\s\S]*?<\/KeyMapSolution>/g)];
  if (app.length !== 1 || mode.length !== 1 || sol.length !== 1) return { bad: "This isn't a GameLoop key layout file with exactly one layout in it." };
  const keys = (sol[0][0].match(/<KeyMapping(Ex)?\b/g) || []).length;
  if (keys < 5) return { bad: "This layout has almost no keys in it." };
  if (/<!|<\?/.test(sol[0][0])) return { bad: "This file has something in it that a key layout never has." };
  const name = (mode[0][0].match(/\bName="([^"]{0,40})"/) || [])[1] || "";
  return { app: app[0][1], mode: mode[0][1], mode_name: name, xml: sol[0][0], keys };
}

/* ---------- slots: what everybody has, and what only your test PCs have ---------- */
async function slotsNow(env) {
  const r = {};
  for (const s of await all(env, "SELECT * FROM slots")) r[s.slot] = s;
  return r;
}
const pick = (s, test) => (s ? (test && s.test ? s.test : s.live) : 0);

const plan = (ends) => (ends ? `until ${date(ends)}` : "forever");

/* ---------- the app ---------- */
function stateOf(d) {
  if (d.status === "on") return d.until === 0 || d.until > now() ? "on" : "expired";
  return d.status === "off" ? "off" : "new";
}
async function signed(env, obj) {
  const p = JSON.stringify(obj);
  const k = await crypto.subtle.importKey("pkcs8", unb64(env.SIGN_KEY), { name: "Ed25519" }, false, ["sign"]);
  const s = b64(await crypto.subtle.sign({ name: "Ed25519" }, k, enc.encode("LSRK1|" + p)));
  return new Response(JSON.stringify({ p, s }), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
}
async function appCall(req, env) {
  const body = await req.text();
  if (body.length > 3000) return new Response("too big", { status: 413 });
  let m;
  try { m = JSON.parse(body); } catch { return new Response("bad", { status: 400 }); }
  const code = String(m.code || ""), tok = String(m.tok || ""), nonce = String(m.nonce || "");
  if (!CODE.test(code) || !/^[0-9a-f]{64}$/.test(tok) || !/^[0-9a-f]{32}$/.test(nonce)) return new Response("bad", { status: 400 });
  await prepare(env);
  const t = now(), th = await sha("tok|" + tok);
  const ver = plain(m.ver, 12), win = plain(m.win, 24), country = plain(req.cf && req.cf.country, 4);
  let d = await one(env, "SELECT * FROM pcs WHERE code=?", code);
  if (!d) {
    const c = await one(env, "SELECT COUNT(*) n FROM pcs WHERE status='new' AND first_seen>?", t - 3600);
    if (c.n >= 200) return new Response("busy", { status: 429 });
    await run(env, "DELETE FROM pcs WHERE status='new' AND last_seen<?", t - 90 * DAY);
    await run(env, "INSERT OR IGNORE INTO pcs(code,tok,first_seen,last_seen,ver,win,country) VALUES(?,?,?,?,?,?,?)", code, th, t, t, ver, win, country);
    d = await one(env, "SELECT * FROM pcs WHERE code=?", code);
  }
  if (!d.tok) { await run(env, "UPDATE pcs SET tok=? WHERE code=? AND tok IS NULL", th, code); d = await one(env, "SELECT * FROM pcs WHERE code=?", code); }
  const base = { v: 2, code, nonce, now: t };
  if (!same(d.tok, th)) return signed(env, { ...base, state: "linked", until: 0 });
  // a waiting app asks every few seconds: write only when there's something to write
  if (m.want === 1 || !d.last_seen || t - d.last_seen >= 60 || d.ver !== ver || d.win !== win) await run(env, "UPDATE pcs SET last_seen=?,ver=?,win=?,country=? WHERE code=?", t, ver, win, country, code);
  const ans = { ...base };
  ans.state = stateOf(d); ans.until = d.until;
  if (ans.state === "on") {
    const s = await slotsNow(env);
    for (const [id] of MODES) ans["m" + id] = pick(s[id], d.test);
    const u = pick(s.app, d.test), a = u ? await one(env, "SELECT id,ver,size,sha,sig,parts FROM apps WHERE id=? AND done=1", u) : null;
    if (a) { ans.upd_id = a.id; ans.upd_ver = a.ver; ans.upd_size = a.size; ans.upd_sha = a.sha; ans.upd_sig = a.sig; ans.upd_parts = a.parts; }
    const mode = String(m.mode || ""), want = m.want === 1 && MODES.some((x) => x[0] === mode) ? pick(s[mode], d.test) : 0;
    const l = want ? await one(env, "SELECT * FROM maps WHERE id=?", want) : null;
    if (l) {
      ans.app = l.app; ans.mode = mode; ans.map = l.id; ans.xml = await mark(env, l.xml, code);
      await run(env, "UPDATE pcs SET puts=puts+1,mode=?,got=?,got_at=? WHERE code=?", mode, l.id, t, code);
      await note(env, code, `${m.quiet ? "Silent update" : "Loaded"}: ${modeName(mode)} keymap (no. ${l.id})`);
    }
  }
  return signed(env, ans);
}
async function filePart(u, env) {
  await prepare(env);
  const id = Number(u.searchParams.get("id")) || 0, n = Number(u.searchParams.get("n")) || 0;
  const r = await one(env, "SELECT data FROM appparts WHERE id=? AND n=?", id, n);
  return r ? new Response(r.data, { headers: { "Content-Type": "text/plain", "Cache-Control": "public, max-age=86400" } }) : new Response("", { status: 404 });
}

/* ---------- dashboard: sign in ---------- */
const COOKIE = "lsrk";
async function session(env, until) { return `${until}.${hex(await hmac(env.ADMIN_KEY + "|" + env.SIGN_KEY, "session|" + until))}`; }
async function signedIn(req, env) {
  const c = (req.headers.get("Cookie") || "").match(new RegExp(`(?:^|;\\s*)${COOKIE}=(\\d+)\\.([0-9a-f]{64})`));
  return !!c && Number(c[1]) > now() && same(`${c[1]}.${c[2]}`, await session(env, Number(c[1])));
}
async function signIn(req, env) {
  const who = (await sha("ip|" + env.SIGN_KEY + (req.headers.get("CF-Connecting-IP") || ""))).slice(0, 24), t = now();
  await run(env, "DELETE FROM fails WHERE at<?", t - DAY);
  const f = await one(env, "SELECT COUNT(*) n FROM fails WHERE who=? AND at>?", who, t - 900);
  if (f.n >= 8) return page("Sign in", loginBox("Too many tries. Wait 15 minutes."), 429);
  const pw = String((await req.formData()).get("pw") || "");
  if (!same(await sha(pw), await sha(env.ADMIN_KEY))) {
    await run(env, "INSERT INTO fails(who,at) VALUES(?,?)", who, t);
    return page("Sign in", loginBox("Wrong password."), 403);
  }
  return new Response(null, { status: 303, headers: { Location: "/admin", "Set-Cookie": `${COOKIE}=${await session(env, t + 30 * DAY)}; Path=/admin; Max-Age=${30 * DAY}; HttpOnly; Secure; SameSite=Strict` } });
}

/* ---------- private page: actions ---------- */
const go = (where) => new Response(null, { status: 303, headers: { Location: where } });
// the last second of the day you pick, Indian time. 0 = never ends, -1 = not a good date
const ENDS = (f) => {
  if (f.get("life")) return 0;
  const m = String(f.get("until") || "").match(/^(\d{4})-(\d{2})-(\d{2})$/), e = m ? Math.floor(Date.parse(`${m[0]}T23:59:59+05:30`) / 1000) : NaN;
  return e > now() && e < now() + 3700 * DAY ? e : -1;
};
async function toEveryone(env, slot) {
  const s = await one(env, "SELECT * FROM slots WHERE slot=?", slot);
  if (!s || !s.test) return false;
  await run(env, "UPDATE slots SET prev=live,live=test,test=0 WHERE slot=?", slot);
  return true;
}
async function act(req, env) {
  const f = await req.formData(), a = String(f.get("a") || ""), t = now();
  const code = String(f.get("code") || "").toUpperCase().replace(/[^0-9A-Z]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1").replace(/^(.{4})(.{4})(.{4})$/, "$1-$2-$3");
  const back = (msg, tab = "") => go(`/admin${tab}${tab.includes("?") ? "&" : "?"}m=${encodeURIComponent(msg)}`);
  /* keymaps */
  if (a === "map") {
    const L = readLayout(f.get("text")), nt = plain(f.get("note"), 80), to = MODES.filter(([id]) => f.get("to" + id));
    if (L.bad) return back(L.bad, "/keymaps");
    if (!to.length) return back("Tick at least one mode: 720P, 1080P or 2K.", "/keymaps");
    for (const [id] of to) {
      const r = await run(env, "INSERT INTO maps(mode,app,xml,nkeys,note,made) VALUES(?,?,?,?,?,?)", id, L.app, L.xml, L.keys, nt, t);
      await run(env, "INSERT INTO slots(slot,test) VALUES(?,?) ON CONFLICT(slot) DO UPDATE SET test=excluded.test", id, r.meta.last_row_id);
      // old ones that nobody uses any more
      await run(env, "DELETE FROM maps WHERE mode=? AND id NOT IN (SELECT id FROM maps WHERE mode=? ORDER BY id DESC LIMIT 10) AND id NOT IN (SELECT live FROM slots UNION SELECT test FROM slots UNION SELECT prev FROM slots)", id, id);
    }
    return back(`Saved for ${to.map((x) => x[1]).join(", ")}. Only your test PCs get it now. When it works, press "Send to everyone".`, "/keymaps");
  }
  if (a === "mapall") {
    let n = 0;
    for (const [id] of MODES) if (await toEveryone(env, id)) n++;
    return back(n ? "Sent to everyone. Each PC takes it by itself the next time it starts or opens the app." : "There is nothing new to send.", "/keymaps");
  }
  if (a === "mapdrop") {
    await run(env, "UPDATE slots SET test=0 WHERE slot<>'app'");
    return back("The new keymap is thrown away. Everybody keeps what they have.", "/keymaps");
  }
  if (a === "mapback") {
    const id = String(f.get("slot") || ""), s = MODES.some((x) => x[0] === id) ? await one(env, "SELECT * FROM slots WHERE slot=?", id) : null;
    if (!s || !s.prev || !(await one(env, "SELECT 1 x FROM maps WHERE id=?", s.prev))) return back("There is no older one to go back to.", "/keymaps");
    await run(env, "UPDATE slots SET live=prev,prev=live WHERE slot=?", id);
    return back(`${modeName(id)}: everybody goes back to the one before.`, "/keymaps");
  }
  /* app updates */
  if (a === "appnew") {
    const h = Object.fromEntries(["ver", "size", "sha", "sig", "pub", "parts"].map((k) => [k, String(f.get(k) || "")]));
    if (!/^\d{1,3}(\.\d{1,3}){1,2}$/.test(h.ver) || !/^\d{5,8}$/.test(h.size) || !/^[0-9a-f]{128}$/.test(h.sha) || !/^[0-9a-f]{128}$/.test(h.sig) || !/^[0-9a-f]{64}$/.test(h.pub) || !/^\d{1,2}$/.test(h.parts)) return new Response("This isn't an app update file from the Owner Tool.", { status: 400 });
    const first = await one(env, "SELECT pub FROM apps WHERE done=1 ORDER BY id LIMIT 1");
    if (first && first.pub !== h.pub) return new Response("This file was sealed with different secret keys than your earlier updates. Your buyers' apps would refuse it. Put your old PRIVATE folder back and make the file again.", { status: 400 });
    await run(env, "DELETE FROM apps WHERE done=0");
    const r = await run(env, "INSERT INTO apps(ver,size,sha,sig,pub,parts,note,made) VALUES(?,?,?,?,?,?,?,?)", h.ver, Number(h.size), h.sha, h.sig, h.pub, Number(h.parts), plain(f.get("note"), 80), t);
    return new Response(String(r.meta.last_row_id));
  }
  if (a === "apppart") {
    const id = Number(f.get("id")) || 0, n = Number(f.get("n")), d = String(f.get("data") || "");
    if (!(await one(env, "SELECT 1 x FROM apps WHERE id=? AND done=0 AND parts>?", id, n)) || d.length > 700000 || !/^[A-Za-z0-9+/=]+$/.test(d)) return new Response("bad part", { status: 400 });
    await run(env, "INSERT INTO appparts(id,n,data) VALUES(?,?,?) ON CONFLICT(id,n) DO UPDATE SET data=excluded.data", id, n, d);
    return new Response("ok");
  }
  if (a === "appdone") {
    const id = Number(f.get("id")) || 0, h = await one(env, "SELECT * FROM apps WHERE id=? AND done=0", id), c = await one(env, "SELECT COUNT(*) n FROM appparts WHERE id=?", id);
    if (!h || c.n !== h.parts) return new Response("some parts are missing", { status: 400 });
    await run(env, "UPDATE apps SET done=1 WHERE id=?", id);
    await run(env, "INSERT INTO slots(slot,test) VALUES('app',?) ON CONFLICT(slot) DO UPDATE SET test=excluded.test", id);
    await run(env, "DELETE FROM apps WHERE id NOT IN (SELECT id FROM apps ORDER BY id DESC LIMIT 4) AND id NOT IN (SELECT live FROM slots UNION SELECT test FROM slots)");
    await run(env, "DELETE FROM appparts WHERE id NOT IN (SELECT id FROM apps)");
    return new Response("ok");
  }
  if (a === "appall") return back((await toEveryone(env, "app")) ? "Sent to everyone. Each PC takes it by itself the next time it starts or opens the app." : "There is nothing new to send.", "/updates");
  if (a === "appdrop") { await run(env, "UPDATE slots SET test=0 WHERE slot='app'"); return back("The new app version is thrown away.", "/updates"); }
  /* buyers */
  if (!CODE.test(code)) return back("That isn't a device code. It looks like 7F3A-91KD-2XQP.");
  let d = await one(env, "SELECT * FROM pcs WHERE code=?", code);
  if (a === "set") {        // Turn on, or change the date: one button for both
    const ends = ENDS(f), name = plain(f.get("name"), 60);
    if (ends < 0) return back("Pick the last day on the calendar: today or later.");
    const was = d ? stateOf(d) : "";
    if (!d) await run(env, "INSERT INTO pcs(code,first_seen,name,status,until) VALUES(?,?,?,'on',?)", code, t, name, ends);
    else await run(env, "UPDATE pcs SET status='on',until=?,name=? WHERE code=?", ends, name || d.name, code);
    await note(env, code, `${was === "on" ? "Date changed" : "Turned on"}: ${plan(ends)}`);
    const n = name || (d && d.name) || code;
    if (!d || !d.last_seen) return back(`${n} is on ${plan(ends)}. This code hasn't opened the app yet, so check it for a typing mistake.`);
    return back(was === "on" ? `${n} now works ${plan(ends)}. The buyer does nothing.` : `${n} is on ${plan(ends)}. The app turns on by itself in a few seconds.`);
  }
  if (!d) return back("That device code isn't in the list.");
  const who = d.name || code;
  if (a === "save") {
    await run(env, "UPDATE pcs SET name=?,note=?,test=? WHERE code=?", plain(f.get("name"), 60), plain(f.get("note"), 200), f.get("test") ? 1 : 0, code);
    return back("Saved.");
  }
  if (a === "off") { await run(env, "UPDATE pcs SET status='off' WHERE code=?", code); await note(env, code, "Turned off"); return back(`${who} is off. The keys go when that PC next starts or opens the app. To turn it on again, pick a date.`); }
  if (a === "relink") { await run(env, "UPDATE pcs SET tok=NULL WHERE code=?", code); await note(env, code, "PC link reset"); return back(`${who} can link again. Ask them to open the app now.`); }
  if (a === "delete") { for (const x of ["pcs", "hist"]) await run(env, `DELETE FROM ${x} WHERE code=?`, code); return back(`${who} deleted.`); }
  return back("Nothing changed.");
}

/* ---------- private page ---------- */
const fmt = (o) => new Intl.DateTimeFormat("en-IN", { timeZone: "Asia/Kolkata", ...o });
const date = (s) => fmt({ day: "numeric", month: "short", year: "numeric" }).format(new Date(s * 1000));
const time = (s) => fmt({ day: "numeric", month: "short", hour: "numeric", minute: "2-digit" }).format(new Date(s * 1000));
function ago(s) {
  if (!s) return "never";
  const d = now() - s;
  return d < 90 ? "just now" : d < 5400 ? `${Math.round(d / 60)} min ago` : d < 129600 ? `${Math.round(d / 3600)} hours ago` : d < 30 * DAY ? `${Math.round(d / DAY)} days ago` : date(s);
}
const CSS = `
:root{--ink:#16233b;--soft:#5d6b84;--line:#e2e7f0;--bg:#f4f6fa;--card:#fff;--blue:#1f5eff;--blue2:#e9efff;--ok:#0b7a4b;--ok2:#e2f6ec;--warn:#9a5b00;--warn2:#fff1d9;--bad:#b3261e;--bad2:#fdeae8}
*{box-sizing:border-box}[hidden]{display:none!important}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,"Segoe UI",Roboto,sans-serif}
header{background:var(--card);border-bottom:1px solid var(--line)}.in{max-width:1080px;margin:0 auto;padding:0 20px}
header .in{display:flex;align-items:center;gap:28px;min-height:60px;flex-wrap:wrap}.brand{font-weight:700;font-size:17px}
nav{display:flex;gap:4px;flex:1}nav a{color:var(--soft);text-decoration:none;padding:8px 12px;border-radius:8px;font-weight:600}nav a.me{color:var(--blue);background:var(--blue2)}
main{padding:24px 0 60px}h1{font-size:22px;margin:0 0 4px}p{margin:0}.sub{color:var(--soft);margin-bottom:18px}
.msg{background:var(--blue2);color:#173a9c;padding:11px 15px;border-radius:10px;margin-bottom:18px;font-weight:600}
.nums{display:flex;gap:28px;margin:0 0 18px;flex-wrap:wrap}.nums div{color:var(--soft)}.nums b{display:block;font-size:26px;line-height:1.2;color:var(--ink);font-variant-numeric:tabular-nums}
.box{background:var(--card);border:1px solid var(--line);border-radius:14px;overflow:hidden;margin-bottom:20px}.pad{padding:18px}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;min-width:780px}th{font-size:13px;font-weight:600;color:var(--soft);text-align:left;padding:11px 14px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:12px 14px;border-bottom:1px solid var(--line);vertical-align:middle}tr:last-child td{border-bottom:0}td small{display:block;color:var(--soft)}
.code{font-family:ui-monospace,Consolas,monospace;font-weight:600;white-space:nowrap}
.pill{display:inline-block;padding:3px 10px;border-radius:99px;font-size:13px;font-weight:700;white-space:nowrap}.on{background:var(--ok2);color:var(--ok)}.new{background:var(--warn2);color:var(--warn)}.expired,.off{background:var(--bad2);color:var(--bad)}
button,.btn{font:inherit;font-weight:650;border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:9px;padding:9px 15px;cursor:pointer;white-space:nowrap}button:hover{border-color:#b9c4d8}
.go{background:var(--blue);border-color:var(--blue);color:#fff}.go:hover{background:#164fe0}.red{color:var(--bad)}
:focus-visible{outline:3px solid #9db8ff;outline-offset:2px}
input,select,textarea{font:inherit;color:inherit;width:100%;padding:9px 11px;border:1px solid #cdd5e3;border-radius:9px;background:#fff}textarea{min-height:130px;font:13px/1.4 ui-monospace,Consolas,monospace}
label{display:block;font-weight:600;font-size:14px;margin:0 0 14px}label input,label select,label textarea{margin-top:5px;font-weight:400}
.tools{display:flex;gap:12px;margin-bottom:14px}.tools input{max-width:340px}
dialog{border:0;border-radius:16px;padding:0;width:min(520px,calc(100vw - 24px));color:inherit;max-height:calc(100dvh - 24px)}dialog::backdrop{background:rgba(16,28,52,.45)}
.dh{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;padding:20px 22px 0}.dh h2{margin:0;font-size:19px}.db{padding:16px 22px 22px}
.plans{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;border:0;padding:0;margin:0 0 14px}.plans legend{font-weight:600;font-size:14px;padding:0;margin-bottom:6px}
.plans label{margin:0;font-weight:600;position:relative}.plans input{position:absolute;opacity:0}.plans span{display:block;text-align:center;padding:9px 4px;border:1px solid #cdd5e3;border-radius:9px;cursor:pointer}
.plans input:checked+span{border-color:var(--blue);background:var(--blue2);color:var(--blue)}.plans input:focus-visible+span{outline:3px solid #9db8ff}
.row{display:flex;gap:10px;flex-wrap:wrap}.more{border-top:1px solid var(--line);margin-top:18px;padding-top:16px}.hist{list-style:none;margin:10px 0 0;padding:0;color:var(--soft);font-size:14px}
.empty{padding:34px 20px;text-align:center;color:var(--soft)}.empty b{color:var(--ink);display:block;font-size:17px}
.login{max-width:360px;margin:12vh auto}@media(max-width:700px){.nums{gap:20px}.nums b{font-size:22px}.nums div{font-size:13px}.buy{min-width:0;display:block}.buy thead{display:none}.buy tbody{display:block}.buy tr{display:grid;grid-template-columns:1fr auto;gap:2px 12px;padding:14px;border-bottom:1px solid var(--line)}.buy td{border:0;padding:0}.buy td:nth-child(1){order:1}.buy td:nth-child(3){order:2;text-align:right}.buy td:nth-child(2){order:3}.buy td:nth-child(4){order:4;text-align:right}.buy td:nth-child(5),.buy td:nth-child(6){display:none}.buy td:nth-child(7){order:5;grid-column:1/-1;margin-top:10px}.buy td button{width:100%}}@media(max-width:560px){.plans{grid-template-columns:repeat(2,1fr)}header .in{gap:10px;padding-top:10px;padding-bottom:10px}nav{order:3;flex-basis:100%}nav a{padding:8px 9px}}`;
function page(title, body, status = 200, tab = "", js = "") {
  const n = hex(crypto.getRandomValues(new Uint8Array(12)));
  const link = (h, t) => `<a href="${h}"${tab === h ? ' class="me" aria-current="page"' : ""}>${t}</a>`;
  const top = tab ? `<header><div class="in"><span class="brand">${APP}</span><nav>${link("/admin", "Buyers")}${link("/admin/keymaps", "Keymaps")}${link("/admin/updates", "App updates")}${link("/admin/leak", "Leak check")}${link("/admin/help", "Help")}</nav><a class="btn" style="text-decoration:none" href="/admin/out">Sign out</a></div></header>` : "";
  return new Response(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${esc(title)} - ${APP}</title><style>${CSS}${CSS2}</style></head><body>${top}<main><div class="in">${body}</div></main>${js ? `<script nonce="${n}">${js}</script>` : ""}</body></html>`, {
    status, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "same-origin", "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": `default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${n}'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'` } });
}
const CSS2 = `
.keybox{border-color:#a9c0ff}.keybox .code{font-size:24px;display:block;margin:4px 0 12px;user-select:all;white-space:normal}.keybox textarea{min-height:172px;font:14px/1.5 inherit;margin-bottom:12px}
.make{display:grid;grid-template-columns:1fr 1fr;gap:0 16px}.make .cal{grid-column:1/-1}.make .go{justify-self:start}
.cal{border:0;padding:0;margin:0 0 14px;min-width:0}.cal legend{font-weight:600;font-size:14px;padding:0;margin-bottom:6px}.cal .row{align-items:center}.cal input[type=date]{width:180px}.cal .one{margin:0;font-weight:400;align-items:center}.cal .sub{margin:8px 0 0;min-height:1.5em}
.step{display:flex;gap:16px;align-items:center;flex-wrap:wrap}.step div{flex:1;min-width:240px}.checks{display:flex;gap:20px;border:0;padding:0;margin:0 0 14px;flex-wrap:wrap}.checks legend{font-weight:600;font-size:14px;margin-bottom:6px;padding:0}.checks label{margin:0;font-weight:400;display:flex;gap:8px;align-items:center}.checks input,.one input{width:18px;height:18px;margin:0}.one{display:flex;gap:10px;align-items:flex-start}
h2{font-size:18px;margin:0 0 12px}.help h2{margin:26px 0 8px}.help ol{margin:0;padding-left:22px}.help li{margin:6px 0}.help{max-width:760px}
@media(max-width:700px){.make{grid-template-columns:1fr}}`;
const loginBox = (m) => `<div class="login box pad"><h1>${APP}</h1><p class="sub">Private page</p>${m ? `<p class="msg">${esc(m)}</p>` : ""}<form method="post" action="/admin/in"><label>Password<input type="password" name="pw" autocomplete="current-password" autofocus required></label><button class="go">Sign in</button></form></div>`;
const PILL = { on: "Active", new: "Waiting", expired: "Ended", off: "Off" };
const ist = (sec) => new Date((sec + 19800) * 1000).toISOString().slice(0, 10);
const CAL = () => `<fieldset class="cal"><legend>Works until (this day included)</legend><div class="row"><input type="date" name="until" min="${ist(now())}" required aria-label="Last day">${[["d7", "7 days"], ["m1", "1 month"], ["m3", "3 months"], ["m6", "6 months"], ["m12", "1 year"]].map(([v, l]) => `<button type="button" data-add="${v}">${l}</button>`).join("")}<label class="one"><input type="checkbox" name="life" value="1"><span>Lifetime</span></label></div><p class="sub" data-say></p></fieldset>`;
const ASK = `document.querySelectorAll("[data-ask]").forEach(b=>b.onclick=e=>{if(!confirm(b.dataset.ask))e.preventDefault()});`;

async function buyers(req, env, msg) {
  const rows = await all(env, "SELECT * FROM pcs ORDER BY status='new' DESC,coalesce(last_seen,first_seen) DESC LIMIT 1000"), t = now(), s = await slotsNow(env);
  const logs = await all(env, "SELECT code,at,what FROM (SELECT code,at,what,id,ROW_NUMBER() OVER (PARTITION BY code ORDER BY id DESC) r FROM hist) WHERE r<=6 ORDER BY id DESC");
  const cnt = { on: 0, new: 0, expired: 0, off: 0 }; let soon = 0; const data = {};
  const tr = rows.map((d) => {
    const st = stateOf(d); cnt[st]++;
    const left = d.until - t; if (st === "on" && d.until && left < 7 * DAY) soon++;
    data[d.code] = { end: st !== "new" && d.until > t ? ist(d.until) : "", life: st !== "new" && d.until === 0, on: st === "on", name: d.name, note: d.note, state: st, test: d.test, seen: d.last_seen ? `${d.win ? "Windows " + d.win + ", " : ""}app ${d.ver || "?"}${d.country ? ", " + d.country : ""}, first opened ${date(d.first_seen)}` : "This PC hasn't opened the app yet.", log: logs.filter((x) => x.code === d.code).map((x) => [time(x.at), x.what]) };
    const ends = st === "new" || st === "off" ? "-" : d.until === 0 ? "Never" : date(d.until);
    const small = st === "on" && d.until ? `<small>${Math.max(1, Math.ceil(left / DAY))} days left</small>` : "";
    const cur = pick(s[d.mode], d.test), map = d.got ? `${modeName(d.mode)}<small>${cur === d.got ? "Newest" : "Gets the new one soon"}</small>` : "-";
    return `<tr data-f="${esc((d.code + " " + d.code.replace(/-/g, "") + " " + d.name + " " + d.note).toLowerCase())}"><td><b>${esc(d.name || "New PC")}</b>${d.test ? '<small><b>Test PC</b></small>' : ""}${d.note ? `<small>${esc(d.note)}</small>` : ""}</td><td class="code">${d.code}</td><td><span class="pill ${st}">${PILL[st]}</span></td><td>${ends}${small}</td><td>${map}</td><td>${ago(d.last_seen)}<small>${d.ver ? "app " + esc(d.ver) : ""}</small></td><td><button data-c="${d.code}"${st === "on" ? ">Manage" : ' class="go">Turn on'}</button></td></tr>`;
  }).join("");
  const nomap = !MODES.some(([id]) => s[id] && s[id].live);
  const body = `<h1>Buyers</h1><p class="sub">Someone opens the app and appears here. Pick a date and turn them on.</p>${msg}
${nomap ? '<p class="msg">First add your keymap: open Keymaps at the top.</p>' : ""}
<p class="msg" id="fresh" role="status" hidden>A new PC is waiting. <a href="/admin">Show it</a></p>
<div class="nums"><div><b>${cnt.new}</b>Waiting</div><div><b>${cnt.on}</b>Active</div><div><b>${soon}</b>Ending in 7 days</div><div><b>${cnt.expired + cnt.off}</b>Ended or off</div></div>
${rows.length ? `<div class="tools"><input id="q" type="search" placeholder="Find a name or device code" aria-label="Find a name or device code"></div><div class="box scroll"><table class="buy"><thead><tr><th>Buyer</th><th>Device code</th><th>Status</th><th>Ends</th><th>Keymap</th><th>Last seen</th><th></th></tr></thead><tbody>${tr}</tbody></table></div>` : '<div class="box empty"><b>No buyers yet</b>When someone opens the app, their device code appears here.</div>'}
<div class="box pad"><h2>Turn on by device code</h2><form method="post" action="/admin/do" class="make" id="mk"><label>Device code<input name="code" class="code" required autocomplete="off" placeholder="7F3A-91KD-2XQP"></label><label>Buyer name (only you see it)<input name="name" maxlength="60" autocomplete="off"></label>${CAL()}<button class="go" name="a" value="set">Turn on</button></form></div>
<dialog id="d"><div class="dh"><div><h2 id="dt" style="margin:0"></h2><span class="code" id="dc"></span></div><button type="button" id="x">Close</button></div><div class="db">
<form method="post" action="/admin/do" id="g"><input type="hidden" name="code"><label id="gn">Buyer name (only you see it)<input name="name" maxlength="60" autocomplete="off"></label>${CAL()}<button class="go" name="a" value="set" id="on"></button></form>
<form method="post" action="/admin/do" id="f" class="more"><input type="hidden" name="code"><label id="fn">Buyer name<input name="name" maxlength="60"></label><label>Note (payment, WhatsApp name...)<input name="note" maxlength="200"></label><label class="one"><input type="checkbox" name="test" value="1"><span>Test PC: gets new keymaps and app versions first</span></label>
<div class="row"><button name="a" value="save">Save</button><button name="a" value="off" class="red" id="offb">Turn off</button><button name="a" value="relink" data-ask="Let this device code link again? Do this only if the buyer reinstalled Windows or the app says the code is linked elsewhere.">Reset PC link</button><button name="a" value="delete" class="red" data-ask="Delete this buyer and their history? The keys are removed when that PC next starts or opens the app.">Delete</button></div></form>
<p class="sub" id="seen" style="margin:14px 0 0"></p><ul class="hist" id="h"></ul></div></dialog>`;
  const js = `const B=${JSON.stringify(data).replace(/</g, "\\u003c")};const $=(i)=>document.getElementById(i),d=$("d"),f=$("f"),g=$("g");
document.querySelectorAll("[data-c]").forEach(b=>b.onclick=()=>{const c=b.dataset.c,o=B[c];f.reset();g.reset();f.code.value=g.code.value=c;f.elements.name.value=g.elements.name.value=o.name;f.note.value=o.note;f.test.checked=!!o.test;
$("dt").textContent=o.name||"New PC";$("dc").textContent=c;$("on").textContent=o.on?"Change date":"Turn on";$("offb").hidden=o.state==="off"||o.state==="new";$("gn").hidden=o.on;$("fn").hidden=!o.on;if(o.end)g.until.value=o.end;if(o.life)g.life.checked=true;g.onchange();
$("seen").textContent=o.seen;$("h").replaceChildren(...o.log.map(([t,w])=>{const l=document.createElement("li");l.textContent=t+" - "+w;return l}));d.showModal()});
[f,g].forEach(z=>z.onsubmit=()=>{(z===f?g:f).elements.name.value=z.elements.name.value});
$("x").onclick=()=>d.close();const iso=d=>d.toISOString().slice(0,10),today=()=>iso(new Date(Date.now()+198e5));
[g,$("mk")].forEach(z=>{const say=z.querySelector("[data-say]"),norm=c=>c.toUpperCase().replace(/[^0-9A-Z]/g,"").replace(/O/g,"0").replace(/[IL]/g,"1").replace(/^(.{4})(.{4})(.{4})$/,"$1-$2-$3");
z.onchange=z.oninput=()=>{const l=z.life.checked,v=z.until.value;z.until.disabled=l;z.until.required=!l;say.textContent=l?"Never ends.":v?new Date(v+"T12:00:00Z").toLocaleDateString("en-IN",{weekday:"long",day:"numeric",month:"long",year:"numeric",timeZone:"UTC"})+", "+(n=>n<0?"already over":n===0?"today":n+(n===1?" day":" days")+" from today")(Math.round((Date.parse(v)-Date.parse(today()))/864e5)):""};
z.querySelectorAll("[data-add]").forEach(b=>b.onclick=()=>{const o=B[norm(z.code.value)]||{},from=o.on&&o.end&&o.end>today()?o.end:today(),d=new Date(from+"T00:00:00Z"),n=+b.dataset.add.slice(1);if(b.dataset.add[0]==="d")d.setUTCDate(d.getUTCDate()+n);else{const q=d.getUTCDate();d.setUTCDate(1);d.setUTCMonth(d.getUTCMonth()+n);d.setUTCDate(Math.min(q,new Date(Date.UTC(d.getUTCFullYear(),d.getUTCMonth()+1,0)).getUTCDate()))}z.life.checked=false;z.until.value=iso(d);z.onchange()});z.onchange()});${ASK}
const q=$("q");if(q)q.oninput=()=>{const v=q.value.trim().toLowerCase();document.querySelectorAll("tr[data-f]").forEach(r=>r.hidden=!r.dataset.f.includes(v))};
setInterval(async()=>{if(document.hidden)return;try{const r=await fetch("/admin/pulse");if(r.ok&&+(await r.text())>${rows.reduce((m, d) => Math.max(m, d.last_seen ? d.first_seen : 0), 0)})$("fresh").hidden=false}catch{}},8000);`;
  return page("Buyers", body, 200, "/admin", js);
}
async function pulse(env) {      // when did the newest PC first open the app?
  const r = await one(env, "SELECT max(first_seen) m FROM pcs WHERE last_seen IS NOT NULL");
  return new Response(String((r && r.m) || 0), { headers: { "Cache-Control": "no-store" } });
}

async function testers(env) {
  const r = await all(env, "SELECT code,name FROM pcs WHERE test=1");
  return r.length ? `Test PC: ${r.map((x) => esc(x.name || x.code)).join(", ")}` : 'No test PC yet. Open Buyers, press Manage on your own or your friend\'s PC and tick "Test PC".';
}
async function keymaps(req, env, msg) {
  const s = await slotsNow(env), M = {};
  for (const m of await all(env, "SELECT id,mode,nkeys,note,made FROM maps")) M[m.id] = m;
  const cell = (id) => (M[id] ? `No. ${id}<small>${time(M[id].made)}${M[id].note ? ", " + esc(M[id].note) : ""}</small>` : "-");
  const some = MODES.some(([id]) => s[id] && s[id].test);
  const list = MODES.map(([id, n]) => { const x = s[id] || {}; return `<tr><td><b>${n}</b></td><td>${cell(x.live)}</td><td>${cell(x.test)}</td><td>${x.prev && M[x.prev] ? `<form method="post" action="/admin/do"><input type="hidden" name="slot" value="${id}"><button name="a" value="mapback" data-ask="Everybody on ${n} goes back to no. ${x.prev}. Sure?">Go back to no. ${x.prev}</button></form>` : ""}</td></tr>`; }).join("");
  const body = `<h1>Keymaps</h1><p class="sub">Upload here when a season starts or something is broken. Buyers do nothing.</p>${msg}
${some ? `<div class="box pad keybox step"><div><b>A new keymap is waiting</b><p class="sub" style="margin:4px 0 0">Only test PCs have it now. ${await testers(env)}</p></div><form method="post" action="/admin/do" class="row"><button class="go" name="a" value="mapall" data-ask="Send the new keymap to every active buyer?">Send to everyone</button><button name="a" value="mapdrop" class="red" data-ask="Throw the new keymap away?">Throw away</button></form></div>` : ""}
<div class="box scroll"><table><thead><tr><th>Mode</th><th>Everyone has</th><th>Test PCs have</th><th></th></tr></thead><tbody>${list}</tbody></table></div>
<div class="box pad"><form method="post" action="/admin/do"><h2>Upload a new keymap</h2>
<label>Keymap file (.txt)<input type="file" id="file" accept=".txt,.xml,text/plain"></label><label>What's inside the file<textarea name="text" id="text" required spellcheck="false" placeholder="Choose the file above and its text appears here"></textarea></label>
<fieldset class="checks"><legend>Use this file for</legend>${MODES.map(([id, n]) => `<label><input type="checkbox" name="to${id}" value="1" checked>${n}</label>`).join("")}</fieldset>
<label>What changed (only you see it)<input name="note" maxlength="80" placeholder="Example: season 34, fixed the horse"></label><button class="go" name="a" value="map">Upload</button></form></div>`;
  return page("Keymaps", body, 200, "/admin/keymaps", `const i=document.getElementById("file");i.onchange=async()=>{if(i.files[0])document.getElementById("text").value=await i.files[0].text()};${ASK}`);
}
async function updates(req, env, msg) {
  const s = (await slotsNow(env)).app || {}, A = {};
  for (const a of await all(env, "SELECT id,ver,note,made FROM apps WHERE done=1")) A[a.id] = a;
  const v = (id) => (A[id] ? `<b>${esc(A[id].ver)}</b><small>${time(A[id].made)}${A[id].note ? ", " + esc(A[id].note) : ""}</small>` : "-");
  const have = await all(env, "SELECT ver,COUNT(*) n FROM pcs WHERE status='on' AND ver<>'' GROUP BY ver ORDER BY n DESC");
  const body = `<h1>App updates</h1><p class="sub">Only when the app itself changes. For keys, use Keymaps.</p>${msg}
${s.test && A[s.test] ? `<div class="box pad keybox step"><div><b>App ${esc(A[s.test].ver)} is waiting</b><p class="sub" style="margin:4px 0 0">Only test PCs get it now. ${await testers(env)}</p></div><form method="post" action="/admin/do" class="row"><button class="go" name="a" value="appall" data-ask="Send this app version to every active buyer?">Send to everyone</button><button name="a" value="appdrop" class="red" data-ask="Throw this version away?">Throw away</button></form></div>` : ""}
<div class="box scroll"><table><thead><tr><th>Everyone gets</th><th>Test PCs get</th><th>Active PCs have now</th></tr></thead><tbody><tr><td>${v(s.live)}</td><td>${v(s.test)}</td><td>${have.map((x) => `${esc(x.ver)}: ${x.n}`).join("<br>") || "-"}</td></tr></tbody></table></div>
<div class="box pad"><h2>Upload a new app version</h2><form id="u"><label>Update file from the Owner Tool ("LSR Keys ... update.txt")<input type="file" id="file" accept=".txt,text/plain" required></label><label>What changed (only you see it)<input id="note" maxlength="80"></label><button class="go" id="b">Upload</button><p class="sub" id="say" role="status" style="margin:12px 0 0"></p></form></div>`;
  return page("App updates", body, 200, "/admin/updates", `${ASK}
const $=(i)=>document.getElementById(i),post=async(o)=>{const f=new FormData();for(const k in o)f.append(k,o[k]);const r=await fetch("/admin/do",{method:"POST",body:f});const t=await r.text();if(!r.ok)throw new Error(t);return t};
$("u").onsubmit=async(e)=>{e.preventDefault();const S=(t)=>$("say").textContent=t;$("b").disabled=true;try{
const t=(await $("file").files[0].text()).replace(/\\r/g,"").trim(),i=t.indexOf("\\n\\n"),h={};if(!t.startsWith("LSRKEYS-UPDATE 1\\n")||i<0)throw new Error("This isn't an app update file from the Owner Tool.");
t.slice(0,i).split("\\n").slice(1).forEach(l=>{const k=l.indexOf("=");h[l.slice(0,k)]=l.slice(k+1)});const d=t.slice(i).replace(/\\s/g,"");S("Checking the file...");
const b=Uint8Array.from(atob(d),c=>c.charCodeAt(0)),x=[...new Uint8Array(await crypto.subtle.digest("SHA-512",b))].map(v=>v.toString(16).padStart(2,"0")).join("");if(x!==h.sha||b.length!==+h.size)throw new Error("The file is damaged. Make it again with the Owner Tool.");
const P=600000,n=Math.ceil(d.length/P);const id=await post({a:"appnew",ver:h.ver,size:h.size,sha:h.sha,sig:h.sig,pub:h.pub,parts:n,note:$("note").value});
for(let k=0;k<n;k++){S("Uploading "+(k+1)+" of "+n+"...");await post({a:"apppart",id,n:k,data:d.slice(k*P,k*P+P)})}await post({a:"appdone",id});location.href="/admin/updates?m="+encodeURIComponent("App "+h.ver+" is uploaded. Only your test PCs get it now.")}catch(x){S(x.message);$("b").disabled=false}};`);
}
async function leak(req, env) {
  let res = "";
  if (req.method === "POST") {
    const r = await whoseFile(env, String((await req.formData()).get("text") || "").slice(0, 700000)), b = r.list[0], nx = r.list[1];
    if (r.points < 60) res = '<p class="msg">There are too few keys in this text to check.</p>';
    else if (b && b.score >= 0.85 && (!nx || b.score - nx.score > 0.15)) res = `<p class="msg">This copy was made for ${esc(b.name || "New PC")} (${b.code}). ${Math.round(b.score * 100)}% of the hidden marks match.</p>`;
    else res = `<p class="msg">No buyer matches.${b ? ` Closest is ${esc(b.name || b.code)} with ${Math.round(b.score * 100)}%, which is chance.` : ""}</p>`;
  }
  const body = `<h1>Leak check</h1><p class="sub">Every buyer's keymap has a hidden mark. If someone shares a copy, find out whose it was.</p>${res}
<div class="box pad"><form method="post" action="/admin/leak"><label>Leaked file<input type="file" id="file"></label><label>What's inside the file<textarea name="text" id="text" required spellcheck="false"></textarea></label><button class="go">Check</button></form></div>`;
  return page("Leak check", body, 200, "/admin/leak", `const i=document.getElementById("file");i.onchange=async()=>{if(i.files[0])document.getElementById("text").value=await i.files[0].text()};`);
}
function help() {
  return page("Help", `<div class="help"><h1>How to do everything</h1>
<h2>Sell to a new buyer</h2><ol><li>Send them "LSR Keys for buyers.zip".</li><li>They open the app and send you the device code. The PC also appears under Buyers.</li><li>Press Turn on, pick the last day on the calendar and press Turn on.</li><li>Their app turns on by itself in a few seconds.</li></ol>
<h2>Renew or change the date</h2><ol><li>Buyers &gt; Manage &gt; pick the new last day.</li><li>Press Change date. The buyer does nothing.</li></ol>
<h2>New season or a broken key (keymap update)</h2><ol><li>Get the new keymap file ready.</li><li>Keymaps &gt; Upload. Leave 720P, 1080P and 2K ticked if one file is for all.</li><li>On your test PC: close GameLoop, open LSR Keys once, then play and check.</li><li>Works? Press Send to everyone. Buyers do nothing.</li><li>Went wrong later? Press Go back.</li></ol>
<h2>New app version</h2><ol><li>Open the new LSR Owner Tool and press Make app files.</li><li>App updates &gt; choose the "update.txt" file &gt; Upload.</li><li>On your test PC: open LSR Keys, wait a minute, close it and open it again.</li><li>Works? Press Send to everyone.</li><li>From now on send new buyers the new "for buyers" zip.</li></ol>
<h2>When do buyers get an update?</h2><p>When their PC starts, or when they open LSR Keys. Never while GameLoop is open. Nothing pops up.</p>
<h2>Problems</h2><ol><li><b>"This code is linked to another Windows"</b>: they reinstalled Windows. Manage &gt; Reset PC link.</li><li><b>"Open GameLoop once and choose this mode"</b>: they never used that mode. They open the game once, pick it in the key settings, close GameLoop and load again.</li><li><b>Refund or cheating</b>: Manage &gt; Turn off.</li></ol></div>`, 200, "/admin/help");
}

export default {
  async fetch(req, env) {
    const u = new URL(req.url), p = u.pathname.replace(/\/+$/, "") || "/";
    try {
      const ph = (v) => !v || /-here$/.test(v), miss = [!env.DB && "the database (binding DB)", ph(env.SIGN_KEY) && "the secret SIGN_KEY (Owner Tool, button 2)", ph(env.ADMIN_KEY) ? "the secret ADMIN_KEY (your own password)" : env.ADMIN_KEY.length < 10 && "a longer ADMIN_KEY (10 letters or more)"].filter(Boolean);
      if (miss.length) return new Response(`${APP}: almost done. Still missing: ${miss.join(", ")}.\n\nIn Cloudflare open this Worker, then Settings > Variables and Secrets > Add. Choose type Secret.`, { status: 503 });
      if (p === "/v1/app") return req.method === "POST" ? await appCall(req, env) : new Response("", { status: 405 });
      if (p === "/v1/file") return req.method === "GET" ? await filePart(u, env) : new Response("", { status: 405 });
      if (p === "/admin" || p.startsWith("/admin/")) {
        await prepare(env);
        if (req.method === "POST" && req.headers.get("Origin") !== u.origin) return new Response("no", { status: 403 });
        if (p === "/admin/in" && req.method === "POST") return await signIn(req, env);
        if (!(await signedIn(req, env))) return p === "/admin" || req.method === "GET" ? page("Sign in", loginBox("")) : go("/admin");
        if (p === "/admin/out") return new Response(null, { status: 303, headers: { Location: "/admin", "Set-Cookie": `${COOKIE}=; Path=/admin; Max-Age=0; HttpOnly; Secure; SameSite=Strict` } });
        if (p === "/admin/do" && req.method === "POST") return await act(req, env);
        const m = u.searchParams.get("m"), msg = m ? `<p class="msg" role="status">${esc(m.slice(0, 240))}</p>` : "";
        if (p === "/admin/pulse") return await pulse(env);
        if (p === "/admin/keymaps") return await keymaps(req, env, msg);
        if (p === "/admin/updates") return await updates(req, env, msg);
        if (p === "/admin/leak") return await leak(req, env);
        if (p === "/admin/help") return help();
        return p === "/admin" ? await buyers(req, env, msg) : go("/admin");
      }
      return new Response(p === "/" ? APP : "Not found", { status: p === "/" ? 200 : 404 });
    } catch (e) {
      console.log("error", p, e && e.stack);
      return new Response("Something went wrong. Try again in a minute.", { status: 500 });
    }
  },
};
