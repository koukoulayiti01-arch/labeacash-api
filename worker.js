// LABEACASH API — etap 1. Sekrè: FIREBASE_SERVICE_ACCOUNT. Varyab: ALLOWED_ORIGIN, ROOT_EMAILS, FIREBASE_API_KEY
const PID = "labea-sa";
const DB = `projects/${PID}/databases/(default)/documents`;
const API = "https://firestore.googleapis.com/v1/";
const enc = new TextEncoder();

class Fail extends Error { constructor(m, s = 400) { super(m); this.status = s; } }
const must = (c, m, s) => { if (!c) throw new Fail(m, s); };

const b64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
const part = s => JSON.parse(new TextDecoder().decode(unb64(s)));
const RSA = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };

let cache = { t: "", exp: 0 };
async function google(env) {
  if (cache.exp > Date.now() + 60000) return cache.t;
  const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT);
  const key = await crypto.subtle.importKey("pkcs8", unb64(sa.private_key.replace(/-----[^-]+-----|\s/g, "")), RSA, false, ["sign"]);
  const now = Math.floor(Date.now() / 1000);
  const obj = o => b64u(enc.encode(JSON.stringify(o)));
  const unsigned = obj({ alg: "RS256", typ: "JWT" }) + "." + obj({
    iss: sa.client_email, aud: "https://oauth2.googleapis.com/token", iat: now, exp: now + 3600,
    scope: "https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/firebase.messaging"
  });
  const sig = await crypto.subtle.sign(RSA, key, enc.encode(unsigned));
  const r = await fetch("https://oauth2.googleapis.com/token", { method: "POST", body: new URLSearchParams({
    grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: unsigned + "." + b64u(sig) }) });
  const j = await r.json();
  must(j.access_token, "Koneksyon Google echwe.", 500);
  cache = { t: j.access_token, exp: Date.now() + j.expires_in * 1000 };
  return cache.t;
}

async function whoami(req, env) {
  const roots = (env.ROOT_EMAILS || "").split(",").map(e => e.trim().toLowerCase()).filter(Boolean);
  const t = (req.headers.get("Authorization") || "").replace(/^Bearer /, "").split(".");
  must(t.length === 3, "Ou pa konekte.", 401);
  const h = part(t[0]), c = part(t[1]), now = Date.now() / 1000;
  must(h.alg === "RS256" && c.aud === PID && c.iss === `https://securetoken.google.com/${PID}` && c.sub && c.exp > now, "Sesyon an pa valab.", 401);
  const jwks = await (await fetch("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com")).json();
  const jwk = jwks.keys.find(k => k.kid === h.kid);
  must(jwk, "Kle pa jwenn.", 401);
  const key = await crypto.subtle.importKey("jwk", jwk, RSA, false, ["verify"]);
  must(await crypto.subtle.verify(RSA, key, unb64(t[2]), enc.encode(t[0] + "." + t[1])), "Siyati pa bon.", 401);
  return { uid: c.sub, authTime: c.auth_time, root: c.email_verified === true && roots.includes(String(c.email || "").toLowerCase()), email: c.email };
}

const val = v => v === null ? { nullValue: null } : Number.isInteger(v) ? { integerValue: String(v) }
  : typeof v === "boolean" ? { booleanValue: v } : Array.isArray(v) ? { arrayValue: { values: v.map(val) } } : { stringValue: String(v) };
const fields = o => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, val(v)]));
const plain = f => Object.fromEntries(Object.entries(f || {}).map(([k, v]) =>
  [k, "integerValue" in v ? Number(v.integerValue) : "nullValue" in v ? null : Object.values(v)[0]]));

async function fs(env, path, body) {
  const r = await fetch(API + path, { method: "POST", body: JSON.stringify(body),
    headers: { Authorization: "Bearer " + await google(env), "Content-Type": "application/json" } });
  const j = await r.json();
  if (!r.ok) throw new Fail(j.error?.message || "Erè Firestore", r.status);
  return j;
}

// Tout pase oswa anyen pa pase
async function atomic(env, work) {
  for (let i = 0; i < 4; i++) {
    const { transaction } = await fs(env, DB + ":beginTransaction", {});
    const writes = [], docs = {};
    const t = {
      async get(p) {
        if (!(p in docs)) {
          const [r] = await fs(env, DB + ":batchGet", { documents: [`${DB}/${p}`], transaction });
          docs[p] = r.found ? plain(r.found.fields) : null;
        }
        return docs[p];
      },
      set(p, data) {
        docs[p] = { ...docs[p], ...data };
        writes.push({ update: { name: `${DB}/${p}`, fields: fields(data) }, updateMask: { fieldPaths: Object.keys(data) } });
      }
    };
    const out = await work(t);
    try { await fs(env, DB + ":commit", { writes, transaction }); return out; }
    catch (e) { if (e.status !== 409) throw e; }
  }
  throw new Fail("Sistèm nan okipe, eseye ankò.", 409);
}

// Lajan an kenbe an santim
const cents = x => { const c = Math.round(Number(x) * 100); must(Number.isSafeInteger(c) && c > 0, "Montan an pa bon."); return c; };
async function user(t, uid, active = true) {
  const u = await t.get("lc_users/" + uid);
  must(u, "Kont sa a pa egziste.", 404);
  must(!active || u.status === "active", "Kont sa a bloke oswa poko apwouve.", 403);
  return u;
}
function add(t, path, u, key, n) {
  const next = (u?.[key] || 0) + n;
  must(next >= 0, "Balans la pa sifi.");
  t.set(path, { [key]: next });
}
const bump = async (t, uid, key, n) => add(t, "lc_users/" + uid, await user(t, uid, false), key, n);
const wallet = async (t, name, n) => add(t, "lc_system/" + name, await t.get("lc_system/" + name), "balance", n);

async function feeOf(t, type, amount) {
  const r = (await t.get("lc_config/fees")) || {};
  must(Number.isInteger(r[type + "Value"]), `Admin Root poko fikse frè ${type} a.`);
  // pct: valè a an santyèm pousan (200 = 2%). fixed: an santim
  return r[type + "Mode"] === "fixed" ? r[type + "Value"] : Math.round(amount * r[type + "Value"] / 10000);
}
async function share(t, fee, agentUid) {
  if (!agentUid) { // pa gen ajan: 40% LABEA, 60% mikwokredi
    const l = Math.round(fee * 0.4);
    await wallet(t, "labea", l); await wallet(t, "micro", fee - l); return;
  }
  const a = await user(t, agentUid, false);
  const l = Math.round(fee * 0.1), m = Math.round(fee * 0.3), rest = fee - l - m;
  const boss = a.bossUid ? Math.round(rest / 3) : 0; // 40% ajan + 20% boss
  await wallet(t, "labea", l); await wallet(t, "micro", m);
  await bump(t, agentUid, "commission", rest - boss);
  if (boss) await bump(t, a.bossUid, "commission", boss);
}
const record = (t, id, data) => t.set("lc_tx/" + id, { ...data, at: new Date().toISOString() });
const G = c => (c / 100).toFixed(2) + " G";
const once = async (t, path) => must(!(await t.get(path)), "Operasyon sa a fèt deja.", 409);
async function staff(t, me) {
  if (me.root) return null;
  const a = await user(t, me.uid);
  must(a.role === "agent" || a.role === "boss", "Ou pa ajan.", 403);
  return me.uid;
}

async function deposit(t, agent, client, amount, id) {
  const fee = await feeOf(t, "deposit", amount);
  must(fee < amount, "Montan an twò piti.");
  await user(t, client);
  if (agent) await bump(t, agent, "reserve", -amount);
  await bump(t, client, "balance", amount - fee);
  await share(t, fee, agent);
  record(t, id, { type: "deposit", parties: [client, agent || "root"], amount, fee });
}

const routes = {
  async "/transfer"(t, me, b, id) {
    const amount = cents(b.amount);
    must(b.toUid !== me.uid, "Ou pa ka voye bay tèt ou.");
    await user(t, me.uid); await user(t, b.toUid);
    const fee = await feeOf(t, "transfer", amount);
    await bump(t, me.uid, "balance", -amount - fee);
    await bump(t, b.toUid, "balance", amount);
    await share(t, fee, null);
    record(t, id, { type: "transfer", parties: [me.uid, b.toUid], amount, fee });
    return [[me.uid, `Ou voye ${G(amount)}. Frè: ${G(fee)}.`], [b.toUid, `Ou resevwa ${G(amount)}.`]];
  },
  async "/agent/deposit"(t, me, b, id) {
    const agent = await staff(t, me);
    const amount = cents(b.amount);
    await deposit(t, agent, b.clientUid, amount, id);
    return [[b.clientUid, `Ou resevwa yon depo ${G(amount)} (frè a retire ladan l).`], [agent, `Depo ${G(amount)} fèt.`]];
  },
  async "/agent/withdraw"(t, me, b, id) { // kreye demann; kliyan an dwe konfime
    const agent = await staff(t, me), amount = cents(b.amount);
    await user(t, b.clientUid);
    t.set("lc_ops/" + id, { clientUid: b.clientUid, agentUid: agent, amount, status: "pending", expires: Date.now() + 300000 });
    return [[b.clientUid, `Konfime retrè ${G(amount)} a ak modpas ou.`]];
  },
  async "/confirm"(t, me, b) {
    must(Date.now() / 1000 - me.authTime < 120, "Antre modpas ou ankò.", 401);
    const path = "lc_ops/" + String(b.opId).replace(/[^\w-]/g, ""), op = await t.get(path);
    must(op && op.clientUid === me.uid && op.status === "pending" && op.expires > Date.now(), "Demann sa a pa valab ankò.");
    await user(t, me.uid);
    if (op.agentUid) await user(t, op.agentUid);
    const fee = await feeOf(t, "withdraw", op.amount);
    await bump(t, me.uid, "balance", -op.amount - fee);
    if (op.agentUid) await bump(t, op.agentUid, "reserve", op.amount);
    await share(t, fee, op.agentUid);
    t.set(path, { status: "done" });
    record(t, path.split("/")[1], { type: "withdraw", parties: [me.uid, op.agentUid || "root"], amount: op.amount, fee });
    return [[me.uid, `Retrè ${G(op.amount)} fèt. Frè: ${G(fee)}.`], [op.agentUid, `Retrè ${G(op.amount)} konfime. Bay kliyan an kach la.`]];
  },
  async "/admin/reserve"(t, me, b, id) { // amount negatif = retire
    const n = Math.round(Number(b.amount) * 100);
    must(Number.isSafeInteger(n) && n !== 0 && b.reason, "Montan ak rezon obligatwa.");
    await bump(t, b.agentUid, "reserve", n);
    record(t, id, { type: "reserve", parties: [b.agentUid], amount: n, reason: b.reason, by: me.email });
    return [[b.agentUid, `Rezèv ou ${n > 0 ? "ogmante" : "bese"} ${G(Math.abs(n))}.`]];
  },
  async "/admin/user"(t, me, b, id) { // apwouve, bloke, debloke, wòl
    await user(t, b.uid, false);
    const d = {};
    if (["active", "blocked"].includes(b.status)) d.status = b.status;
    if (["client", "agent", "boss"].includes(b.role)) d.role = b.role;
    if ("bossUid" in b) d.bossUid = b.bossUid || null;
    if (d.role === "boss") d.bossUid = null;
    must(Object.keys(d).length && b.reason, "Chanjman ak rezon obligatwa.");
    t.set("lc_users/" + b.uid, d);
    t.set("lc_log/" + id, { uid: b.uid, change: JSON.stringify(d), reason: b.reason, by: me.email, at: new Date().toISOString() });
    return [[b.uid, "Admin mete kont ou ajou."]];
  },
  async "/admin/fees"(t, me, b) {
    must(["transfer", "deposit", "withdraw"].includes(b.type) && ["pct", "fixed"].includes(b.mode), "Done yo pa bon.");
    const v = Math.round(Number(b.value) * 100);
    must(v >= 0 && (b.mode !== "pct" || v <= 10000), "Valè a pa bon.");
    t.set("lc_config/fees", { [b.type + "Mode"]: b.mode, [b.type + "Value"]: v });
    return [];
  },
  async "/token"(t, me, b) {
    await user(t, me.uid, false);
    t.set("lc_users/" + me.uid, { fcmToken: String(b.token || "").slice(0, 500) });
    return [];
  }
};

async function notify(env, list) {
  for (const [uid, text] of list) {
    if (!uid) continue;
    const token = await atomic(env, async t => (await t.get("lc_users/" + uid))?.fcmToken);
    if (token) await fetch(`https://fcm.googleapis.com/v1/projects/${PID}/messages:send`, {
      method: "POST", headers: { Authorization: "Bearer " + await google(env), "Content-Type": "application/json" },
      body: JSON.stringify({ message: { token, notification: { title: "LABEACASH", body: text } } })
    });
  }
}

export default {
  async fetch(req, env, ctx) {
    const cors = { "Access-Control-Allow-Origin": env.ALLOWED_ORIGIN || "null", "Access-Control-Allow-Headers": "Content-Type,Authorization", "Access-Control-Allow-Methods": "POST,OPTIONS" };
    const reply = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { ...cors, "Content-Type": "application/json" } });
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    try {
      const path = new URL(req.url).pathname;
      must(req.method === "POST" && Object.hasOwn(routes, path), "Route sa a pa egziste.", 404);
      const me = await whoami(req, env);
      must(!path.startsWith("/admin/") || me.root, "Admin Root sèlman.", 403);
      const b = await req.json();
      must(/^[\w-]{8,64}$/.test(b.requestId), "requestId obligatwa.");
      const id = me.uid + "_" + b.requestId;
      const msgs = await atomic(env, async t => {
        await once(t, "lc_req/" + id);
        const out = await routes[path](t, me, b, id);
        t.set("lc_req/" + id, { path });
        return out;
      });
      ctx.waitUntil(notify(env, msgs).catch(() => {}));
      return reply({ ok: true, id });
    } catch (e) {
      return reply({ ok: false, message: e instanceof Fail ? e.message : "Erè sèvè." }, e.status || 500);
    }
  }
};
