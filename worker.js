// LABEACASH API v3.1 — CORS allowlist + pi bon jesyon erè. Sekrè: FIREBASE_SERVICE_ACCOUNT, TURNSTILE_SECRET. Varyab: ALLOWED_ORIGINS, ALLOWED_ORIGIN, ROOT_EMAILS, FIREBASE_API_KEY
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
    scope: "https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/firebase.messaging https://www.googleapis.com/auth/identitytoolkit"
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
  [k, "integerValue" in v ? Number(v.integerValue) : "doubleValue" in v ? v.doubleValue : "nullValue" in v ? null : Object.values(v)[0]]));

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
    const writes = new Map(), docs = {};
    const t = {
      async get(p) {
        if (!(p in docs)) {
          const [r] = await fs(env, DB + ":batchGet", { documents: [`${DB}/${p}`], transaction });
          docs[p] = r.found ? plain(r.found.fields) : null;
        }
        return docs[p];
      },
      del(p) { docs[p] = null; writes.set(p, { delete: `${DB}/${p}` }); },
      async load(paths) {
        const want = [...new Set(paths)].filter(p => !(p in docs));
        if (!want.length) return;
        const r = await fs(env, DB + ":batchGet", { documents: want.map(p => `${DB}/${p}`), transaction });
        for (const x of r) { const name = x.found?.name || x.missing; if (name) docs[name.split("/documents/")[1]] = x.found ? plain(x.found.fields) : null; }
      },
      set(p, data) {
        docs[p] = { ...(docs[p] || {}), ...data };
        // Yon sèl write pa dokiman, menm lè plizyè balans/champ chanje ansanm.
        writes.set(p, { update: { name: `${DB}/${p}`, fields: fields(docs[p]) }, updateMask: { fieldPaths: Object.keys(docs[p]) } });
      }
    };
    const out = await work(t);
    try { await fs(env, DB + ":commit", { writes: [...writes.values()], transaction }); return out; }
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
async function share(t, fee, agentUid, customerUid = null) {
  const cfg = (await t.get("lc_config/shares")) || {};
  const pct = (key, fallback) => Number.isInteger(cfg[key]) ? cfg[key] : fallback; // basis points
  let l = 0, m = 0, agentPart = 0, bossPart = 0;
  if (!agentUid) {
    l = Math.round(fee * pct("noAgentLabea", 4000) / 10000);
    m = fee - l;
  } else {
    const a = await user(t, agentUid, false);
    l = Math.round(fee * pct("withAgentLabea", 1000) / 10000);
    m = Math.round(fee * pct("withAgentMicro", 3000) / 10000);
    const agentPool = fee - l - m;
    if (a.bossUid) {
      bossPart = Math.round(agentPool * pct("bossFromAgentPool", 3333) / 10000);
      agentPart = agentPool - bossPart;
    } else agentPart = agentPool;
  }
  let referralPart = 0;
  if (customerUid) {
    const customer = await user(t, customerUid, false);
    if (customer.referralUid && m > 0) {
      referralPart = Math.floor(m / 2);
      await bump(t, customer.referralUid, "balance", referralPart);
      m -= referralPart;
    }
  }
  await wallet(t, "labea", l);
  await wallet(t, "micro", m);
  if (agentPart) await bump(t, agentUid, "commission", agentPart);
  if (bossPart) {
    const a = await user(t, agentUid, false);
    await bump(t, a.bossUid, "commission", bossPart);
  }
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
  await share(t, fee, agent, client);
  record(t, id, { type: "deposit", parties: [client, agent || "root"], amount, fee });
}

async function payWalletTo(t, me, recipientUid, amountInput, feeType, txType, id, requireMerchant = false) {
  const amount = cents(amountInput);
  must(recipientUid && recipientUid !== me.uid, "Destinatè a pa valab.");
  await user(t, me.uid); const recipient = await user(t, recipientUid);
  if (requireMerchant) must(recipient.merchant === true, "QR sa a pa pou yon biznis afilye.", 403);
  const fee = await feeOf(t, feeType, amount);
  await bump(t, me.uid, "balance", -amount - fee);
  await bump(t, recipientUid, "balance", amount);
  await share(t, fee, null, me.uid);
  record(t, id, { type: txType, parties: [me.uid, recipientUid], amount, fee, feeType });
  return [[me.uid, `Peman ${G(amount)} fèt. Frè: ${G(fee)}.`], [recipientUid, `Ou resevwa peman ${G(amount)}.`]];
}

const routes = {
  async "/transfer"(t, me, b, id) {
    if (b.toPhone) b.toUid = (await t.get("lc_phones/" + String(b.toPhone).replace(/\D/g, "").slice(-8)))?.uid;
    return payWalletTo(t, me, b.toUid, b.amount, "transfer", "transfer", id, false);
  },
  async "/qr/pay"(t, me, b, id) {
    fresh(me);
    if (b.toPhone) b.toUid = (await t.get("lc_phones/" + String(b.toPhone).replace(/\D/g, "").slice(-8)))?.uid;
    return payWalletTo(t, me, b.toUid, b.amount, "qr", "qr_payment", id, true);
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
    await share(t, fee, op.agentUid, me.uid);
    t.set(path, { status: "done" });
    record(t, path.split("/")[1], { type: "withdraw", parties: [me.uid, op.agentUid || "root"], amount: op.amount, fee });
    return [[me.uid, `Retrè ${G(op.amount)} fèt. Frè: ${G(fee)}.`], [op.agentUid, `Retrè ${G(op.amount)} konfime. Bay kliyan an kach la.`]];
  },
  async "/admin/reserve"(t, me, b, id) { // amount negatif = retire
    const n = Math.round(Number(b.amount) * 100);
    must(Number.isSafeInteger(n) && n !== 0, "Montan an pa bon.");
    await bump(t, b.agentUid, "reserve", n);
    record(t, id, { type: "reserve", parties: [b.agentUid], amount: n, reason: b.reason, by: me.email });
    return [[b.agentUid, `Rezèv ou ${n > 0 ? "ogmante" : "bese"} ${G(Math.abs(n))}.`]];
  },
  async "/admin/user"(t, me, b, id) { // apwouve, bloke, debloke, wòl
    await user(t, b.uid, false);
    const d = {};
    if (["active", "blocked"].includes(b.status)) d.status = b.status;
    if (["client", "agent", "boss"].includes(b.role)) {
      const u = await user(t, b.uid, false);
      d.role = b.role; d.pendingRole = null;
      if (b.role === "agent" && u.pendingBoss && !("bossUid" in b)) d.bossUid = u.pendingBoss;
      d.pendingBoss = null;
    }
    if ("bossUid" in b) d.bossUid = b.bossUid || null;
    if (d.role === "boss") d.bossUid = null;
    must(Object.keys(d).length && b.reason, "Chanjman ak rezon obligatwa.");
    t.set("lc_users/" + b.uid, d);
    t.set("lc_log/" + id, { uid: b.uid, change: JSON.stringify(d), reason: b.reason, by: me.email, at: new Date().toISOString() });
    return [[b.uid, "Admin mete kont ou ajou."]];
  },
  async "/admin/fees"(t, me, b, id) {
    must(["transfer", "deposit", "withdraw", "qr", "simpleLink", "couponLink", "couponMarket"].includes(b.type) && ["pct", "fixed"].includes(b.mode), "Done yo pa bon.");
    const v = Math.round(Number(b.value) * 100);
    must(Number.isSafeInteger(v) && v >= 0 && (b.mode !== "pct" || v <= 10000), "Valè a pa bon.");
    t.set("lc_config/fees", { [b.type + "Mode"]: b.mode, [b.type + "Value"]: v });
    log(t, id, me, `Frè ${b.type}: ${b.mode} ${b.value}`, b.reason || "");
    return [];
  },
  async "/admin/shares"(t, me, b, id) {
    const keys = ["noAgentLabea", "withAgentLabea", "withAgentMicro", "bossFromAgentPool"];
    const d = {};
    for (const k of keys) if (k in b) { const v = Math.round(Number(b[k]) * 100); must(Number.isInteger(v) && v >= 0 && v <= 10000, "Pousantaj pataj la pa bon."); d[k] = v; }
    must(Object.keys(d).length > 0, "Pa gen pousantaj pou modifye.");
    const old = (await t.get("lc_config/shares")) || {};
    const merged = { ...old, ...d };
    must((merged.noAgentLabea ?? 4000) <= 10000, "Pati LABEA san ajan pa ka depase 100%.");
    must((merged.withAgentLabea ?? 1000) + (merged.withAgentMicro ?? 3000) <= 10000, "LABEA ak Mikwokredi pa ka depase 100%; rès la se pati ajan an.");
    must((merged.bossFromAgentPool ?? 3333) <= 10000, "Pati ajan bòs la pa ka depase 100% pati ajan an.");
    t.set("lc_config/shares", { ...merged, updatedAt: now(), updatedBy: me.email });
    log(t, id, me, "Modifye distribisyon frè", b.reason || JSON.stringify(d));
    return [];
  },
  async "/profile/photo"(t, me, b) {
    const url = String(b.url || "");
    must(!url || (url.length < 300 && /^https:\/\/i\.postimg\.cc\/[\w.\/-]+$/.test(url)), "Sèvi ak yon 'Direct link' https://i.postimg.cc/...");
    await user(t, me.uid, false);
    t.set("lc_users/" + me.uid, { photo: url });
    return [];
  },
  async "/token"(t, me, b) {
    await user(t, me.uid, false);
    t.set("lc_users/" + me.uid, { fcmToken: String(b.token || "").slice(0, 500) });
    return [];
  }
};

// ===== Lòt fonksyon yo =====
const DAY = 86400000, now = () => new Date().toISOString();
const need = (v, m) => { must(v, m); return v; };
const safe = v => need(String(v || "").replace(/[^\w-]/g, ""), "ID manke.");
const fresh = me => must(Date.now() / 1000 - me.authTime < 120, "Antre modpas ou ankò.", 401);
const doc = async (t, p) => need(await t.get(p), "Dosye a pa jwenn.");
const log = (t, id, me, action, reason = "", uid = "") => t.set("lc_log/" + id, { action, reason: String(reason || "").slice(0, 500), uid, by: me.email, at: now() });
async function query(env, coll, field, op, value, limit = 200) {
  const r = await fs(env, DB + ":runQuery", { structuredQuery: { from: [{ collectionId: coll }], limit,
    where: { fieldFilter: { field: { fieldPath: field }, op, value: val(value) } } } });
  return r.filter(x => x.document).map(x => ({ path: x.document.name.split("/documents/")[1], ...plain(x.document.fields) }));
}
async function queryOrderBook(env, limit = 500) {
  try {
    const r = await fs(env, DB + ":runQuery", { structuredQuery: { from: [{ collectionId: "lc_coupon_orders" }], limit,
      where: { fieldFilter: { field: { fieldPath: "status" }, op: "EQUAL", value: val("open") } },
      orderBy: [{ field: { fieldPath: "createdAt" }, direction: "ASCENDING" }] } });
    return r.filter(x => x.document).map(x => ({ path: x.document.name.split("/documents/")[1], ...plain(x.document.fields) }));
  } catch (e) {
    // Si Firestore mande yon endèks konpoze, nou toujou ka sèvi ak lis la epi klase l sou Worker la.
    return (await query(env, "lc_coupon_orders", "status", "EQUAL", "open", limit))
      .sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)));
  }
}
// Enterè: 10% LABEA, 90% KOUKOUL. Kapital: tounen nan mikwokredi
async function repay(t, l, amount) {
  const u = await user(t, l.uid, false);
  const extra = Math.min(amount, l.extra), main = Math.min(amount - extra, l.rest);
  const pay = extra + main;
  if (!pay) return 0;
  const principal = l.type === "regular" ? Math.round(main * l.principal / l.total) : main;
  const gain = pay - principal, lab = Math.round(gain * 0.1);
  add(t, "lc_users/" + l.uid, u, "balance", -pay);
  await wallet(t, "micro", principal); await wallet(t, "labea", lab); await wallet(t, "koukoul", gain - lab);
  l.extra -= extra; l.rest -= main; l.paid += pay;
  if (l.type === "month") add(t, "lc_users/" + l.uid, await user(t, l.uid, false), "cardDebt", -main);
  return pay;
}
const saveLoan = (t, path, l) => {
  const { path: _, ...d } = l, open = l.rest + l.extra > 0;
  if (!open && l.type === "month" && l.penalized) t.set("lc_users/" + l.uid, { cardBlocked: false });
  t.set(path, { ...d, status: open ? "open" : "paid" });
};

Object.assign(routes, {
  async "/cash/request"(t, me, b, id) { // depo/retrè san ajan
    const u = await user(t, me.uid), amount = cents(b.amount), kind = b.kind === "withdraw" ? "withdraw" : "deposit";
    must(["moncash", "natcash", "zelle", "bank"].includes(b.method), "Mwayen an pa bon.");
    if (b.method === "bank") must(String(b.bankName || "").trim(), "Non bank lan obligatwa.");
    const fee = await feeOf(t, kind, amount);
    if (kind === "deposit") {
      must(fee < amount && String(b.proof).startsWith("data:image/jpeg") && b.proof.length < 400000, "Screenshot la manke.");
      const ref = b.method + "_" + safe(b.ref);
      await once(t, "lc_refs/" + ref); t.set("lc_refs/" + ref, { id });
      t.set("lc_proofs/" + id, { uid: me.uid, proof: b.proof });
    } else { fresh(me); need(b.account, "Nimewo kont lan manke."); add(t, "lc_users/" + me.uid, u, "balance", -amount - fee); }
    t.set("lc_cash/" + id, { uid: me.uid, kind, method: b.method, amount, fee, account: String(b.account || ""), bankName: String(b.bankName || ""), ref: String(b.ref || ""), status: "pending", at: now() });
    return [];
  },
  async "/admin/cash"(t, me, b, id) {
    const p = "lc_cash/" + safe(b.opId), c = await doc(t, p);
    must(c.status === "pending", "Deja trete.");
    if (c.kind === "deposit" && b.approve) await bump(t, c.uid, "balance", c.amount - c.fee);
    if (c.kind === "withdraw" && !b.approve) await bump(t, c.uid, "balance", c.amount + c.fee);
    if (b.approve) { await share(t, c.fee, null, c.uid); record(t, id, { type: c.kind, parties: [c.uid, "root"], amount: c.amount, fee: c.fee }); }
    t.set(p, { status: b.approve ? "done" : "refused" });
    log(t, id, me, c.kind + (b.approve ? " apwouve" : " refize"), b.reason, c.uid);
    return [[c.uid, `Demann ${c.kind === "deposit" ? "depo" : "retrè"} ${G(c.amount)} ${b.approve ? "apwouve" : "refize"}.`]];
  },
  async "/boss/reserve"(t, me, b, id) {
    const boss = await user(t, me.uid), to = await user(t, b.toUid), n = cents(b.amount);
    must(boss.role === "boss" && ["agent", "boss"].includes(to.role) && b.toUid !== me.uid, "Ou pa otorize.", 403);
    await bump(t, me.uid, "reserve", -n); await bump(t, b.toUid, "reserve", n);
    record(t, id, { type: "reserve", parties: [me.uid, b.toUid], amount: n, fee: 0 });
    return [[b.toUid, `Ou resevwa ${G(n)} sou rezèv ou.`]];
  },
  async "/boss/nominate"(t, me, b) {
    must((await user(t, me.uid)).role === "boss" && (await user(t, b.uid)).role === "client", "Ou pa otorize.", 403);
    t.set("lc_users/" + b.uid, { pendingRole: "agent", pendingBoss: me.uid });
    return [];
  },
  async "/agent/apply-boss"(t, me) {
    must((await user(t, me.uid)).role === "agent", "Ajan sèlman.", 403);
    t.set("lc_users/" + me.uid, { pendingRole: "boss" });
    return [];
  },
  async "/admin/commission"(t, me, b, id) {
    const n = cents(b.amount), to = b.to === "reserve" ? "reserve" : "balance";
    await bump(t, b.agentUid, "commission", -n); await bump(t, b.agentUid, to, n);
    log(t, id, me, `komisyon ${G(n)} → ${to}`, b.reason, b.agentUid);
    return [[b.agentUid, `Komisyon ${G(n)} transfere.`]];
  },
  async "/admin/balance"(t, me, b, id) { // modifye balans; "system" = labea, micro, koukoul
    const n = Math.round(Number(b.amount) * 100);
    must(Number.isSafeInteger(n) && n, "Montan an pa bon.");
    if (b.system) { must(["labea", "micro", "koukoul"].includes(b.system), "Kont pa bon."); await wallet(t, b.system, n); }
    else { must(["balance", "reserve", "commission", "card", "cob"].includes(b.field), "Chan pa bon."); await bump(t, b.uid, b.field, n); }
    log(t, id, me, `balans ${b.system || b.field} ${G(n)}`, b.reason, b.uid || "");
    return [[b.uid, "Admin mete balans ou ajou."]];
  },
  async "/admin/limits"(t, me, b, id) {
    await user(t, b.uid, false);
    const d = {};
    for (const k of ["maxLoan", "cardLimit"]) if (k in b) { d[k] = Math.round(Number(b[k]) * 100); must(d[k] >= 0, "Limit pa bon."); }
    for (const k of ["merchant", "cardBlocked"]) if (k in b) d[k] = !!b[k];
    t.set("lc_users/" + b.uid, d); log(t, id, me, JSON.stringify(d), b.reason, b.uid);
    return [];
  },
  async "/link/create"(t, me, b, id) {
    const u = await user(t, me.uid);
    const payType = ["simpleLink", "couponLink"].includes(b.payType) ? b.payType : "simpleLink";
    const coupons = Array.isArray(b.coupons) ? b.coupons.map(x => String(x).slice(0, 40)).slice(0, 20) : [];
    if (payType === "couponLink") must(coupons.length > 0, "Chwazi omwen yon koupon pou lyen sa a.");
    t.set("lc_links/" + id, { uid: me.uid, owner: u.name, name: String(b.name || "").slice(0, 80), amount: b.amount ? cents(b.amount) : 0, payType, coupons, active: true });
    return [];
  },
  async "/link/pay"(t, me, b, id) {
    fresh(me); // modpas fèk konfime
    const l = await doc(t, "lc_links/" + safe(b.linkId));
    must(l.active, "Lyen sa a fèmen.");
    const feeType = l.payType === "couponLink" ? "couponLink" : "simpleLink";
    // Peman koupon yo toujou pase nan wallet nòmal; koupon yo pa tounen lajan kach.
    // Kredi koupon an rete yon etap separe jiskaske modil mache koupon an aktive.
    return payWalletTo(t, me, l.uid, l.amount ? l.amount / 100 : b.amount, feeType, feeType === "couponLink" ? "coupon_link_payment" : "link_payment", id, false);
  },
  async "/request/create"(t, me, b, id) {
    const u = await user(t, me.uid, false);
    must((u.openReq || 0) < 3, "Ou gen 3 rekèt k ap tann Admin.");
    t.set("lc_users/" + me.uid, { openReq: (u.openReq || 0) + 1 });
    t.set("lc_requests/" + id, { uid: me.uid, text: need(String(b.text || "").slice(0, 1000), "Ekri rekèt la."), status: "open", at: now() });
    return [];
  },
  async "/admin/request"(t, me, b) {
    const p = "lc_requests/" + safe(b.reqId), r = await doc(t, p);
    must(r.status === "open", "Deja trete.");
    const u = await user(t, r.uid, false);
    t.set("lc_users/" + r.uid, { openReq: Math.max(0, (u.openReq || 0) - 1) });
    t.set(p, { status: "seen" });
    return [[r.uid, "Admin resevwa rekèt ou."]];
  },
  async "/admin/message"(t, me, b) {
    const text = need(String(b.text || "").slice(0, 300), "Ekri mesaj la.");
    return [].concat(b.uids || []).slice(0, 30).map(u => [u, text]);
  },
  async "/loan/request"(t, me, b, id) {
    const u = await user(t, me.uid), n = cents(b.amount);
    must(n <= (u.maxLoan || 0), "Montan an depase limit ou.");
    t.set("lc_loans/" + id, { uid: me.uid, principal: n, status: "requested", at: now() });
    return [];
  },
  async "/admin/loan"(t, me, b, id) { // type: regular (days, count) | irregular (days: 7, 15, 30)
    const p = "lc_loans/" + safe(b.loanId), l = await doc(t, p);
    must(l.status === "requested", "Deja trete.");
    log(t, id, me, b.approve ? "prè apwouve" : "prè refize", b.reason, l.uid);
    if (!b.approve) { t.set(p, { status: "refused" }); return [[l.uid, "Demann prè a refize."]]; }
    const days = Number(b.days), regular = b.type === "regular", count = regular ? Number(b.count) : 0;
    must(["regular", "irregular"].includes(b.type) && Number.isInteger(days) && days > 0 && (!regular || (Number.isInteger(count) && count > 0)), "Kalite, dire oswa vèsman pa bon.");
    await wallet(t, "micro", -l.principal); await bump(t, l.uid, "card", l.principal);
    const total = regular ? Math.round(l.principal * 1.2) : l.principal, step = regular ? days / count : days;
    t.set(p, { type: b.type, total, rest: total, extra: 0, paid: 0, step: Math.max(1, Math.round(step)), installment: regular ? Math.ceil(total / count) : 0,
      nextDue: Date.now() + Math.max(1, Math.round(step)) * DAY, end: regular ? Date.now() + days * DAY : 0, penalized: false, status: "open" });
    return [[l.uid, `Prè ${G(l.principal)} apwouve, li sou kat ou.`]];
  },
  async "/loan/pay"(t, me, b) {
    const p = "lc_loans/" + safe(b.loanId), l = await doc(t, p);
    must(l.uid === me.uid && l.status === "open", "Prè a pa valab.");
    const paid = await repay(t, l, cents(b.amount)); saveLoan(t, p, l);
    return [[me.uid, `Peman ${G(paid)} resevwa.`]];
  },
  async "/card/pay"(t, me, b, id) { // acha: dabò lajan prè sou kat la, apre kredi 30 jou 0%
    fresh(me);
    const u = await user(t, me.uid), m = await user(t, b.merchantUid), n = cents(b.amount);
    must(m.merchant && b.merchantUid !== me.uid, "Biznis sa a pa afilye.");
    must(!u.cardBlocked, "Kat ou bloke.");
    const fromCob = Math.min(u.cob || 0, n), fromLoan = Math.min(u.card || 0, n - fromCob), credit = n - fromCob - fromLoan;
    add(t, "lc_users/" + me.uid, u, "cob", -fromCob);
    must((u.cardDebt || 0) + credit <= (u.cardLimit || 0), "Limit kat la pa sifi.");
    add(t, "lc_users/" + me.uid, u, "card", -fromLoan);
    if (credit) {
      await wallet(t, "micro", -credit); await bump(t, me.uid, "cardDebt", credit);
      t.set("lc_loans/" + id, { uid: me.uid, type: "month", principal: credit, total: credit, rest: credit, extra: 0, paid: 0, step: 30, installment: 0,
        nextDue: Date.now() + 30 * DAY, end: Date.now() + 30 * DAY, penalized: false, status: "open" });
    }
    await bump(t, b.merchantUid, "balance", n);
    record(t, id, { type: "card", parties: [me.uid, b.merchantUid], amount: n, fee: 0 });
    return [[me.uid, `Acha ${G(n)} fèt ak kat ou.`], [b.merchantUid, `Ou resevwa ${G(n)}.`]];
  },
  async "/admin/delete"(t, me, b, id, env) { // efase pwofil la; kont Auth la rete (lòt sit yo sèvi ak li)
    const u = await user(t, b.uid, false);
    must(b.force || !(u.balance || u.reserve || u.commission || u.card || u.cardDebt), "Kont sa a gen lajan oswa dèt. Voye force: true.");
    log(t, id, me, "siprime " + u.name + " " + u.phone, need(String(b.reason || "").trim(), "Ekri rezon sipresyon an."), b.uid);
    for (const x of await query(env, "lc_tx", "parties", "ARRAY_CONTAINS", b.uid))
      if (x.parties.every(p => p === b.uid || p === "root")) t.del(x.path);
    for (const p of ["lc_users/" + b.uid, "lc_ids/" + b.uid, "lc_phones/" + u.phone]) t.del(p);
    if (u.nif) t.del("lc_nifs/" + String(u.nif).replace(/\s/g, "").toUpperCase());
    return [];
  },
  async "/admin/coupon"(t, me, b, id) { // san frè an goud; transfè: moun k ap resevwa a jwenn ×4
    must(["or", "diamant", "univers", "multivers"].includes(b.asset) && ["add", "remove", "transfer"].includes(b.op), "Koupon pa bon.");
    const n = cents(b.amount), key = "c_" + b.asset;
    await bump(t, b.uid, key, b.op === "add" ? n : -n);
    let to = "";
    if (b.op === "transfer") {
      to = (await t.get("lc_phones/" + String(b.toPhone).replace(/\D/g, "").slice(-8)))?.uid;
      must(to && to !== b.uid, "Moun k ap resevwa a pa bon.");
      await bump(t, to, key, n * 4);
    }
    log(t, id, me, `koupon ${b.asset} ${b.op} ${n / 100}`, b.reason, b.uid);
    return [[b.uid, "Koupon ou yo chanje."], [to, "Ou resevwa koupon."]];
  },
  async "/admin/migrate"(t, me, b, id, env) { // ansyen "agents" → lc_users, yon sèl fwa, pa imèl
    const u = await user(t, b.uid, false);
    if (u.migrated) return [];
    const found = await query(env, "agents", "email", "EQUAL", u.email, 2);
    if (found.length !== 1) return [];
    const oldPath = found[0].path, key = "lc_migrated/" + oldPath.split("/")[1];
    await once(t, key);
    const old = await t.get(oldPath), c = x => Math.max(0, Math.round((Number(x) || 0) * 100));
    const d = { migrated: true, balance: (u.balance || 0) + c(old.soldePrincipal), cob: (u.cob || 0) + c(old.soldeCOBCard) };
    const raw = await fs(env, DB + ":batchGet", { documents: [`${DB}/${oldPath}`] });
    const cp = raw[0].found?.fields?.coupons?.mapValue?.fields || {};
    for (const k of ["or", "diamant", "univers", "multivers"]) d["c_" + k] = (u["c_" + k] || 0) + c(cp[k]?.integerValue ?? cp[k]?.doubleValue);
    t.set("lc_users/" + b.uid, d); t.set(key, { uid: b.uid });
    log(t, id, me, `migrasyon ${G(c(old.soldePrincipal))} + kat ${G(c(old.soldeCOBCard))}`, "Transfè ansyen balans", b.uid);
    return [];
  },
  async "/admin/purge"(t, me, b, id, env) { // ekspòte done yo AVAN
    need(b.archive, "Di ki kote achiv la ye.");
    const old = await query(env, "lc_tx", "at", "LESS_THAN", need(b.before, "Dat la manke."), 400);
    old.forEach(x => t.del(x.path));
    log(t, id, me, `netwayaj ${old.length} liy anvan ${b.before}; achiv: ${b.archive}`, b.reason);
    return [];
  }
});

// Chak jou: prelèvman otomatik ak penalite 20%
async function daily(env) {
  for (const x of await query(env, "lc_loans", "status", "EQUAL", "open", 300)) {
    if (x.nextDue > Date.now()) continue;
    await atomic(env, async t => {
      const l = await t.get(x.path);
      if (!l || l.status !== "open" || l.nextDue > Date.now()) return;
      const u = await user(t, l.uid, false);
      const interest = l.type === "irregular" ? Math.round(l.rest * 0.02) : 0;
      if (interest) l.extra += interest;
      const due = l.type === "irregular" ? l.extra : l.type === "month" ? l.rest + l.extra : Math.min(l.rest, l.installment) + l.extra;
      await repay(t, l, Math.min(due, u.balance || 0));
      if (l.type === "irregular" && l.extra && !l.penalized) l.extra += Math.round(Math.min(interest, l.extra) * 0.2);
      const late = l.type === "month" ? l.paid < l.total * 0.95 : l.type === "regular" && Date.now() >= l.end && l.rest > 0;
      if (late && !l.penalized) {
        l.extra += Math.round(l.rest * 0.2); l.penalized = true;
        if (l.type === "month") t.set("lc_users/" + l.uid, { cardBlocked: true });
      }
      l.nextDue = Date.now() + l.step * DAY;
      saveLoan(t, x.path, l);
    }).catch(() => {});
  }
}

// ===== Mache koupon, klasman, prim, mesaj =====
const ASSETS = ["or", "diamant", "univers", "multivers"], PCT = [20, 15, 10, 10, 10, 10, 10, 5, 5, 5];
const market = async t => ({ status: "ready", winners: "[]", ...(await t.get("lc_market/state")) });
const assetOf = a => { must(ASSETS.includes(a), "Koupon pa bon."); return a; };
async function ranking(env, a) {
  // Achte yo konte pou tout konpetisyon an, menm si kliyan an revann koupon yo.
  const users = await query(env, "lc_users", "bought_" + a, "GREATER_THAN", 0, 1000);
  const totals = new Map(users.map(u => [u.path, { uid: u.path.split("/")[1], name: u.name, total: u["bought_" + a] || 0 }]));
  // Rekipere ansyen vant dirèk ki te deja konfime yo; nouvo tranzaksyon yo itilize bought_<asset>.
  const legacy = await query(env, "lc_sales", "status", "EQUAL", "done", 1000);
  for (const sale of legacy) if (!sale.rankCounted && sale.asset === a && sale.buyerUid && sale.units > 0) {
    const path = "lc_users/" + sale.buyerUid;
    if (!totals.has(path)) totals.set(path, { uid: sale.buyerUid, name: sale.buyerName || "Itilizatè", total: 0 });
    totals.get(path).total += sale.units;
  }
  return [...totals.values()].sort((x, y) => y.total - x.total || x.name.localeCompare(y.name))
    .map((u, i) => ({ rank: i + 1, uid: u.uid, name: u.name, coupons: u.total / 100 }));
}
// reservedSeller = koupon vandè a te deja rezève lè li te poste òf la.
async function couponSale(t, buyer, seller, asset, units, price, id, state, reservedSeller) {
  const m = state || await market(t), cfg = await t.get("lc_config/fees");
  const fee = Number.isInteger(cfg?.couponMarketValue) ? await feeOf(t, "couponMarket", price) : 0;
  const lab = Math.round(fee / 2);
  await bump(t, buyer, "balance", -price - fee);
  await bump(t, seller, "balance", price);
  if (!reservedSeller) await bump(t, seller, "c_" + asset, -units);
  // Achtè a resevwa 4x koupon, men klasman an konte kantite li te achte/paye a, pa bonis 4x la.
  await bump(t, buyer, "c_" + asset, units * 4);
  await bump(t, buyer, "bought_" + asset, units);
  // 50% LABEA, 50% fon prim. Referan achtè a touche mwatye pati LABEA a.
  const ref = (await t.get("lc_users/" + buyer)).referralUid;
  const bonus = ref && (await t.get("lc_users/" + ref)) ? Math.floor(lab / 2) : 0;
  if (bonus) await bump(t, ref, "balance", bonus);
  await wallet(t, "labea", lab - bonus);
  t.set("lc_market/state", { ["pool_" + asset]: (m["pool_" + asset] || 0) + fee - lab });
  record(t, id, { type: "coupon_sale", asset, units, couponsCredited: units * 4, buyerUid: buyer, sellerUid: seller, parties: [buyer, seller], amount: price, fee });
  return fee;
}

async function matchCouponOrders(t, env, orders, requestId) {
  const open = orders.filter(o => o.status === "open").sort((a, b) => String(a.createdAt).localeCompare(String(b.createdAt)));
  const sells = open.filter(o => o.side === "sell"), buys = open.filter(o => o.side === "buy");
  const messages = []; let matched = 0, seq = 0;
  await t.load?.([...open.map(o => o.path), ...open.map(o => "lc_users/" + o.uid), "lc_config/fees", "lc_market/state", "lc_system/labea"]);
  for (const sm of sells) {
    let sell = await t.get(sm.path);
    if (!sell || sell.status !== "open" || sell.remaining <= 0) continue;
    for (const bm of buys) {
      let buy = await t.get(bm.path);
      if (!buy || buy.status !== "open" || buy.remaining <= 0) continue;
      if (sell.uid === buy.uid || sell.asset !== buy.asset || sell.pricePerUnit !== buy.pricePerUnit) continue;
      const buyer = await t.get("lc_users/" + buy.uid), sellerUser = await t.get("lc_users/" + sell.uid);
      if (!buyer || buyer.status !== "active" || !sellerUser || sellerUser.status !== "active") continue;
      let units = Math.min(sell.remaining, buy.remaining);
      // Si balans achtè a chanje apre li poste, nou limite match la ak sa li ka peye kounye a.
      let lo = 0, hi = units;
      while (lo < hi) {
        const mid = Math.ceil((lo + hi) / 2);
        const amount = Math.round(sell.pricePerUnit * mid / 100);
        const fee = Number.isInteger((await t.get("lc_config/fees"))?.couponMarketValue) ? await feeOf(t, "couponMarket", amount) : 0;
        if ((buyer.balance || 0) >= amount + fee) lo = mid; else hi = mid - 1;
      }
      units = Math.floor(lo / 100) * 100; // koupon antye sèlman
      if (!units) continue;
      const price = Math.round(sell.pricePerUnit * units / 100);
      const txid = requestId + "_m" + (++seq);
      await couponSale(t, buy.uid, sell.uid, sell.asset, units, price, txid, await market(t), true);
      sell.remaining -= units; buy.remaining -= units;
      t.set(sm.path, { remaining: sell.remaining, status: sell.remaining > 0 ? "open" : "closed", updatedAt: now() });
      t.set(bm.path, { remaining: buy.remaining, status: buy.remaining > 0 ? "open" : "closed", updatedAt: now() });
      messages.push([buy.uid, `Acha otomatik fèt: ${units / 100} koupon ${sell.asset}.`]);
      messages.push([sell.uid, `Vant otomatik fèt: ${units / 100} koupon ${sell.asset}.`]);
      matched++;
      if (matched >= 10 || sell.remaining <= 0) break;
    }
    if (matched >= 10) break;
  }
  return { messages, matched };
}
async function cachedRanking(env, a) {
  const name = `${DB}/lc_cache/rank_${a}`;
  const [r] = await fs(env, DB + ":batchGet", { documents: [name] });
  const c = r.found ? plain(r.found.fields) : null;
  if (c && Date.now() - c.at < 600000) return JSON.parse(c.json);
  const list = await ranking(env, a);
  await fs(env, DB + ":commit", { writes: [{ update: { name, fields: fields({ at: Date.now(), json: JSON.stringify(list) }) } }] });
  return list;
}
async function view(env, me) {
  const get = async p => { const [r] = await fs(env, DB + ":batchGet", { documents: [`${DB}/${p}`] }); return r.found ? plain(r.found.fields) : {}; };
  const s = await get("lc_market/state"), prices = await get("lc_config/coupon_prices"), u = await get("lc_users/" + me.uid);
  const winners = JSON.parse(s.winners || "[]"), out = { status: s.status || "ready", prices, pools: {}, owned: {}, leaderboards: {}, prizes: {}, winners: winners.map(w => ({ ...w, prize: w.prize / 100 })) };
  for (const a of ASSETS) {
    const list = await cachedRanking(env, a), pool = s["pool_" + a] || 0;
    out.pools[a] = pool;
    const myPurchases = list.find(x => x.uid === me.uid)?.coupons || 0;
    out.owned[a] = { count: (u["c_" + a] || 0) / 100, value: Math.round((u["c_" + a] || 0) / 100 * (prices[a] || 0)), bought: myPurchases };
    out.prizes[a] = await get("lc_config/coupon_prize_" + a);
    const closed = winners.filter(w => w.asset === a);
    const val$ = (x, i) => ({ value: Math.round(x.coupons * (prices[a] || 0)), prize: i < 10 ? Math.floor(pool * PCT[i] / 100) : 0 });
    out.leaderboards[a] = { general: list.map(({ uid, ...x }, i) => ({ ...x, ...val$(x, i) })),
      top10: closed.length ? closed : list.slice(0, 10).map(({ uid, ...x }, i) => ({ ...x, prize: Math.floor(pool * PCT[i] / 100) })) };
  }
  out.orders = (await query(env, "lc_coupon_orders", "uid", "EQUAL", me.uid, 200)).filter(x => x.status === "open")
    .map(x => ({ id: x.path.split("/")[1], side: x.side, asset: x.asset, remaining: x.remaining / 100, pricePerUnit: x.pricePerUnit / 100, createdAt: x.createdAt }));
  const mine = async f => (await query(env, "lc_sales", f, "EQUAL", me.uid)).filter(x => x.status === "pending")
    .map(x => ({ id: x.path.split("/")[1], seller: x.sellerName, buyer: x.buyerName, asset: x.asset, units: x.units / 100, price: x.price / 100, receive: x.units * 4 / 100 }));
  out.incoming = await mine("buyerUid"); out.outgoing = await mine("sellerUid");
  return out;
}
Object.assign(routes, {
  async "/coupon/order"(t, me, b, id, env) {
    fresh(me); // modpas fèk konfime
    const a = assetOf(b.asset), side = b.side === "sell" ? "sell" : "buy", units = cents(b.units), m = await market(t);
    must(units % 100 === 0 && units <= 100000000, "Kantite koupon yo dwe nonb antye epi pa depase 1,000,000.");
    must(m.status === "active", "Mache koupon an pa ouvè kounye a.");
    const pricePerUnit = (await t.get("lc_config/coupon_prices"))?.[a] || 0;
    must(pricePerUnit > 0, "Admin poko fikse pri kategori sa a.");
    const owner = await user(t, me.uid);
    const price = Math.round(pricePerUnit * units / 100);
    if (side === "sell") await bump(t, me.uid, "c_" + a, -units); // rezève koupon vandè a depi li poste.
    else {
      const fee = Number.isInteger((await t.get("lc_config/fees"))?.couponMarketValue) ? await feeOf(t, "couponMarket", price) : 0;
      must((owner.balance || 0) >= price + fee, "Balans ou pa sifi pou kantite ou vle achte a.");
    }
    const order = { uid: me.uid, name: owner.name, side, asset: a, originalUnits: units, remaining: units,
      pricePerUnit, status: "open", createdAt: now() };
    t.set("lc_coupon_orders/" + id, order);
    const existing = await queryOrderBook(env, 500);
    const candidates = [...existing.filter(x => x.path !== "lc_coupon_orders/" + id), { path: "lc_coupon_orders/" + id, ...order }];
    const result = await matchCouponOrders(t, env, candidates, id);
    b._data = { matched: result.matched, message: result.matched ? `Sistèm nan egzekite ${result.matched} match otomatik.` : "Òf ou anrejistre; sistèm nan ap matche li lè gen yon òf ki koresponn." };
    return result.messages;
  },
  async "/coupon/order/cancel"(t, me, b) {
    const p = "lc_coupon_orders/" + safe(b.orderId), o = await doc(t, p);
    must(o.uid === me.uid && o.status === "open", "Ou pa ka anile òf sa a.");
    if (o.side === "sell" && o.remaining > 0) await bump(t, me.uid, "c_" + o.asset, o.remaining);
    t.set(p, { status: "cancelled", remaining: 0, updatedAt: now() });
    return [[me.uid, "Òf mache koupon ou anile; koupon ki pa t vann yo retounen nan balans koupon ou."]];
  },
  async "/coupon/match"(t, me, b, id, env) {
    const m = await market(t); must(m.status === "active", "Mache koupon an pa ouvè.");
    const orders = await queryOrderBook(env, 500), result = await matchCouponOrders(t, env, orders, id + "_manual");
    b._data = { matched: result.matched, message: result.matched ? `Sistèm nan egzekite ${result.matched} match.` : "Pa gen nouvo match ki koresponn kounye a." };
    return result.messages;
  },
  async "/coupon/offer"() { throw new Fail("Mache koupon an otomatik kounye a. Poste yon òf nan /coupon/order.", 410); },
  async "/coupon/decision"(t, me, b, id) {
    const p = "lc_sales/" + safe(b.saleId), s = await doc(t, p);
    must(s.status === "pending", "Deja trete.");
    must(me.uid === s.buyerUid || (!b.accept && me.uid === s.sellerUid), "Ou pa otorize.", 403);
    if (!b.accept) { await bump(t, s.sellerUid, "c_" + s.asset, s.units); t.set(p, { status: "refused" }); return [[s.sellerUid, "Vant koupon an anile."]]; }
    const m = await market(t); must(m.status === "active", "Konpetisyon an fèmen.");
    await user(t, me.uid); await user(t, s.sellerUid);
    const fee = await couponSale(t, me.uid, s.sellerUid, s.asset, s.units, s.price, id, m, true);
    t.set(p, { status: "done", rankCounted: true });
    return [[me.uid, "Acha koupon konfime."], [s.sellerUid, `Koupon ou vann: ${G(s.price)}.`]];
  },
  async "/admin/coupon-market"(t, me, b, id, env) {
    const m = await market(t), winners = JSON.parse(m.winners), save = d => t.set("lc_market/state", d);
    const unpaid = winners.filter(w => !w.paid);
    const pay = async w => { await bump(t, w.uid, "balance", w.prize); m["pool_" + w.asset] -= w.prize; w.paid = true; };
    const saveWinners = () => save({ winners: JSON.stringify(winners), ...Object.fromEntries(ASSETS.map(a => ["pool_" + a, m["pool_" + a] || 0])) });
    let out = [];
    if (b.action === "price") t.set("lc_config/coupon_prices", { [assetOf(b.asset)]: cents(b.price) });
    else if (b.action === "start") { must(m.status === "ready", "Pa posib kounye a."); save({ status: "active", winners: "[]" }); }
    else if (b.action === "stop") { must(m.status === "active", "Pa gen konpetisyon aktif."); save({ status: "stopping" }); b._data = { done: false }; }
    else if (b.action === "stopBatch") {
      must(m.status === "stopping", "Fèmen konpetisyon an pa kòmanse.");
      const pendingSales = await query(env, "lc_sales", "status", "EQUAL", "pending", 60);
      const openOrders = await query(env, "lc_coupon_orders", "status", "EQUAL", "open", 60);
      for (const sale of pendingSales) {
        const current = await t.get(sale.path); if (!current || current.status !== "pending") continue;
        await bump(t, current.sellerUid, "c_" + current.asset, current.units);
        t.set(sale.path, { status: "refused" });
      }
      for (const order of openOrders) {
        const current = await t.get(order.path); if (!current || current.status !== "open") continue;
        if (current.side === "sell" && current.remaining > 0) await bump(t, current.uid, "c_" + current.asset, current.remaining);
        t.set(order.path, { status: "cancelled", remaining: 0, updatedAt: now() });
      }
      const more = pendingSales.length >= 60 || openOrders.length >= 60;
      if (!more) {
        const w = [];
        for (const a of ASSETS) (await ranking(env, a)).slice(0, 10).forEach((x, i) => w.push({ ...x, asset: a, prize: Math.floor((m["pool_" + a] || 0) * PCT[i] / 100), paid: false }));
        save({ status: "stopped", winners: JSON.stringify(w) });
      }
      b._data = { done: !more, processed: pendingSales.length + openOrders.length };
    } else if (b.action === "payPrize" || b.action === "payAll") {
      must(m.status === "stopped", "Kanpe konpetisyon an anvan.");
      const due = b.action === "payAll" ? unpaid : unpaid.filter(w => w.asset === b.asset && w.rank === Number(b.rank));
      must(due.length, "Pa gen prim pou peye.");
      for (const w of due) { await pay(w); out.push([w.uid, `Ou touche prim ${G(w.prize)}.`]); }
      saveWinners();
    } else if (b.action === "sweepRemainder") {
      must(m.status === "stopped" && !unpaid.length, "Peye tout prim yo anvan.");
      await wallet(t, "labea", ASSETS.reduce((n, a) => n + (m["pool_" + a] || 0), 0));
      save(Object.fromEntries(ASSETS.map(a => ["pool_" + a, 0])));
    } else if (b.action === "reset") {
      must(m.status === "stopped" && !unpaid.length && ASSETS.every(a => !m["pool_" + a]), "Peye prim yo epi transfere rès la anvan.");
      save({ status: "resetting" });
    } else if (b.action === "resetBatch") {
      must(m.status === "resetting", "Reset pa kòmanse.");
      const touched = new Map();
      for (const a of ASSETS) {
        for (const field of ["c_" + a, "bought_" + a]) {
          for (const u of await query(env, "lc_users", field, "GREATER_THAN", 0, 40)) {
            const d = touched.get(u.path) || {}; d[field] = 0; touched.set(u.path, d);
          }
        }
      }
      for (const [path, data] of touched) t.set(path, data);
      if (!touched.size) save({ status: "ready", winners: "[]" });
      b._data = { done: !touched.size, processed: touched.size };
    } else must(false, "Aksyon pa bon.");
    log(t, id, me, "mache koupon: " + b.action, b.reason);
    return out;
  },
  async "/admin/coupon-prize"(t, me, b, id) {
    const a = assetOf(b.asset), title = String(b.title || "").trim().slice(0, 100), description = String(b.description || "").trim().slice(0, 1200);
    const value = String(b.value || "").trim().slice(0, 100), image = String(b.image || "");
    must(title, "Mete non prim lan.");
    must(!image || (image.length <= 480000 && /^data:image\/(jpeg|png|webp);base64,/.test(image)), "Foto a pa valab oswa li twò lou. Chwazi yon foto pi piti.");
    const old = await t.get("lc_config/coupon_prize_" + a) || {};
    t.set("lc_config/coupon_prize_" + a, { title, description, value, image: image || old.image || "", updatedAt: now(), updatedBy: me.email });
    log(t, id, me, "Prim espesyal koupon " + a, title);
    return [];
  },
  async "/admin/ticker"(t, me, b, id) {
    const p = "lc_public_messages/" + (b.action === "add" ? id : safe(b.messageId));
    if (b.action === "delete") t.del(p);
    else t.set(p, { text: need(String(b.text || "").trim().slice(0, 220), "Ekri mesaj la."), on: true });
    return [];
  }
});

// ===== Mache piblik koupon: lis otorize, kantite reyèl kalkile sou balans =====
const getPlain = async (env, paths) => { if (!paths.length) return {}; const r = await fs(env, DB + ":batchGet", { documents: paths.map(p => `${DB}/${p}`) });
  return Object.fromEntries(r.filter(x => x.found).map(x => [x.found.name.split("/documents/")[1], plain(x.found.fields)])); };
// konbyen koupon antye ki disponib toutbon
const available = (o, u, price) => Math.max(0, Math.floor(Math.min(o.units, o.side === "sell" ? (u["c_" + o.asset] || 0) / 100 : (u.balance || 0) / (price || Infinity))));
async function marketList(env, me) {
  const offers = await query(env, "lc_offers", "status", "EQUAL", "open", 300);
  const d = await getPlain(env, ["lc_config/coupon_prices", ...new Set(offers.map(o => "lc_users/" + o.uid))]);
  const prices = d["lc_config/coupon_prices"] || {};
  return offers.map(o => { const u = d["lc_users/" + o.uid] || {}, price = prices[o.asset] || 0, qty = u.status === "active" && price ? available(o, u, price) : 0;
    return { id: o.path.split("/")[1], side: o.side, asset: o.asset, name: u.name, qty, value: qty * price, price, mine: o.uid === me.uid }; })
    .filter(o => o.qty > 0).sort((a, b) => b.qty - a.qty);
}
Object.assign(routes, {
  async "/market/offer"() { throw new Fail("Mache a kounye a otomatik. Sèvi ak seksyon Mache koupon an.", 410); },
  async "/market/trade"() { throw new Fail("Tranzaksyon yo fèt otomatikman; pa gen acha manyèl ankò.", 410); }
});

async function notify(env, list) {
  const todo = list.filter(x => x[0]).slice(0, 35);
  if (!todo.length) return;
  const r = await fs(env, DB + ":batchGet", { documents: [...new Set(todo.map(x => `${DB}/lc_users/${x[0]}`))] });
  const tokens = Object.fromEntries(r.filter(x => x.found).map(x => [x.found.name.split("/").pop(), plain(x.found.fields).fcmToken]));
  const auth = "Bearer " + await google(env);
  for (const [uid, text] of todo) if (tokens[uid]) await fetch(`https://fcm.googleapis.com/v1/projects/${PID}/messages:send`, {
    method: "POST", headers: { Authorization: auth, "Content-Type": "application/json" },
    body: JSON.stringify({ message: { token: tokens[uid], notification: { title: "LABEACASH", body: text } } })
  });
}

export default {
  async scheduled(event, env, ctx) { ctx.waitUntil(daily(env)); },
  async fetch(req, env, ctx) {
    // CORS: aksepte sèlman domèn frontend ki nan ALLOWED_ORIGINS.
    // Pa janm retounen yon wildcard; orijin lan dwe koresponn egzakteman.
    const origin = req.headers.get("Origin") || "";
    const allowedOrigins = String(env.ALLOWED_ORIGINS || env.ALLOWED_ORIGIN || "")
      .split(",").map(x => x.trim()).filter(Boolean);
    const originAllowed = !origin || allowedOrigins.includes(origin);
    const cors = {
      "Access-Control-Allow-Headers": "Content-Type,Authorization",
      "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
      "Access-Control-Max-Age": "86400",
      "Vary": "Origin"
    };
    if (origin && originAllowed) cors["Access-Control-Allow-Origin"] = origin;
    const reply = (d, s = 200) => new Response(JSON.stringify(d), {
      status: s,
      headers: { ...cors, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" }
    });
    if (!originAllowed) return reply({ ok: false, message: "Orijin sa a pa otorize pou itilize LABEACASH API." }, 403);
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    try {
      const path = new URL(req.url).pathname;
      if (req.method === "GET" && path === "/public/messages") return reply({ ok: true, data: (await query(env, "lc_public_messages", "on", "EQUAL", true, 20)).map(x => ({ text: x.text })) });
      if (req.method === "GET") return reply({ ok: true, version: "labeacash-v3" });
      if (req.method === "POST" && path === "/archive") { // rechèch nan achiv
        const a = await req.json();
        const c = await (await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST",
          body: new URLSearchParams({ secret: env.TURNSTILE_SECRET, response: String(a.captcha) }) })).json();
        must(c.success && /^\S+@\S+$/.test(a.email), "Demann lan pa valab.");
        await atomic(env, async t => t.set("lc_archive/" + crypto.randomUUID(), { email: a.email.slice(0, 120), text: String(a.text || "").slice(0, 500), status: "open", at: now() }));
        return reply({ ok: true, message: "Demann ou resevwa, n ap chèche." });
      }
      if (req.method === "POST" && path === "/register") { await register(req, env); return reply({ ok: true }); }
      must(req.method === "POST" && (["/coupon/market", "/market/list"].includes(path) || Object.hasOwn(routes, path)), "Route sa a pa egziste: " + path, 404);
      const me = await whoami(req, env);
      must(!path.startsWith("/admin/") || me.root, "Admin Root sèlman.", 403);
      const b = await req.json();
      must(/^[\w-]{8,64}$/.test(b.requestId), "requestId obligatwa.");
      const id = me.uid + "_" + b.requestId;
      if (path === "/market/list") return reply({ ok: true, data: await marketList(env, me) });
      if (path === "/coupon/market") return reply({ ok: true, data: await view(env, me) });
      let msgs = await atomic(env, async t => {
        await once(t, "lc_req/" + id);
        if (b.phone) { // chwazi moun lan pa telefòn
          const p = await t.get("lc_phones/" + String(b.phone).replace(/\D/g, "").slice(-8));
          must(p, "Nimewo sa a pa gen kont.");
          b.merchantUid ??= p.uid; b.clientUid ??= p.uid; b.toUid ??= p.uid; b.uid ??= p.uid;
        }
        const out = await routes[path](t, me, b, id, env);
        t.set("lc_req/" + id, { path });
        return out;
      });
      if (["/coupon/order", "/admin/cash", "/admin/balance", "/transfer", "/agent/deposit"].includes(path)) {
        // Re-match otomatik lè lajan antre. Yon dezyèm pasaj apre commit la garanti de òf ki rive prèske ansanm jwenn youn lòt.
        try {
          const extra = await atomic(env, async t => {
            if ((await market(t)).status !== "active") return { messages: [], matched: 0 };
            const orders = await queryOrderBook(env, 500);
            return matchCouponOrders(t, env, orders, id + "_retry");
          });
          msgs = [...msgs, ...extra.messages];
          if (extra.matched && path === "/coupon/order") b._data = { matched: (b._data?.matched || 0) + extra.matched, message: `Sistèm nan egzekite ${(b._data?.matched || 0) + extra.matched} match otomatik.` };
        } catch (e) { console.error("Coupon matching follow-up", e); }
      }
      ctx.waitUntil(notify(env, msgs).catch(() => {}));
      return reply({ ok: true, id, data: b._data });
    } catch (e) {
      return reply({ ok: false, message: e instanceof Fail ? e.message : "Erè sèvè." }, e.status || 500);
    }
  }
};
