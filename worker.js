// SearchJobMA — Cloudflare Worker (API + SPA dans un seul fichier)
// Données publiques dans le repo GitHub, hash des mots de passe + sessions dans KV.

// ───────────── Listes ─────────────
const CITIES = [["Casablanca",33.5731,-7.5898],["Rabat",34.0209,-6.8416],["Salé",34.0531,-6.7985],["Témara",33.9280,-6.9060],["Fès",34.0331,-5.0003],["Marrakech",31.6295,-7.9811],["Tanger",35.7595,-5.8340],["Agadir",30.4278,-9.5981],["Meknès",33.8935,-5.5473],["Oujda",34.6867,-1.9114],["Kénitra",34.2610,-6.5802],["Tétouan",35.5785,-5.3684],["Safi",32.2994,-9.2372],["Mohammedia",33.6861,-7.3829],["El Jadida",33.2316,-8.5007],["Béni Mellal",32.3373,-6.3498],["Nador",35.1740,-2.9287],["Taza",34.2100,-4.0100],["Settat",33.0010,-7.6166],["Berrechid",33.2655,-7.5870],["Khouribga",32.8811,-6.9063],["Larache",35.1932,-6.1561],["Khémisset",33.8240,-6.0663],["Guelmim",28.9870,-10.0574],["Berkane",34.9200,-2.3200],["Taourirt",34.4070,-2.8970],["Errachidia",31.9314,-4.4244],["Ouarzazate",30.9335,-6.9370],["Laâyoune",27.1253,-13.1625],["Dakhla",23.6848,-15.9580],["Al Hoceïma",35.2517,-3.9372],["Chefchaouen",35.1688,-5.2636],["Ifrane",33.5228,-5.1106],["Essaouira",31.5085,-9.7595],["Tiznit",29.6974,-9.7316],["Taroudant",30.4703,-8.8770],["Inezgane",30.3553,-9.5389],["Sidi Kacem",34.2214,-5.7077],["Sidi Slimane",34.2650,-5.9260],["Ksar El Kébir",35.0017,-5.9037],["Asilah",35.4650,-6.0340],["Fnideq",35.8490,-5.3570],["Martil",35.6190,-5.2740],["Midelt",32.6800,-4.7300],["Khénifra",32.9340,-5.6680],["Azrou",33.4340,-5.2210],["Youssoufia",32.2460,-8.5300],["Skhirat",33.8500,-7.0300],["Oued Zem",32.8630,-6.5730],["Fkih Ben Salah",32.5000,-6.6900],["Guercif",34.2270,-3.3530],["Jerada",34.3100,-2.1600],["Zagora",30.3320,-5.8380],["Tan-Tan",28.4380,-11.1030],["Sefrou",33.8300,-4.8300]];
const JOBS = ["عامل دواجن","مربي مواشي","عامل فلاحي","سائق جرار","بناء","جباص (بلاطري)","صباغ","كهربائي","سباك","نجار","لحام","مبلط (زلايجي)","سائق","موزع / ليفريزون","مسؤول مخزن","بائع","كاشير","نادل","طباخ","حارس أمن","عاملة نظافة","ميكانيكي","حلاق","خياط","محاسب","سكرتير(ة)","تقني","عامل يومي","أخرى"];
const FIELDS = ["دواجن","مزارع وفلاحة","بناء","صناعة","تجارة","مطاعم وفنادق","نقل ولوجستيك","خدمات","أخرى"];

// ───────────── Utilitaires ─────────────
class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const slug = s => String(s).normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
const json = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "Content-Type": "application/json; charset=utf-8" } });
const emailOk = e => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const br = env => env.GITHUB_BRANCH || "main";
const bad = m => { throw new HttpError(400, m); };

function normPhone(v) {
  let d = String(v || "").replace(/\D/g, "");
  if (d.startsWith("00")) d = d.slice(2);
  if (d.startsWith("0")) d = "212" + d.slice(1);
  if (d.length < 9 || d.length > 15) bad("رقم الهاتف غير صالح");
  return d;
}

// ───────────── Crypto ─────────────
const toHex = u => Array.from(u).map(b => b.toString(16).padStart(2, "0")).join("");
const fromHex = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
async function hashPw(pw, saltHex) {
  const salt = saltHex ? fromHex(saltHex) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 100000 }, key, 256);
  return { salt: toHex(salt), hash: toHex(new Uint8Array(bits)) };
}
async function checkPw(pw, rec) {
  const { hash } = await hashPw(String(pw || ""), rec.salt);
  let diff = hash.length ^ rec.hash.length;
  for (let i = 0; i < hash.length; i++) diff |= hash.charCodeAt(i) ^ (rec.hash.charCodeAt(i) || 0);
  return diff === 0;
}

// ───────────── GitHub ─────────────
const b64e = s => { let r = ""; new TextEncoder().encode(s).forEach(x => r += String.fromCharCode(x)); return btoa(r); };
const b64d = b => new TextDecoder().decode(Uint8Array.from(atob(b.replace(/\n/g, "")), c => c.charCodeAt(0)));
const ghUrl = (env, path) => "https://api.github.com/repos/" + env.GITHUB_OWNER + "/" + env.GITHUB_REPO + "/" + path;
function gh(env, path, o = {}) {
  if (!env.GITHUB_TOKEN) throw new HttpError(500, "GITHUB_TOKEN غير مهيأ");
  return fetch(ghUrl(env, "contents/" + path.split("/").map(encodeURIComponent).join("/")) + (o.q || ""), {
    method: o.method || "GET",
    headers: { Authorization: "Bearer " + env.GITHUB_TOKEN, Accept: o.accept || "application/vnd.github+json", "User-Agent": "searchjobma", "Content-Type": "application/json" },
    body: o.body
  });
}
async function ghRead(env, path) {
  const r = await gh(env, path, { q: "?ref=" + br(env) });
  if (r.status === 404) return { data: null, sha: null };
  if (!r.ok) throw new HttpError(502, "GitHub " + r.status);
  const j = await r.json();
  return { data: b64d(j.content), sha: j.sha };
}
async function ghReadJson(env, path, def) { const { data } = await ghRead(env, path); return data ? JSON.parse(data) : def; }
async function ghUpdate(env, path, fn, msg) {
  for (let i = 0; i < 4; i++) {
    const { data, sha } = await ghRead(env, path);
    const next = fn(data ? JSON.parse(data) : null);
    const body = { message: msg, content: b64e(JSON.stringify(next, null, 1)), branch: br(env) };
    if (sha) body.sha = sha;
    const r = await gh(env, path, { method: "PUT", body: JSON.stringify(body) });
    if (r.ok) return next;
    if (r.status !== 409 && r.status !== 422) throw new HttpError(502, "GitHub write " + r.status);
    await new Promise(x => setTimeout(x, 300 * (i + 1)));
  }
  throw new HttpError(409, "تعارض في الكتابة، أعد المحاولة");
}
async function ghSha(env, path) {
  const r = await gh(env, path, { q: "?ref=" + br(env) });
  return r.ok ? (await r.json()).sha : null;
}
async function ghDelete(env, path, msg) {
  const sha = await ghSha(env, path);
  if (!sha) return;
  await gh(env, path, { method: "DELETE", body: JSON.stringify({ message: msg, sha, branch: br(env) }) });
}
async function savePhoto(env, id, dataUrl) {
  const m = /^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/.exec(dataUrl || "");
  if (!m || m[1].length > 400000) bad("الصورة غير صالحة (JPEG أقل من 300KB)");
  const path = "images/users/" + id + ".jpg";
  const sha = await ghSha(env, path);
  const body = { message: "photo " + id, content: m[1], branch: br(env) };
  if (sha) body.sha = sha;
  const w = await gh(env, path, { method: "PUT", body: JSON.stringify(body) });
  if (!w.ok) throw new HttpError(502, "فشل رفع الصورة");
}
const addLog = (env, cs, e) => ghUpdate(env, "companies/" + cs + "/log.json", a => { a = a || []; a.push({ t: new Date().toISOString(), ...e }); return a.slice(-500); }, "log " + cs);

// ───────────── Sessions ─────────────
async function newSession(env, p) {
  const t = crypto.randomUUID() + crypto.randomUUID();
  await env.AUTH_KV.put("s:" + t, JSON.stringify(p), { expirationTtl: 604800 });
  return t;
}
async function getSession(req, env) {
  const t = (req.headers.get("Authorization") || "").replace("Bearer ", "");
  if (!t) return null;
  const v = await env.AUTH_KV.get("s:" + t);
  return v ? { ...JSON.parse(v), token: t } : null;
}
function need(s, role) { if (!s || s.role !== role) throw new HttpError(401, "يجب تسجيل الدخول"); return s; }
const kvKey = (role, email) => (role === "company" ? "c:" : "u:") + email;

// ───────────── Utilisateurs ─────────────
function cleanUser(b) {
  const name = String(b.name || "").trim();
  if (name.length < 2 || name.length > 60) bad("الاسم غير صالح");
  const age = parseInt(b.age);
  if (!(age >= 16 && age <= 80)) bad("السن يجب أن يكون بين 16 و 80");
  if (!["homme", "femme"].includes(b.gender)) bad("اختر الجنس");
  const city = CITIES.find(c => c[0] === b.city);
  if (!city) bad("المدينة غير صالحة");
  if (!JOBS.includes(b.job)) bad("المهنة غير صالحة");
  const whatsapp = normPhone(b.whatsapp), phone = normPhone(b.phone);
  const lat = Number(b.lat), lng = Number(b.lng);
  if (!(lat > 20 && lat < 37 && lng > -18 && lng < 0)) bad("حدد موقعك على الخريطة");
  return { name, age, gender: b.gender, city: city[0], job: b.job, whatsapp, phone, lat, lng };
}

async function regUser(env, b) {
  const email = String(b.email || "").trim().toLowerCase();
  if (!emailOk(email)) bad("البريد الإلكتروني غير صالح");
  if (String(b.password || "").length < 6) bad("كلمة السر 6 أحرف على الأقل");
  if (await env.AUTH_KV.get("u:" + email)) throw new HttpError(409, "هذا البريد مسجل مسبقا");
  const u = cleanUser(b);
  u.id = crypto.randomUUID().slice(0, 8);
  u.email = email;
  u.createdAt = new Date().toISOString();
  if (b.photo) { await savePhoto(env, u.id, b.photo); u.pv = Date.now(); }
  const cs = slug(u.city);
  await ghUpdate(env, "data/" + cs + "/users.json", a => { a = a || []; a.push(u); return a; }, "add user " + u.id);
  const { salt, hash } = await hashPw(b.password);
  await env.AUTH_KV.put("u:" + email, JSON.stringify({ id: u.id, city: cs, salt, hash }));
  const token = await newSession(env, { role: "user", email, id: u.id });
  return { ok: true, token, role: "user", id: u.id };
}

async function findUser(env, cs, id) {
  const arr = await ghReadJson(env, "data/" + cs + "/users.json", []);
  return arr.find(x => x.id === id) || null;
}

async function updUser(env, s, b) {
  const rec = JSON.parse(await env.AUTH_KV.get("u:" + s.email));
  const old = await findUser(env, rec.city, s.id);
  if (!old) throw new HttpError(404, "الحساب غير موجود");
  const nu = { ...old, ...cleanUser({ ...old, ...b }) };
  if (b.photo) { await savePhoto(env, old.id, b.photo); nu.pv = Date.now(); }
  const ncs = slug(nu.city);
  if (ncs === rec.city) {
    await ghUpdate(env, "data/" + ncs + "/users.json", a => (a || []).map(x => x.id === nu.id ? nu : x), "update user " + nu.id);
  } else {
    await ghUpdate(env, "data/" + rec.city + "/users.json", a => (a || []).filter(x => x.id !== nu.id), "move user " + nu.id);
    await ghUpdate(env, "data/" + ncs + "/users.json", a => { a = a || []; a.push(nu); return a; }, "move user " + nu.id);
    rec.city = ncs;
  }
  if (b.newPassword) {
    if (String(b.newPassword).length < 6) bad("كلمة السر 6 أحرف على الأقل");
    Object.assign(rec, await hashPw(b.newPassword));
  }
  await env.AUTH_KV.put("u:" + s.email, JSON.stringify(rec));
  return { ok: true, user: nu };
}

async function delUser(env, s) {
  const rec = JSON.parse(await env.AUTH_KV.get("u:" + s.email));
  const old = await findUser(env, rec.city, s.id);
  await ghUpdate(env, "data/" + rec.city + "/users.json", a => (a || []).filter(x => x.id !== s.id), "delete user " + s.id);
  if (old && old.pv) await ghDelete(env, "images/users/" + s.id + ".jpg", "delete photo " + s.id);
  await env.AUTH_KV.delete("u:" + s.email);
  await env.AUTH_KV.delete("s:" + s.token);
  return { ok: true };
}

// ───────────── Entreprises ─────────────
async function regCompany(env, b) {
  const email = String(b.email || "").trim().toLowerCase();
  const name = String(b.name || "").trim();
  if (name.length < 2 || name.length > 80) bad("اسم الشركة غير صالح");
  if (!emailOk(email)) bad("البريد الإلكتروني غير صالح");
  if (String(b.password || "").length < 6) bad("كلمة السر 6 أحرف على الأقل");
  if (!FIELDS.includes(b.field)) bad("اختر مجال العمل");
  const city = CITIES.find(c => c[0] === b.place);
  if (!city) bad("مكان الشركة غير صالح");
  const phone = normPhone(b.phone);
  if (await env.AUTH_KV.get("c:" + email)) throw new HttpError(409, "هذا البريد مسجل مسبقا");
  let cs = slug(name) || "company", n = 1;
  while (await env.AUTH_KV.get("cs:" + cs)) cs = slug(name) + "-" + (++n);
  const info = { slug: cs, name, place: city[0], field: b.field, email, phone, lat: city[1], lng: city[2], createdAt: new Date().toISOString() };
  await ghUpdate(env, "companies/" + cs + "/info.json", () => info, "add company " + cs);
  await ghUpdate(env, "companies/" + cs + "/log.json", a => a || [], "init log " + cs);
  const { salt, hash } = await hashPw(b.password);
  await env.AUTH_KV.put("c:" + email, JSON.stringify({ slug: cs, salt, hash }));
  await env.AUTH_KV.put("cs:" + cs, email);
  const token = await newSession(env, { role: "company", email, id: cs });
  return { ok: true, token, role: "company", id: cs };
}

async function search(env, ctx, s, q) {
  const c = CITIES.find(x => x[0] === q.city);
  let dirs;
  if (c) dirs = [slug(c[0])];
  else {
    const r = await gh(env, "data", { q: "?ref=" + br(env) });
    dirs = r.ok ? (await r.json()).filter(i => i.type === "dir").map(i => i.name).slice(0, 40) : [];
  }
  const lists = await Promise.all(dirs.map(d => ghReadJson(env, "data/" + d + "/users.json", []).catch(() => [])));
  const minA = parseInt(q.minAge), maxA = parseInt(q.maxAge);
  const users = lists.flat().filter(u =>
    (!q.gender || u.gender === q.gender) && (!q.job || u.job === q.job) &&
    (isNaN(minA) || u.age >= minA) && (isNaN(maxA) || u.age <= maxA)
  ).map(u => ({ id: u.id, name: u.name, age: u.age, gender: u.gender, job: u.job, city: u.city, lat: u.lat, lng: u.lng, pv: u.pv || 0 }));
  ctx.waitUntil(addLog(env, s.id, { type: "search", q: { city: q.city || "", gender: q.gender || "", minAge: q.minAge || "", maxAge: q.maxAge || "", job: q.job || "" }, count: users.length }).catch(() => {}));
  return { ok: true, users };
}

async function viewUser(env, s, b) {
  const c = CITIES.find(x => x[0] === b.city);
  if (!c) bad("المدينة غير صالحة");
  const u = await findUser(env, slug(c[0]), String(b.id || ""));
  if (!u) throw new HttpError(404, "غير موجود");
  await addLog(env, s.id, { type: "view", userId: u.id, name: u.name, city: u.city });
  return { ok: true, user: u };
}

// ───────────── Annonces ─────────────
async function addAd(env, s, b) {
  const title = String(b.title || "").trim(), desc = String(b.desc || "").trim();
  if (title.length < 3 || title.length > 100) bad("عنوان الإعلان غير صالح");
  if (desc.length > 600) bad("الوصف طويل جدا");
  const city = b.city ? (CITIES.find(c => c[0] === b.city) || bad("المدينة غير صالحة"))[0] : "";
  const info = await ghReadJson(env, "companies/" + s.id + "/info.json", null);
  if (!info) throw new HttpError(404, "الشركة غير موجودة");
  const ad = { id: crypto.randomUUID().slice(0, 8), slug: s.id, company: info.name, field: info.field, phone: info.phone, title, desc, city, createdAt: new Date().toISOString() };
  await ghUpdate(env, "data/ads.json", a => { a = a || []; a.unshift(ad); return a.slice(0, 300); }, "ad " + ad.id);
  return { ok: true, ad };
}

// ───────────── Auth ─────────────
async function login(env, b) {
  const role = b.role === "company" ? "company" : "user";
  const email = String(b.email || "").trim().toLowerCase();
  const ak = "a:" + role + email;
  const att = parseInt((await env.AUTH_KV.get(ak)) || "0");
  if (att >= 8) throw new HttpError(429, "محاولات كثيرة، حاول بعد 15 دقيقة");
  const rec = JSON.parse((await env.AUTH_KV.get(kvKey(role, email))) || "null");
  if (!rec || !(await checkPw(b.password, rec))) {
    await env.AUTH_KV.put(ak, String(att + 1), { expirationTtl: 900 });
    throw new HttpError(401, "بيانات الدخول غير صحيحة");
  }
  await env.AUTH_KV.delete(ak);
  const id = role === "company" ? rec.slug : rec.id;
  return { ok: true, token: await newSession(env, { role, email, id }), role, id };
}

async function resetRequest(env, b) {
  const role = b.role === "company" ? "company" : "user";
  const email = String(b.email || "").trim().toLowerCase();
  if (!env.RESEND_API_KEY) throw new HttpError(500, "خدمة البريد غير مهيأة");
  if (await env.AUTH_KV.get(kvKey(role, email))) {
    const code = String(100000 + (crypto.getRandomValues(new Uint32Array(1))[0] % 900000));
    await env.AUTH_KV.put("r:" + role + email, code, { expirationTtl: 600 });
    await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: "Bearer " + env.RESEND_API_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({ from: env.MAIL_FROM, to: [email], subject: "SearchJobMA - رمز إعادة تعيين كلمة السر", html: "<p>رمز التحقق:</p><h2>" + code + "</h2><p>صالح لمدة 10 دقائق.</p>" })
    });
  }
  return { ok: true };
}

async function resetVerify(env, b) {
  const role = b.role === "company" ? "company" : "user";
  const email = String(b.email || "").trim().toLowerCase();
  if (String(b.newPassword || "").length < 6) bad("كلمة السر 6 أحرف على الأقل");
  const ak = "ra:" + role + email;
  const att = parseInt((await env.AUTH_KV.get(ak)) || "0");
  if (att >= 5) throw new HttpError(429, "محاولات كثيرة، اطلب رمزا جديدا");
  const code = await env.AUTH_KV.get("r:" + role + email);
  if (!code || code !== String(b.code || "").trim()) {
    await env.AUTH_KV.put(ak, String(att + 1), { expirationTtl: 600 });
    throw new HttpError(401, "الرمز غير صحيح أو منتهي");
  }
  const rec = JSON.parse(await env.AUTH_KV.get(kvKey(role, email)));
  Object.assign(rec, await hashPw(b.newPassword));
  await env.AUTH_KV.put(kvKey(role, email), JSON.stringify(rec));
  await env.AUTH_KV.delete("r:" + role + email);
  await env.AUTH_KV.delete(ak);
  return { ok: true };
}

// ───────────── Routeur ─────────────
export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url), p = url.pathname, m = req.method;
    try {
      if (p === "/" && m === "GET") return new Response(page(), { headers: { "Content-Type": "text/html; charset=utf-8" } });

      if (p.startsWith("/photo/") && m === "GET") {
        const id = p.slice(7).replace(/\.jpg$/, "");
        if (!/^[a-z0-9-]{4,20}$/.test(id)) return new Response("", { status: 404 });
        const r = await gh(env, "images/users/" + id + ".jpg", { q: "?ref=" + br(env), accept: "application/vnd.github.raw+json" });
        if (!r.ok) return new Response("", { status: 404 });
        return new Response(r.body, { headers: { "Content-Type": "image/jpeg", "Cache-Control": "public, max-age=86400" } });
      }

      if (!p.startsWith("/api/")) return new Response("Not found", { status: 404 });
      const b = ["POST", "PUT", "DELETE"].includes(m) ? await req.json().catch(() => ({})) : {};
      const q = Object.fromEntries(url.searchParams);
      const r = m + " " + p;

      if (r === "GET /api/ads") return json({ ok: true, ads: await ghReadJson(env, "data/ads.json", []) });

      if (r === "POST /api/register/user") return json(await regUser(env, b));
      if (r === "POST /api/register/company") return json(await regCompany(env, b));
      if (r === "POST /api/login") return json(await login(env, b));
      if (r === "POST /api/reset/request") return json(await resetRequest(env, b));
      if (r === "POST /api/reset/verify") return json(await resetVerify(env, b));
      if (r === "POST /api/logout") { const s = await getSession(req, env); if (s) await env.AUTH_KV.delete("s:" + s.token); return json({ ok: true }); }

      const s = await getSession(req, env);

      if (r === "GET /api/me") {
        if (!s) throw new HttpError(401, "يجب تسجيل الدخول");
        if (s.role === "company") return json({ ok: true, role: "company", company: await ghReadJson(env, "companies/" + s.id + "/info.json", null) });
        const rec = JSON.parse(await env.AUTH_KV.get("u:" + s.email) || "null");
        if (!rec) throw new HttpError(401, "الحساب غير موجود");
        return json({ ok: true, role: "user", user: await findUser(env, rec.city, s.id) });
      }
      if (r === "PUT /api/user") return json(await updUser(env, need(s, "user"), b));
      if (r === "DELETE /api/user") return json(await delUser(env, need(s, "user")));

      if (r === "GET /api/search") return json(await search(env, ctx, need(s, "company"), q));
      if (r === "POST /api/company/view") return json(await viewUser(env, need(s, "company"), b));
      if (r === "GET /api/company/log") return json({ ok: true, log: (await ghReadJson(env, "companies/" + need(s, "company").id + "/log.json", [])).reverse() });

      if (r === "POST /api/ads") return json(await addAd(env, need(s, "company"), b));
      if (r === "DELETE /api/ads") {
        need(s, "company");
        await ghUpdate(env, "data/ads.json", a => (a || []).filter(x => !(x.id === b.id && x.slug === s.id)), "delete ad " + b.id);
        return json({ ok: true });
      }

      if (r === "POST /api/workflow/run") {
        need(s, "company");
        if (!env.WORKFLOW_FILE) throw new HttpError(400, "WORKFLOW_FILE غير مهيأ");
        const w = await fetch(ghUrl(env, "actions/workflows/" + encodeURIComponent(env.WORKFLOW_FILE) + "/dispatches"), {
          method: "POST",
          headers: { Authorization: "Bearer " + env.GITHUB_TOKEN, Accept: "application/vnd.github+json", "User-Agent": "searchjobma", "Content-Type": "application/json" },
          body: JSON.stringify({ ref: br(env) })
        });
        if (w.status !== 204) throw new HttpError(502, "فشل تشغيل Workflow (" + w.status + ")");
        ctx.waitUntil(addLog(env, s.id, { type: "workflow", file: env.WORKFLOW_FILE }).catch(() => {}));
        return json({ ok: true });
      }

      return json({ ok: false, error: "Not found" }, 404);
    } catch (e) {
      return json({ ok: false, error: e.message || String(e) }, e.status || 500);
    }
  }
};

// ───────────── Frontend (SPA) ─────────────
const page = () => TPL.replace("__CITIES__", JSON.stringify(CITIES)).replace("__JOBS__", JSON.stringify(JOBS)).replace("__FIELDS__", JSON.stringify(FIELDS));

const TPL = String.raw`<!DOCTYPE html>
<html lang="ar" dir="rtl"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SearchJobMA — خدمة</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<style>
:root{--bg:#0b0e14;--bg2:#131a22;--card:#1a232e;--bd:#2a3645;--t:#e8edf5;--t2:#8899b0;--b:#4f8cff;--p:#8b6bff;--g:#2ecc71;--r:#e74c3c}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,'Segoe UI',Tahoma,sans-serif;background:var(--bg);color:var(--t);font-size:14px;line-height:1.5}
header{display:flex;align-items:center;justify-content:space-between;padding:12px 20px;background:var(--bg2);border-bottom:1px solid var(--bd);position:sticky;top:0;z-index:1000;flex-wrap:wrap;gap:8px}
.brand{font-weight:800;font-size:18px;background:linear-gradient(135deg,var(--b),var(--p));-webkit-background-clip:text;background-clip:text;color:transparent;text-decoration:none}
nav{display:flex;gap:6px;flex-wrap:wrap}
a.btn,button.btn,nav a{display:inline-flex;align-items:center;gap:6px;padding:8px 14px;border-radius:8px;border:1px solid var(--bd);background:var(--card);color:var(--t);cursor:pointer;font:inherit;font-weight:600;text-decoration:none}
.btn:hover,nav a:hover{border-color:var(--b);color:var(--b)}
.btn.pri{background:var(--b);border-color:var(--b);color:#fff}.btn.red{color:var(--r);border-color:rgba(231,76,60,.4)}.btn.wa{background:#25d366;border-color:#25d366;color:#fff}
.wrap{max-width:1100px;margin:0 auto;padding:20px}
h2{margin-bottom:14px}h3{margin-bottom:6px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:14px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:16px;display:flex;flex-direction:column;gap:8px}
.mut{color:var(--t2);font-size:12px}
.form{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:18px}
.form .full{grid-column:1/-1}
label{display:flex;flex-direction:column;gap:5px;color:var(--t2);font-size:12px;font-weight:600}
input,select,textarea{background:var(--bg);border:1px solid var(--bd);border-radius:8px;padding:9px 11px;color:var(--t);font:inherit;width:100%}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--b)}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;margin-bottom:12px}.row>*{flex:1;min-width:110px}.row .btn{flex:none}
.between{justify-content:space-between;align-items:center}.between>*{flex:none}
.map{height:480px;border-radius:12px;border:1px solid var(--bd);direction:ltr}.map.sm{height:280px}
.prev{width:90px;height:90px;border-radius:50%;object-fit:cover;background:var(--bg);border:2px solid var(--bd)}
.tabs{display:flex;gap:6px;margin-bottom:12px}.tabs button{padding:8px 16px;border-radius:8px;border:1px solid var(--bd);background:var(--card);color:var(--t2);cursor:pointer;font:inherit;font-weight:600}.tabs button.on{background:var(--b);border-color:var(--b);color:#fff}
.pin{width:44px;height:44px;border-radius:50%;border:3px solid var(--b);background:var(--card);overflow:hidden;display:flex;align-items:center;justify-content:center;font-size:20px;box-shadow:0 2px 8px rgba(0,0,0,.5)}.pin img{width:100%;height:100%;object-fit:cover}
#side{position:fixed;top:0;bottom:0;left:0;width:340px;max-width:92vw;background:var(--bg2);border-right:1px solid var(--bd);z-index:2000;padding:20px;overflow-y:auto;transform:translateX(-105%);transition:transform .25s;display:flex;flex-direction:column;gap:10px}
#side.open{transform:none}#side .big{width:140px;height:140px;border-radius:50%;object-fit:cover;align-self:center;border:3px solid var(--b);background:var(--bg)}
#side .x{align-self:flex-start}
table{width:100%;border-collapse:collapse}th,td{padding:8px 10px;border-bottom:1px solid var(--bd);text-align:right}th{color:var(--t2);font-size:12px}
#toast{position:fixed;bottom:20px;left:50%;transform:translateX(-50%) translateY(80px);background:var(--g);color:#fff;padding:10px 20px;border-radius:10px;font-weight:600;transition:transform .25s;z-index:3000}#toast.show{transform:translateX(-50%)}#toast.err{background:var(--r)}
.hide{display:none}
</style></head><body>
<header><a class="brand" href="#/home">💼 SearchJobMA</a><nav id="nav"></nav></header>
<main id="app"></main>
<aside id="side"></aside>
<div id="toast"></div>
<script>
var CITIES=__CITIES__,JOBS=__JOBS__,FIELDS=__FIELDS__;
var S={token:localStorage.getItem('t'),role:localStorage.getItem('r'),id:localStorage.getItem('i')};
var MAP=null,MK=null,PICK=null,PH=null,LAYER=null,RES=[],ADS=[];
function $(i){return document.getElementById(i)}
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
function toast(m,err){var t=$('toast');t.textContent=m;t.className='show'+(err?' err':'');clearTimeout(toast.h);toast.h=setTimeout(function(){t.className=''},3500)}
function api(path,method,body){return fetch(path,{method:method||'GET',headers:{'Content-Type':'application/json','Authorization':'Bearer '+(S.token||'')},body:body?JSON.stringify(body):undefined}).then(function(r){return r.json().then(function(d){if(!d.ok)throw new Error(d.error||'خطأ');return d})})}
function opts(l,sel,ph){return (ph?'<option value="">'+ph+'</option>':'')+l.map(function(x){return '<option value="'+esc(x)+'"'+(x===sel?' selected':'')+'>'+esc(x)+'</option>'}).join('')}
function optsKV(l,sel,ph){return (ph?'<option value="">'+ph+'</option>':'')+l.map(function(x){return '<option value="'+x[0]+'"'+(x[0]===sel?' selected':'')+'>'+x[1]+'</option>'}).join('')}
function cityNames(){return CITIES.map(function(c){return c[0]})}
function field(label,inner,full){return '<label'+(full?' class="full"':'')+'>'+label+inner+'</label>'}
function val(id){var e=$(id);return e?e.value.trim():''}
function saveSession(d){S={token:d.token,role:d.role,id:d.id};localStorage.setItem('t',d.token);localStorage.setItem('r',d.role);localStorage.setItem('i',d.id)}
function clearSession(){S={token:null,role:null,id:null};localStorage.clear()}
function logout(){api('/api/logout','POST').catch(function(){}).then(function(){clearSession();location.hash='#/home';route()})}
function killMap(){if(MAP){MAP.remove();MAP=null}MK=null;PICK=null;PH=null;LAYER=null;$('side').className=''}
function tiles(m){L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png',{maxZoom:19,attribution:'&copy; OpenStreetMap'}).addTo(m)}
function cityXY(n){var c=CITIES.filter(function(x){return x[0]===n})[0];return c?[c[1],c[2]]:[31.79,-7.09]}

function nav(){var h='<a href="#/home">🏠 الرئيسية</a>';
 if(S.role==='user')h+='<a href="#/profile">👤 حسابي</a><a href="#" data-act="logout">خروج</a>';
 else if(S.role==='company')h+='<a href="#/dashboard">🏢 لوحة الشركة</a><a href="#" data-act="logout">خروج</a>';
 else h+='<a href="#/login">دخول</a><a href="#/register">تسجيل</a>';
 $('nav').innerHTML=h}

function route(){var h=(location.hash||'#/home').slice(2).split('?')[0];killMap();nav();
 if((h==='profile'&&S.role!=='user')||(h==='dashboard'&&S.role!=='company')){location.hash='#/login';return}
 var f={home:vHome,login:vLogin,register:vRegister,reset:vReset,profile:vProfile,dashboard:vDash}[h]||vHome;f()}
window.onhashchange=route;

/* ---------- Home ---------- */
function vHome(){
 $('app').innerHTML='<div class="wrap"><h2>📢 إعلانات الشركات</h2><div class="row"><select id="hc" data-chg="ads">'+opts(cityNames(),'','كل المدن')+'</select></div><div id="ads" class="grid"></div></div>';
 api('/api/ads').then(function(d){ADS=d.ads;drawAds()}).catch(function(e){toast(e.message,1)})}
function drawAds(){var c=$('hc').value;var l=ADS.filter(function(a){return !c||!a.city||a.city===c});
 $('ads').innerHTML=l.length?l.map(function(a){return '<div class="card"><h3>'+esc(a.title)+'</h3><p>'+esc(a.desc)+'</p><div class="mut">🏢 '+esc(a.company)+' · '+esc(a.field)+(a.city?' · 📍 '+esc(a.city):'')+'</div><a class="btn" href="tel:+'+esc(a.phone)+'">📞 +'+esc(a.phone)+'</a></div>'}).join(''):'<p class="mut">لا توجد إعلانات بعد</p>'}

/* ---------- Login / Reset ---------- */
function vLogin(){$('app').innerHTML='<div class="wrap" style="max-width:460px"><h2>🔐 تسجيل الدخول</h2><div class="form">'+
 field('نوع الحساب','<select id="l_role">'+optsKV([['user','باحث عن عمل'],['company','شركة / مشغّل']],'user')+'</select>',1)+
 field('Gmail','<input id="l_email" type="email">',1)+field('كلمة السر','<input id="l_pw" type="password">',1)+
 '<button class="btn pri full" data-act="login">دخول</button><a class="mut full" href="#/reset">نسيت كلمة السر؟</a><a class="mut full" href="#/register">ليس لدي حساب</a></div></div>'}
function doLogin(){api('/api/login','POST',{role:val('l_role'),email:val('l_email'),password:$('l_pw').value}).then(function(d){saveSession(d);location.hash=d.role==='company'?'#/dashboard':'#/profile'}).catch(function(e){toast(e.message,1)})}

function vReset(){$('app').innerHTML='<div class="wrap" style="max-width:460px"><h2>🔑 نسيت كلمة السر</h2><div class="form" id="rf">'+
 field('نوع الحساب','<select id="r_role">'+optsKV([['user','باحث عن عمل'],['company','شركة / مشغّل']],'user')+'</select>',1)+
 field('Gmail','<input id="r_email" type="email">',1)+'<button class="btn pri full" data-act="resetReq">إرسال الرمز</button>'+
 '<div id="r2" class="hide full" style="display:grid;gap:12px">'+field('الرمز المرسل إلى بريدك','<input id="r_code">',1)+field('كلمة السر الجديدة','<input id="r_pw" type="password">',1)+'<button class="btn pri" data-act="resetVer">تغيير كلمة السر</button></div></div></div>'}

/* ---------- Register ---------- */
function vRegister(){$('app').innerHTML='<div class="wrap"><h2>📝 إنشاء حساب</h2><div class="tabs"><button class="on" data-reg="user">باحث عن عمل</button><button data-reg="company">شركة / مشغّل</button></div><div id="rbody"></div></div>';regTab('user')}
function regTab(k){killMap();var bs=document.querySelectorAll('[data-reg]');for(var i=0;i<bs.length;i++)bs[i].className=bs[i].dataset.reg===k?'on':'';
 if(k==='user'){$('rbody').innerHTML=userForm(null,true)+'<p><button class="btn pri" data-act="regUser">تسجيل</button></p>';initPicker(null)}
 else $('rbody').innerHTML='<div class="form">'+field('اسم الشركة / العمل','<input id="c_name">')+field('مجال العمل','<select id="c_field">'+opts(FIELDS,'','اختر')+'</select>')+field('مكان الشركة (المدينة)','<select id="c_place">'+opts(cityNames(),'','اختر')+'</select>')+field('رقم الشركة','<input id="c_phone" type="tel">')+field('Gmail','<input id="c_email" type="email">')+field('كلمة السر','<input id="c_pw" type="password">')+'</div><p><button class="btn pri" data-act="regCompany">تسجيل الشركة</button></p>'}

function userForm(u,reg){u=u||{};return '<div class="form">'+field('الاسم الكامل','<input id="f_name" value="'+esc(u.name)+'">')+
 (reg?field('Gmail','<input id="f_email" type="email">')+field('كلمة السر','<input id="f_pw" type="password">'):field('كلمة سر جديدة (اختياري)','<input id="f_pw" type="password">'))+
 field('السن','<input id="f_age" type="number" min="16" max="80" value="'+esc(u.age)+'">')+
 field('الجنس','<select id="f_gender">'+optsKV([['homme','رجل'],['femme','امرأة']],u.gender,'اختر')+'</select>')+
 field('رقم الواتساب','<input id="f_wa" type="tel" value="'+esc(u.whatsapp?'0'+u.whatsapp.slice(3):'')+'">')+
 field('رقم الهاتف','<input id="f_ph" type="tel" value="'+esc(u.phone?'0'+u.phone.slice(3):'')+'">')+
 field('المدينة','<select id="f_city" data-chg="city">'+opts(cityNames(),u.city,'اختر')+'</select>')+
 field('المهنة','<select id="f_job">'+opts(JOBS,u.job,'اختر')+'</select>')+
 field('الصورة الشخصية','<input id="f_photo" type="file" accept="image/*" data-chg="photo"><img id="f_prev" class="prev" src="'+(u.pv?'/photo/'+u.id+'.jpg?v='+u.pv:'')+'">',1)+
 '<div class="full"><div class="mut" style="margin-bottom:6px">📍 اضغط على الخريطة لتحديد مكانك</div><div id="pmap" class="map sm"></div><p style="margin-top:8px"><button type="button" class="btn" data-act="geo">📍 موقعي الحالي</button></p></div></div>'}
function initPicker(u){var c=u&&u.lat?[u.lat,u.lng]:[31.79,-7.09];MAP=L.map('pmap').setView(c,u&&u.lat?13:5);tiles(MAP);
 if(u&&u.lat)setPick(u.lat,u.lng,false);MAP.on('click',function(e){setPick(e.latlng.lat,e.latlng.lng,false)})}
function setPick(lat,lng,zoom){PICK={lat:lat,lng:lng};if(MK)MK.setLatLng([lat,lng]);else MK=L.marker([lat,lng]).addTo(MAP);if(zoom)MAP.setView([lat,lng],14)}
function geo(){if(!navigator.geolocation)return toast('المتصفح لا يدعم تحديد الموقع',1);navigator.geolocation.getCurrentPosition(function(p){setPick(p.coords.latitude,p.coords.longitude,true)},function(){toast('تعذر تحديد الموقع',1)})}
function pickPhoto(inp){var f=inp.files[0];if(!f)return;var fr=new FileReader();fr.onload=function(){var im=new Image();im.onload=function(){var k=Math.min(1,320/Math.max(im.width,im.height));var c=document.createElement('canvas');c.width=Math.round(im.width*k);c.height=Math.round(im.height*k);c.getContext('2d').drawImage(im,0,0,c.width,c.height);PH=c.toDataURL('image/jpeg',0.8);$('f_prev').src=PH};im.src=fr.result};fr.readAsDataURL(f)}
function collectUser(){return {name:val('f_name'),age:val('f_age'),gender:val('f_gender'),whatsapp:val('f_wa'),phone:val('f_ph'),city:val('f_city'),job:val('f_job'),lat:PICK?PICK.lat:null,lng:PICK?PICK.lng:null,photo:PH||undefined}}

/* ---------- Profile ---------- */
function vProfile(){$('app').innerHTML='<div class="wrap"><h2>👤 بياناتي</h2><div id="pb">...</div></div>';
 api('/api/me').then(function(d){$('pb').innerHTML=userForm(d.user,false)+'<p style="display:flex;gap:8px;margin-top:12px"><button class="btn pri" data-act="saveUser">💾 حفظ التعديلات</button><button class="btn red" data-act="delUser">🗑️ حذف حسابي</button></p>';initPicker(d.user)}).catch(function(e){toast(e.message,1);if(/دخول/.test(e.message)){clearSession();location.hash='#/login'}})}

/* ---------- Company dashboard ---------- */
function vDash(){$('app').innerHTML='<div class="wrap"><div class="row between"><h2>🏢 لوحة الشركة</h2><button class="btn pri" data-act="wf">▶️ تشغيل Workflow</button></div>'+
 '<div class="tabs"><button class="on" data-tab="map">🗺️ البحث</button><button data-tab="ads">📢 إعلاناتي</button><button data-tab="log">📜 السجل</button></div>'+
 '<div id="p_map"><div class="row">'+field('المدينة','<select id="s_city">'+opts(cityNames(),'','كل المدن')+'</select>')+
 field('الجنس','<select id="s_gender">'+optsKV([['homme','رجال'],['femme','نساء']],'','الكل')+'</select>')+
 field('السن من','<input id="s_minAge" type="number" min="16" max="80">')+field('إلى','<input id="s_maxAge" type="number" min="16" max="80">')+
 field('المهنة','<select id="s_job">'+opts(JOBS,'','كل المهن')+'</select>')+'<button class="btn pri" data-act="search">🔍 بحث</button></div>'+
 '<div id="dmap" class="map"></div><h3 style="margin-top:14px" id="rc"></h3><div id="rl" class="grid"></div></div>'+
 '<div id="p_ads" class="hide"></div><div id="p_log" class="hide"></div></div>';
 MAP=L.map('dmap').setView([31.79,-7.09],5);tiles(MAP);LAYER=L.featureGroup().addTo(MAP);doSearch()}
function pin(u){return L.divIcon({className:'',html:'<div class="pin">'+(u.pv?'<img src="/photo/'+u.id+'.jpg?v='+u.pv+'">':'<span>👤</span>')+'</div>',iconSize:[44,44],iconAnchor:[22,22]})}
function doSearch(){var q=['city','gender','minAge','maxAge','job'].map(function(k){return k+'='+encodeURIComponent(val('s_'+k))}).join('&');
 api('/api/search?'+q).then(function(d){RES=d.users;LAYER.clearLayers();
  RES.forEach(function(u){L.marker([u.lat,u.lng],{icon:pin(u)}).on('click',function(){openUser(u.id)}).addTo(LAYER)});
  var c=val('s_city');if(RES.length)MAP.fitBounds(LAYER.getBounds().pad(0.2),{maxZoom:14});else if(c)MAP.setView(cityXY(c),12);
  $('rc').textContent='النتائج: '+RES.length;
  $('rl').innerHTML=RES.map(function(u){return '<div class="card" style="cursor:pointer" data-open="'+u.id+'"><div style="display:flex;gap:10px;align-items:center">'+(u.pv?'<img class="prev" style="width:50px;height:50px" src="/photo/'+u.id+'.jpg?v='+u.pv+'">':'<span style="font-size:28px">👤</span>')+'<div><b>'+esc(u.name)+'</b><div class="mut">'+esc(u.job)+' · '+u.age+' سنة · '+esc(u.city)+'</div></div></div></div>'}).join('')}).catch(function(e){toast(e.message,1)})}
function openUser(id){var u=RES.filter(function(x){return x.id===id})[0];if(!u)return;var s=$('side');s.className='open';s.innerHTML='<p class="mut">...</p>';
 api('/api/company/view','POST',{id:u.id,city:u.city}).then(function(d){var x=d.user;
  s.innerHTML='<button class="btn x" data-close>✕</button>'+(x.pv?'<img class="big" src="/photo/'+x.id+'.jpg?v='+x.pv+'">':'')+'<h3>'+esc(x.name)+'</h3><div>'+esc(x.job)+'</div><div class="mut">'+x.age+' سنة · '+(x.gender==='femme'?'امرأة':'رجل')+' · 📍 '+esc(x.city)+'</div>'+
  '<a class="btn wa" target="_blank" href="https://wa.me/'+esc(x.whatsapp)+'">💬 واتساب +'+esc(x.whatsapp)+'</a><a class="btn" href="tel:+'+esc(x.phone)+'">📞 +'+esc(x.phone)+'</a><a class="btn" href="mailto:'+esc(x.email)+'">✉️ '+esc(x.email)+'</a><p class="mut">تم تسجيل هذا الاطلاع في سجل شركتك.</p>'}).catch(function(e){s.className='';toast(e.message,1)})}
function dashTab(k){['map','ads','log'].forEach(function(n){$('p_'+n).className=n===k?'':'hide'});var bs=document.querySelectorAll('[data-tab]');for(var i=0;i<bs.length;i++)bs[i].className=bs[i].dataset.tab===k?'on':'';
 if(k==='map'&&MAP)setTimeout(function(){MAP.invalidateSize()},50);if(k==='ads')loadMyAds();if(k==='log')loadLog()}
function loadMyAds(){$('p_ads').innerHTML='<div class="form">'+field('عنوان الإعلان','<input id="a_title">',1)+field('الوصف','<textarea id="a_desc" rows="3"></textarea>',1)+field('المدينة (اختياري)','<select id="a_city">'+opts(cityNames(),'','كل المدن')+'</select>')+'<button class="btn pri" data-act="addAd">نشر الإعلان</button></div><div id="myads" class="grid" style="margin-top:14px"></div>';
 api('/api/ads').then(function(d){var l=d.ads.filter(function(a){return a.slug===S.id});$('myads').innerHTML=l.map(function(a){return '<div class="card"><h3>'+esc(a.title)+'</h3><p>'+esc(a.desc)+'</p><button class="btn red" data-delad="'+a.id+'">حذف</button></div>'}).join('')||'<p class="mut">لا توجد إعلانات</p>'})}
function loadLog(){$('p_log').innerHTML='...';api('/api/company/log').then(function(d){$('p_log').innerHTML='<table><tr><th>الوقت</th><th>النوع</th><th>التفاصيل</th></tr>'+d.log.map(function(e){var t=e.type==='search'?'🔍 بحث':e.type==='view'?'👁️ اطلاع':'▶️ Workflow';var det=e.type==='search'?'نتائج: '+e.count+' ['+[e.q.city,e.q.gender,e.q.job,e.q.minAge,e.q.maxAge].filter(Boolean).join(' / ')+']':e.type==='view'?esc(e.name)+' — '+esc(e.city):esc(e.file);return '<tr><td>'+new Date(e.t).toLocaleString('fr-FR')+'</td><td>'+t+'</td><td>'+det+'</td></tr>'}).join('')+'</table>'}).catch(function(e){toast(e.message,1)})}

/* ---------- Events ---------- */
document.addEventListener('click',function(e){
 var t=e.target.closest('[data-act],[data-reg],[data-tab],[data-open],[data-close],[data-delad]');if(!t)return;
 if(t.dataset.reg){return regTab(t.dataset.reg)}
 if(t.dataset.tab){return dashTab(t.dataset.tab)}
 if(t.dataset.open){return openUser(t.dataset.open)}
 if(t.hasAttribute('data-close')){$('side').className='';return}
 if(t.dataset.delad){return api('/api/ads','DELETE',{id:t.dataset.delad}).then(loadMyAds).catch(function(x){toast(x.message,1)})}
 var a=t.dataset.act;if(a==='logout'){e.preventDefault();return logout()}
 if(a==='login')return doLogin();
 if(a==='geo')return geo();
 if(a==='search')return doSearch();
 if(a==='resetReq')return api('/api/reset/request','POST',{role:val('r_role'),email:val('r_email')}).then(function(){$('r2').className='full';toast('إذا كان البريد مسجلا سيصلك رمز')}).catch(function(x){toast(x.message,1)});
 if(a==='resetVer')return api('/api/reset/verify','POST',{role:val('r_role'),email:val('r_email'),code:val('r_code'),newPassword:$('r_pw').value}).then(function(){toast('تم تغيير كلمة السر');location.hash='#/login'}).catch(function(x){toast(x.message,1)});
 if(a==='regUser'){var b=collectUser();b.email=val('f_email');b.password=$('f_pw').value;return api('/api/register/user','POST',b).then(function(d){saveSession(d);toast('تم التسجيل');location.hash='#/profile'}).catch(function(x){toast(x.message,1)})}
 if(a==='regCompany')return api('/api/register/company','POST',{name:val('c_name'),field:val('c_field'),place:val('c_place'),phone:val('c_phone'),email:val('c_email'),password:$('c_pw').value}).then(function(d){saveSession(d);toast('تم التسجيل');location.hash='#/dashboard'}).catch(function(x){toast(x.message,1)});
 if(a==='saveUser'){var u=collectUser();if($('f_pw').value)u.newPassword=$('f_pw').value;return api('/api/user','PUT',u).then(function(){PH=null;toast('تم الحفظ')}).catch(function(x){toast(x.message,1)})}
 if(a==='delUser'){if(!confirm('هل أنت متأكد من حذف حسابك نهائيا؟'))return;return api('/api/user','DELETE').then(function(){clearSession();toast('تم حذف الحساب');location.hash='#/home';route()}).catch(function(x){toast(x.message,1)})}
 if(a==='wf')return api('/api/workflow/run','POST').then(function(){toast('تم تشغيل Workflow')}).catch(function(x){toast(x.message,1)});
 if(a==='addAd')return api('/api/ads','POST',{title:val('a_title'),desc:val('a_desc'),city:val('a_city')}).then(function(){toast('تم نشر الإعلان');loadMyAds()}).catch(function(x){toast(x.message,1)});
});
document.addEventListener('change',function(e){var k=e.target.dataset&&e.target.dataset.chg;if(!k)return;
 if(k==='ads')drawAds();
 if(k==='photo')pickPhoto(e.target);
 if(k==='city'&&MAP&&e.target.value){MAP.setView(cityXY(e.target.value),12)}});
route();
</script></body></html>`;
