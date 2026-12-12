// SearchJobMA — Cloudflare Worker (API + SPA) — تصميم SocialPulse
// تخزين: KV (جلسات + hash) + GitHub (بيانات عامة)

// ───────────── Listes ─────────────
const CITIES = [["Casablanca",33.5731,-7.5898],["Rabat",34.0209,-6.8416],["Salé",34.0531,-6.7985],["Témara",33.9280,-6.9060],["Fès",34.0331,-5.0003],["Marrakech",31.6295,-7.9811],["Tanger",35.7595,-5.8340],["Agadir",30.4278,-9.5981],["Meknès",33.8935,-5.5473],["Oujda",34.6867,-1.9114],["Kénitra",34.2610,-6.5802],["Tétouan",35.5785,-5.3684],["Safi",32.2994,-9.2372],["Mohammedia",33.6861,-7.3829],["El Jadida",33.2316,-8.5007],["Béni Mellal",32.3373,-6.3498],["Nador",35.1740,-2.9287],["Taza",34.2100,-4.0100],["Settat",33.0010,-7.6166],["Berrechid",33.2655,-7.5870],["Khouribga",32.8811,-6.9063],["Larache",35.1932,-6.1561],["Khémisset",33.8240,-6.0663],["Guelmim",28.9870,-10.0574],["Berkane",34.9200,-2.3200],["Errachidia",31.9314,-4.4244],["Ouarzazate",30.9335,-6.9370],["Laâyoune",27.1253,-13.1625],["Dakhla",23.6848,-15.9580],["Al Hoceïma",35.2517,-3.9372],["Essaouira",31.5085,-9.7595],["Sefrou",33.8300,-4.8300]];
const JOBS = ["عامل دواجن","مربي مواشي","عامل فلاحي","سائق جرار","بناء","جباص (بلاطري)","صباغ","كهربائي","سباك","نجار","لحام","مبلط (زلايجي)","سائق","موزع / ليفريزون","مسؤول مخزن","بائع","كاشير","نادل","طباخ","حارس أمن","عاملة نظافة","ميكانيكي","حلاق","خياط","محاسب","سكرتير(ة)","تقني","عامل يومي","أخرى"];
const FIELDS = ["دواجن","مزارع وفلاحة","بناء","صناعة","تجارة","مطاعم وفنادق","نقل ولوجستيك","خدمات","أخرى"];

// ───────────── Utils ─────────────
class HttpError extends Error { constructor(status,msg){ super(msg); this.status=status; } }
const json = (d,s=200) => new Response(JSON.stringify(d), { status:s, headers:{"Content-Type":"application/json; charset=utf-8"} });
const bad = m => { throw new HttpError(400,m); };
const emailOk = e => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const br = env => env.GITHUB_BRANCH || "main";
const slug = s => String(s).normalize("NFD").replace(/[\u0300-\u036f]/g,"").toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-+|-+$/g,"");
function normPhone(v){
  let d = String(v||"").replace(/\D/g,"");
  if (d.startsWith("00")) d = d.slice(2);
  if (d.startsWith("0")) d = "212" + d.slice(1);
  if (d.length<9 || d.length>15) bad("رقم الهاتف غير صالح");
  return d;
}

// ───────────── Crypto ─────────────
const toHex = u => Array.from(u).map(b=>b.toString(16).padStart(2,"0")).join("");
const fromHex = h => Uint8Array.from(h.match(/../g), x=>parseInt(x,16));
async function hashPw(pw, saltHex){
  const salt = saltHex ? fromHex(saltHex) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt,iterations:100000}, key, 256);
  return { salt: toHex(salt), hash: toHex(new Uint8Array(bits)) };
}
async function checkPw(pw, rec){
  const { hash } = await hashPw(String(pw||""), rec.salt);
  let diff = hash.length ^ rec.hash.length;
  for (let i=0;i<hash.length;i++) diff |= hash.charCodeAt(i) ^ (rec.hash.charCodeAt(i)||0);
  return diff === 0;
}

// ───────────── GitHub ─────────────
const b64e = s => { let r=""; new TextEncoder().encode(s).forEach(x=>r+=String.fromCharCode(x)); return btoa(r); };
const b64d = b => new TextDecoder().decode(Uint8Array.from(atob(b.replace(/\n/g,"")), c=>c.charCodeAt(0)));
const ghUrl = (env, path) => "https://api.github.com/repos/"+env.GITHUB_OWNER+"/"+env.GITHUB_REPO+"/"+path;
function gh(env, path, o={}){
  if (!env.GITHUB_TOKEN) throw new HttpError(500,"GITHUB_TOKEN غير مهيأ");
  return fetch(ghUrl(env,"contents/"+path.split("/").map(encodeURIComponent).join("/"))+(o.q||""), {
    method:o.method||"GET",
    headers:{ Authorization:"Bearer "+env.GITHUB_TOKEN, Accept:o.accept||"application/vnd.github+json", "User-Agent":"searchjobma", "Content-Type":"application/json" },
    body:o.body
  });
}
async function ghRead(env, path){
  const r = await gh(env, path, { q:"?ref="+br(env) });
  if (r.status===404) return { data:null, sha:null };
  if (!r.ok) throw new HttpError(502,"GitHub "+r.status);
  const j = await r.json();
  return { data:b64d(j.content), sha:j.sha };
}
async function ghReadJson(env, path, def){ const {data}=await ghRead(env,path); return data?JSON.parse(data):def; }
async function ghUpdate(env, path, fn, msg){
  for (let i=0;i<4;i++){
    const { data, sha } = await ghRead(env, path);
    const next = fn(data?JSON.parse(data):null);
    const body = { message:msg, content:b64e(JSON.stringify(next,null,1)), branch:br(env) };
    if (sha) body.sha = sha;
    const r = await gh(env, path, { method:"PUT", body:JSON.stringify(body) });
    if (r.ok) return next;
    if (r.status!==409 && r.status!==422) throw new HttpError(502,"GitHub write "+r.status);
    await new Promise(x=>setTimeout(x, 300*(i+1)));
  }
  throw new HttpError(409,"تعارض في الكتابة، أعد المحاولة");
}
async function ghSha(env, path){
  const r = await gh(env, path, { q:"?ref="+br(env) });
  return r.ok ? (await r.json()).sha : null;
}
async function ghDelete(env, path, msg){
  const sha = await ghSha(env, path);
  if (!sha) return;
  await gh(env, path, { method:"DELETE", body:JSON.stringify({message:msg,sha,branch:br(env)}) });
}
async function savePhoto(env, id, dataUrl){
  const m = /^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/.exec(dataUrl||"");
  if (!m || m[1].length>400000) bad("الصورة غير صالحة (JPEG أقل من 300KB)");
  const path = "images/users/"+id+".jpg";
  const sha = await ghSha(env, path);
  const body = { message:"photo "+id, content:m[1], branch:br(env) };
  if (sha) body.sha = sha;
  const w = await gh(env, path, { method:"PUT", body:JSON.stringify(body) });
  if (!w.ok) throw new HttpError(502,"فشل رفع الصورة");
}
const addLog = (env, cs, e) => ghUpdate(env, "companies/"+cs+"/log.json", a => { a=a||[]; a.push({t:new Date().toISOString(),...e}); return a.slice(-500); }, "log "+cs);

// ───────────── Sessions ─────────────
async function newSession(env, p){
  const t = crypto.randomUUID()+crypto.randomUUID();
  await env.AUTH_KV.put("s:"+t, JSON.stringify(p), { expirationTtl:604800 });
  return t;
}
async function getSession(req, env){
  const t = (req.headers.get("Authorization")||"").replace("Bearer ","");
  if (!t) return null;
  const v = await env.AUTH_KV.get("s:"+t);
  return v ? { ...JSON.parse(v), token:t } : null;
}
function need(s, role){ if(!s || s.role!==role) throw new HttpError(401,"يجب تسجيل الدخول"); return s; }
const kvKey = (role,email) => (role==="company"?"c:":"u:")+email;

// ───────────── Users (باحث عن عمل) ─────────────
function cleanUser(b){
  const name = String(b.name||"").trim();
  if (name.length<2 || name.length>60) bad("الاسم غير صالح");
  const age = parseInt(b.age);
  if (!(age>=16 && age<=80)) bad("السن بين 16 و 80");
  if (!["homme","femme"].includes(b.gender)) bad("اختر الجنس");
  const city = CITIES.find(c=>c[0]===b.city);
  if (!city) bad("المدينة غير صالحة");
  if (!JOBS.includes(b.job)) bad("المهنة غير صالحة");
  const whatsapp = normPhone(b.whatsapp), phone = normPhone(b.phone);
  const lat = Number(b.lat), lng = Number(b.lng);
  if (!(lat>20 && lat<37 && lng>-18 && lng<0)) bad("حدد موقعك على الخريطة");
  return { name, age, gender:b.gender, city:city[0], job:b.job, whatsapp, phone, lat, lng };
}
async function regUser(env, b){
  const email = String(b.email||"").trim().toLowerCase();
  if (!emailOk(email)) bad("البريد غير صالح");
  if (String(b.password||"").length<6) bad("كلمة السر 6 أحرف على الأقل");
  if (await env.AUTH_KV.get("u:"+email)) throw new HttpError(409,"مسجل مسبقا");
  const u = cleanUser(b);
  u.id = crypto.randomUUID().slice(0,8);
  u.email = email;
  u.createdAt = new Date().toISOString();
  if (b.photo){ await savePhoto(env,u.id,b.photo); u.pv = Date.now(); }
  const cs = slug(u.city);
  await ghUpdate(env, "data/"+cs+"/users.json", a => { a=a||[]; a.push(u); return a; }, "add user "+u.id);
  const { salt, hash } = await hashPw(b.password);
  await env.AUTH_KV.put("u:"+email, JSON.stringify({id:u.id, city:cs, salt, hash}));
  const token = await newSession(env, { role:"user", email, id:u.id });
  return { ok:true, token, role:"user", id:u.id };
}
async function findUser(env, cs, id){
  const arr = await ghReadJson(env, "data/"+cs+"/users.json", []);
  return arr.find(x=>x.id===id) || null;
}
async function updUser(env, s, b){
  const rec = JSON.parse(await env.AUTH_KV.get("u:"+s.email));
  const old = await findUser(env, rec.city, s.id);
  if (!old) throw new HttpError(404,"غير موجود");
  const nu = { ...old, ...cleanUser({ ...old, ...b }) };
  if (b.photo){ await savePhoto(env, old.id, b.photo); nu.pv = Date.now(); }
  const ncs = slug(nu.city);
  if (ncs===rec.city){
    await ghUpdate(env, "data/"+ncs+"/users.json", a => (a||[]).map(x=>x.id===nu.id?nu:x), "update "+nu.id);
  } else {
    await ghUpdate(env, "data/"+rec.city+"/users.json", a => (a||[]).filter(x=>x.id!==nu.id), "move "+nu.id);
    await ghUpdate(env, "data/"+ncs+"/users.json", a => { a=a||[]; a.push(nu); return a; }, "move "+nu.id);
    rec.city = ncs;
  }
  if (b.newPassword){
    if (String(b.newPassword).length<6) bad("كلمة السر 6 أحرف على الأقل");
    Object.assign(rec, await hashPw(b.newPassword));
  }
  await env.AUTH_KV.put("u:"+s.email, JSON.stringify(rec));
  return { ok:true, user:nu };
}
async function delUser(env, s){
  const rec = JSON.parse(await env.AUTH_KV.get("u:"+s.email));
  const old = await findUser(env, rec.city, s.id);
  await ghUpdate(env, "data/"+rec.city+"/users.json", a => (a||[]).filter(x=>x.id!==s.id), "del "+s.id);
  if (old && old.pv) await ghDelete(env, "images/users/"+s.id+".jpg", "del photo "+s.id);
  await env.AUTH_KV.delete("u:"+s.email);
  await env.AUTH_KV.delete("s:"+s.token);
  return { ok:true };
}

// ───────────── Companies ─────────────
async function regCompany(env, b){
  const email = String(b.email||"").trim().toLowerCase();
  const name = String(b.name||"").trim();
  if (name.length<2 || name.length>80) bad("اسم الشركة غير صالح");
  if (!emailOk(email)) bad("البريد غير صالح");
  if (String(b.password||"").length<6) bad("كلمة السر 6 أحرف على الأقل");
  if (!FIELDS.includes(b.field)) bad("اختر مجال العمل");
  const city = CITIES.find(c=>c[0]===b.place);
  if (!city) bad("مكان الشركة غير صالح");
  const phone = normPhone(b.phone);
  if (await env.AUTH_KV.get("c:"+email)) throw new HttpError(409,"مسجل مسبقا");
  let cs = slug(name)||"company", n=1;
  while (await env.AUTH_KV.get("cs:"+cs)) cs = slug(name)+"-"+(++n);
  const info = { slug:cs, name, place:city[0], field:b.field, email, phone, lat:city[1], lng:city[2], createdAt:new Date().toISOString() };
  await ghUpdate(env, "companies/"+cs+"/info.json", () => info, "add company "+cs);
  await ghUpdate(env, "companies/"+cs+"/log.json", a => a||[], "init log "+cs);
  const { salt, hash } = await hashPw(b.password);
  await env.AUTH_KV.put("c:"+email, JSON.stringify({slug:cs, salt, hash}));
  await env.AUTH_KV.put("cs:"+cs, email);
  const token = await newSession(env, { role:"company", email, id:cs });
  return { ok:true, token, role:"company", id:cs };
}

async function search(env, ctx, s, q){
  const c = CITIES.find(x=>x[0]===q.city);
  let dirs;
  if (c) dirs = [slug(c[0])];
  else {
    const r = await gh(env, "data", { q:"?ref="+br(env) });
    dirs = r.ok ? (await r.json()).filter(i=>i.type==="dir").map(i=>i.name).slice(0,40) : [];
  }
  const lists = await Promise.all(dirs.map(d => ghReadJson(env, "data/"+d+"/users.json", []).catch(()=>[])));
  const minA = parseInt(q.minAge), maxA = parseInt(q.maxAge);
  const users = lists.flat().filter(u =>
    (!q.gender || u.gender===q.gender) && (!q.job || u.job===q.job) &&
    (isNaN(minA) || u.age>=minA) && (isNaN(maxA) || u.age<=maxA)
  ).map(u => ({ id:u.id, name:u.name, age:u.age, gender:u.gender, job:u.job, city:u.city, lat:u.lat, lng:u.lng, pv:u.pv||0 }));
  ctx.waitUntil(addLog(env, s.id, { type:"search", q:{city:q.city||"",gender:q.gender||"",minAge:q.minAge||"",maxAge:q.maxAge||"",job:q.job||""}, count:users.length }).catch(()=>{}));
  return { ok:true, users };
}
async function viewUser(env, s, b){
  const c = CITIES.find(x=>x[0]===b.city);
  if (!c) bad("المدينة غير صالحة");
  const u = await findUser(env, slug(c[0]), String(b.id||""));
  if (!u) throw new HttpError(404,"غير موجود");
  await addLog(env, s.id, { type:"view", userId:u.id, name:u.name, city:u.city });
  return { ok:true, user:u };
}

// ───────────── Ads ─────────────
async function addAd(env, s, b){
  const title = String(b.title||"").trim(), desc = String(b.desc||"").trim();
  if (title.length<3 || title.length>100) bad("عنوان غير صالح");
  if (desc.length>600) bad("وصف طويل");
  const city = b.city ? (CITIES.find(c=>c[0]===b.city)||bad("مدينة غير صالحة"))[0] : "";
  const info = await ghReadJson(env, "companies/"+s.id+"/info.json", null);
  if (!info) throw new HttpError(404,"الشركة غير موجودة");
  const ad = { id:crypto.randomUUID().slice(0,8), slug:s.id, company:info.name, field:info.field, phone:info.phone, title, desc, city, createdAt:new Date().toISOString() };
  await ghUpdate(env, "data/ads.json", a => { a=a||[]; a.unshift(ad); return a.slice(0,300); }, "ad "+ad.id);
  return { ok:true, ad };
}

// ───────────── Login ─────────────
async function login(env, b){
  const role = b.role==="company" ? "company" : "user";
  const email = String(b.email||"").trim().toLowerCase();
  const ak = "a:"+role+email;
  const att = parseInt((await env.AUTH_KV.get(ak))||"0");
  if (att>=8) throw new HttpError(429,"محاولات كثيرة، حاول بعد 15 دقيقة");
  const rec = JSON.parse((await env.AUTH_KV.get(kvKey(role,email)))||"null");
  if (!rec || !(await checkPw(b.password, rec))){
    await env.AUTH_KV.put(ak, String(att+1), { expirationTtl:900 });
    throw new HttpError(401,"بيانات غير صحيحة");
  }
  await env.AUTH_KV.delete(ak);
  const id = role==="company" ? rec.slug : rec.id;
  return { ok:true, token:await newSession(env,{role,email,id}), role, id };
}

// ───────────── Routeur ─────────────
export default {
  async fetch(req, env, ctx){
    const url = new URL(req.url), p = url.pathname, m = req.method;
    try {
      if (p==="/" && m==="GET") return new Response(page(), { headers:{"Content-Type":"text/html; charset=utf-8"} });

      if (p.startsWith("/photo/") && m==="GET"){
        const id = p.slice(7).replace(/\.jpg$/,"");
        if (!/^[a-z0-9-]{4,20}$/.test(id)) return new Response("",{status:404});
        const r = await gh(env, "images/users/"+id+".jpg", { q:"?ref="+br(env), accept:"application/vnd.github.raw+json" });
        if (!r.ok) return new Response("",{status:404});
        return new Response(r.body, { headers:{ "Content-Type":"image/jpeg", "Cache-Control":"public, max-age=86400" } });
      }

      if (!p.startsWith("/api/")) return new Response("Not found", { status:404 });
      const b = ["POST","PUT","DELETE"].includes(m) ? await req.json().catch(()=>({})) : {};
      const q = Object.fromEntries(url.searchParams);
      const r = m+" "+p;

      if (r==="GET /api/ads") return json({ ok:true, ads: await ghReadJson(env,"data/ads.json",[]) });
      if (r==="POST /api/register/user") return json(await regUser(env,b));
      if (r==="POST /api/register/company") return json(await regCompany(env,b));
      if (r==="POST /api/login") return json(await login(env,b));
      if (r==="POST /api/logout"){ const s=await getSession(req,env); if(s) await env.AUTH_KV.delete("s:"+s.token); return json({ok:true}); }

      const s = await getSession(req, env);

      if (r==="GET /api/me"){
        if (!s) throw new HttpError(401,"يجب تسجيل الدخول");
        if (s.role==="company") return json({ ok:true, role:"company", company: await ghReadJson(env,"companies/"+s.id+"/info.json",null) });
        const rec = JSON.parse(await env.AUTH_KV.get("u:"+s.email)||"null");
        if (!rec) throw new HttpError(401,"الحساب غير موجود");
        return json({ ok:true, role:"user", user: await findUser(env, rec.city, s.id) });
      }
      if (r==="PUT /api/user") return json(await updUser(env, need(s,"user"), b));
      if (r==="DELETE /api/user") return json(await delUser(env, need(s,"user")));

      if (r==="GET /api/search") return json(await search(env, ctx, need(s,"company"), q));
      if (r==="POST /api/company/view") return json(await viewUser(env, need(s,"company"), b));
      if (r==="GET /api/company/log") return json({ ok:true, log:(await ghReadJson(env,"companies/"+need(s,"company").id+"/log.json",[])).reverse() });

      if (r==="POST /api/ads") return json(await addAd(env, need(s,"company"), b));
      if (r==="DELETE /api/ads"){
        need(s,"company");
        await ghUpdate(env, "data/ads.json", a => (a||[]).filter(x=>!(x.id===b.id && x.slug===s.id)), "del ad "+b.id);
        return json({ ok:true });
      }

      return json({ ok:false, error:"Not found" }, 404);
    } catch(e){
      return json({ ok:false, error:e.message||String(e) }, e.status||500);
    }
  }
};

// ───────────── Frontend ─────────────
const page = () => TPL
  .replace("__CITIES__", JSON.stringify(CITIES))
  .replace("__JOBS__", JSON.stringify(JOBS))
  .replace("__FIELDS__", JSON.stringify(FIELDS));

const TPL = String.raw`<!DOCTYPE html>
<html lang="ar" dir="rtl" class="dark">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SearchJobMA — Live Job Map</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap" rel="stylesheet">
<script src="https://cdn.tailwindcss.com"><\/script>
<script>tailwind.config={darkMode:'class',theme:{extend:{fontFamily:{sans:['Inter','sans-serif']}}}}<\/script>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"><\/script>
<script src="https://unpkg.com/lucide@latest"><\/script>
<style>
::-webkit-scrollbar{width:5px;height:5px}::-webkit-scrollbar-thumb{background:rgba(148,163,184,.3);border-radius:9999px}
.ig-gradient{background:linear-gradient(45deg,#f09433 0%,#e6683c 25%,#dc2743 50%,#cc2366 75%,#bc1888 100%)}
.ig-ring-thick{background:linear-gradient(45deg,#f09433 0%,#e6683c 25%,#dc2743 50%,#cc2366 75%,#bc1888 100%);padding:3.5px}
.leaflet-container{font-family:'Inter',sans-serif!important;background:#090d16!important}
.ig-marker-wrapper{position:relative;display:flex;flex-direction:column;align-items:center;transition:transform .25s cubic-bezier(.34,1.56,.64,1);cursor:pointer}
.ig-marker-wrapper:hover{transform:scale(1.12) translateY(-4px);z-index:9999!important}
.ig-note-bubble{position:relative;background:rgba(23,28,41,.94);color:#fff;border:1px solid rgba(255,255,255,.15);backdrop-filter:blur(10px);padding:3px 8px;border-radius:12px;font-size:10px;font-weight:500;white-space:nowrap;max-width:140px;overflow:hidden;text-overflow:ellipsis;box-shadow:0 6px 16px rgba(0,0,0,.35);margin-bottom:4px;animation:floatNote 3s ease-in-out infinite}
.ig-note-bubble::after{content:'';position:absolute;bottom:-4px;left:50%;width:6px;height:6px;background:inherit;border-right:inherit;border-bottom:inherit;transform:translateX(-50%) rotate(45deg)}
@keyframes floatNote{0%,100%{transform:translateY(0)}50%{transform:translateY(-2.5px)}}
.glass-panel{background:rgba(15,23,42,.85);backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);border:1px solid rgba(255,255,255,.1)}
.hide{display:none!important}
</style>
</head>
<body class="bg-slate-950 text-slate-100 antialiased selection:bg-pink-500 selection:text-white">

<!-- AUTH SCREEN -->
<div id="authScreen" class="fixed inset-0 z-50 bg-slate-950 flex items-center justify-center p-4 overflow-y-auto">
  <div class="fixed top-[-10%] left-[-10%] w-96 h-96 rounded-full bg-pink-600/20 blur-[120px] pointer-events-none"></div>
  <div class="fixed bottom-[-10%] right-[-10%] w-96 h-96 rounded-full bg-amber-500/20 blur-[120px] pointer-events-none"></div>
  <div class="w-full max-w-md glass-panel rounded-3xl shadow-2xl p-6 sm:p-8 border border-slate-800 relative z-10">
    <div class="flex flex-col items-center text-center mb-6">
      <div class="w-14 h-14 rounded-2xl ig-ring-thick shadow-xl mb-3">
        <div class="w-full h-full bg-slate-950 rounded-[13px] flex items-center justify-center"><i data-lucide="briefcase" class="w-7 h-7 text-pink-500"></i></div>
      </div>
      <h1 class="text-2xl font-extrabold tracking-tight text-white">SearchJobMA</h1>
      <p class="text-xs text-slate-400 mt-1">خريطة البحث عن العمل في المغرب</p>
    </div>
    <div class="grid grid-cols-2 gap-1 p-1 rounded-2xl bg-slate-900/90 border border-slate-800 mb-6 text-xs font-semibold">
      <button id="tabLoginBtn" onclick="switchAuthTab('login')" class="py-2 rounded-xl bg-slate-800 text-white shadow transition">دخول</button>
      <button id="tabRegisterBtn" onclick="switchAuthTab('register')" class="py-2 rounded-xl text-slate-400 hover:text-white transition">تسجيل</button>
    </div>
    <form id="loginForm" onsubmit="handleLogin(event)" class="space-y-4">
      <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1.5">نوع الحساب</label>
        <select id="loginRole" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-pink-500">
          <option value="user">باحث عن عمل</option><option value="company">شركة / مشغّل</option>
        </select></div>
      <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1.5">البريد</label>
        <div class="relative"><i data-lucide="at-sign" class="w-4 h-4 text-slate-500 absolute left-3.5 top-3"></i>
          <input type="email" id="loginEmail" required placeholder="you@example.com" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl pl-10 pr-4 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-pink-500"></div></div>
      <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1.5">كلمة السر</label>
        <div class="relative"><i data-lucide="lock" class="w-4 h-4 text-slate-500 absolute left-3.5 top-3"></i>
          <input type="password" id="loginPassword" required placeholder="••••••••" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl pl-10 pr-4 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-pink-500"></div></div>
      <button type="submit" class="w-full py-3 rounded-xl ig-gradient text-white font-bold text-sm shadow-lg hover:opacity-95 transition flex items-center justify-center gap-2">
        <span>دخول</span><i data-lucide="arrow-right" class="w-4 h-4"></i>
      </button>
    </form>
    <form id="registerForm" onsubmit="handleRegister(event)" class="hidden space-y-3.5">
      <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">نوع الحساب</label>
        <select id="regRole" onchange="toggleRegForm()" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white focus:outline-none focus:border-pink-500">
          <option value="user">باحث عن عمل</option><option value="company">شركة / مشغّل</option>
        </select></div>
      <div id="regUserFields" class="space-y-3">
        <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">الاسم</label>
          <input type="text" id="regName" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white focus:outline-none focus:border-pink-500"></div>
        <div class="grid grid-cols-2 gap-2">
          <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">السن</label>
            <input type="number" id="regAge" min="16" max="80" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white"></div>
          <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">الجنس</label>
            <select id="regGender" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white">
              <option value="homme">رجل</option><option value="femme">امرأة</option></select></div>
        </div>
        <div class="grid grid-cols-2 gap-2">
          <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">المدينة</label>
            <select id="regCity" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white"></select></div>
          <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">المهنة</label>
            <select id="regJob" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white"></select></div>
        </div>
        <div class="grid grid-cols-2 gap-2">
          <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">واتساب</label>
            <input type="tel" id="regWa" placeholder="0612345678" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white"></div>
          <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">الهاتف</label>
            <input type="tel" id="regPhone" placeholder="0612345678" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white"></div>
        </div>
        <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">الإحداثيات (اختياري)</label>
          <div class="grid grid-cols-2 gap-2"><input type="number" step="any" id="regLat" placeholder="33.57" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white"><input type="number" step="any" id="regLng" placeholder="-7.58" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white"></div></div>
      </div>
      <div id="regCompanyFields" class="space-y-3 hide">
        <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">اسم الشركة</label>
          <input type="text" id="regCName" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white"></div>
        <div class="grid grid-cols-2 gap-2">
          <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">المجال</label>
            <select id="regField" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white"></select></div>
          <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">المدينة</label>
            <select id="regPlace" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white"></select></div>
        </div>
        <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">هاتف الشركة</label>
          <input type="tel" id="regCPhone" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white"></div>
      </div>
      <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">البريد</label>
        <input type="email" id="regEmail" required class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white"></div>
      <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">كلمة السر</label>
        <input type="password" id="regPassword" required minlength="6" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white"></div>
      <button type="submit" class="w-full py-3 rounded-xl ig-gradient text-white font-bold text-sm shadow-lg hover:opacity-95 transition">تسجيل</button>
    </form>
  </div>
</div>

<!-- APP SHELL -->
<div id="appShell" class="hidden min-h-screen flex flex-col">
  <nav class="fixed top-0 left-0 right-0 z-40 glass-panel border-b border-slate-800/90 px-3 sm:px-5 py-2.5">
    <div class="max-w-7xl mx-auto flex items-center justify-between gap-2">
      <div class="flex items-center gap-2.5">
        <button onclick="switchPage('map')" class="flex items-center gap-2 text-left">
          <div class="w-9 h-9 rounded-xl ig-ring-thick shadow"><div class="w-full h-full bg-slate-950 rounded-[9px] flex items-center justify-center"><i data-lucide="briefcase" class="w-4 h-4 text-pink-500"></i></div></div>
          <div class="hidden sm:block"><div class="text-sm font-extrabold text-white leading-none">SearchJobMA</div><div class="text-[10px] text-slate-400 mt-0.5">Live Job Map</div></div>
        </button>
        <div class="flex items-center gap-2 px-3 py-1.5 rounded-xl bg-slate-900/90 border border-slate-800">
          <span class="relative flex h-2 w-2"><span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span><span class="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span></span>
          <span id="navDbCount" class="text-xs font-bold text-white">0</span>
        </div>
      </div>
      <div class="flex items-center gap-1 bg-slate-900/95 p-1 rounded-2xl border border-slate-800">
        <button onclick="switchPage('map')" data-nav="map" class="nav-tab px-3 py-1.5 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition"><i data-lucide="map" class="w-3.5 h-3.5"></i><span>الخريطة</span></button>
        <button onclick="switchPage('ads')" data-nav="ads" class="nav-tab px-3 py-1.5 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition"><i data-lucide="megaphone" class="w-3.5 h-3.5"></i><span>إعلانات</span></button>
        <button onclick="switchPage('profile')" data-nav="profile" class="nav-tab px-3 py-1.5 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition"><i data-lucide="user" class="w-3.5 h-3.5"></i><span>حسابي</span></button>
        <button onclick="switchPage('dashboard')" data-nav="dashboard" class="nav-tab px-3 py-1.5 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition"><i data-lucide="building-2" class="w-3.5 h-3.5"></i><span>لوحة</span></button>
      </div>
      <div class="flex items-center gap-2">
        <span id="currentUserEmail" class="text-xs font-semibold text-slate-200 hidden lg:inline max-w-[140px] truncate"></span>
        <button onclick="handleLogout()" class="px-2.5 py-1.5 rounded-xl bg-rose-500/15 hover:bg-rose-500 text-rose-500 hover:text-white text-xs font-semibold flex items-center gap-1 transition"><i data-lucide="log-out" class="w-3.5 h-3.5"></i><span class="hidden sm:inline">خروج</span></button>
      </div>
    </div>
  </nav>

  <!-- PAGE: MAP -->
  <main id="page-map" class="page-section relative flex-1 w-full h-screen pt-14 overflow-hidden">
    <div id="mainMap" class="w-full h-full z-0"></div>
    <div class="fixed top-16 left-3 right-3 sm:left-4 sm:right-auto sm:w-[430px] z-20 flex flex-col gap-2 pointer-events-none">
      <div class="pointer-events-auto glass-panel rounded-2xl shadow-2xl px-3.5 py-2 flex items-center border border-slate-700/80">
        <i data-lucide="search" class="w-4 h-4 text-pink-500 mr-2.5 shrink-0"></i>
        <input type="text" id="mapQuickSearch" placeholder="ابحث بالمدينة أو المهنة..." autocomplete="off" class="w-full bg-transparent text-xs sm:text-sm text-white placeholder-slate-400 focus:outline-none">
        <button onclick="resetMapView()" class="ml-2 px-2.5 py-1 rounded-lg bg-slate-800 text-[11px] font-semibold text-slate-300 hover:text-pink-500 shrink-0">الكل</button>
      </div>
      <div id="mapQuickDropdown" class="hidden pointer-events-auto glass-panel rounded-2xl shadow-2xl max-h-64 overflow-y-auto border border-slate-700/80"></div>
    </div>
    <aside id="profilePopup" class="hidden fixed z-30 bottom-0 sm:bottom-auto sm:top-16 right-0 sm:right-4 w-full sm:w-[400px] max-h-[82vh] sm:max-h-[calc(100vh-5rem)] glass-panel rounded-t-3xl sm:rounded-3xl shadow-2xl flex flex-col overflow-hidden border border-slate-700/80">
      <div class="px-5 pt-4 pb-3 border-b border-slate-800 flex items-center justify-between shrink-0">
        <span id="popupCityBadge" class="text-[11px] font-bold uppercase tracking-wider px-2.5 py-0.5 rounded-full bg-pink-500/15 text-pink-500 border border-pink-500/20">City</span>
        <button onclick="closeProfilePopup()" class="p-1.5 rounded-full bg-slate-800 hover:bg-rose-500 hover:text-white text-slate-300 transition"><i data-lucide="x" class="w-4 h-4"></i></button>
      </div>
      <div class="overflow-y-auto p-5 space-y-4 flex-1">
        <div class="flex items-start gap-3.5">
          <div class="relative shrink-0"><div class="w-20 h-20 rounded-full ig-ring-thick shadow-lg"><img id="popupAvatar" src="" alt="" class="w-full h-full object-cover rounded-full border-2 border-slate-950" onerror="this.src='https://placehold.co/150x150/1e293b/ffffff?text=U'"></div></div>
          <div class="flex-1 min-w-0">
            <h2 id="popupName" class="text-lg font-extrabold text-white truncate">Name</h2>
            <p id="popupJob" class="text-xs font-semibold text-pink-500"></p>
            <div class="mt-2 flex items-start gap-1.5 text-xs text-slate-300 bg-slate-800/80 px-2.5 py-1.5 rounded-xl"><i data-lucide="map-pin" class="w-3.5 h-3.5 text-rose-500 shrink-0 mt-0.5"></i><span id="popupAddress" class="leading-snug font-medium"></span></div>
          </div>
        </div>
        <div class="grid grid-cols-2 gap-2">
          <a id="popupWa" class="py-2 px-3 rounded-xl bg-emerald-500 hover:bg-emerald-600 text-white text-xs font-bold shadow flex items-center justify-center gap-1.5" target="_blank"><i data-lucide="message-circle" class="w-3.5 h-3.5"></i><span>واتساب</span></a>
          <a id="popupTel" class="py-2 px-3 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold flex items-center justify-center gap-1.5"><i data-lucide="phone" class="w-3.5 h-3.5 text-pink-500"></i><span>اتصال</span></a>
        </div>
        <div class="grid grid-cols-2 gap-2 text-xs">
          <div class="bg-slate-800/60 rounded-xl p-2.5"><div class="text-slate-400 text-[10px] mb-0.5">السن</div><div id="popupAge" class="font-bold text-white">-</div></div>
          <div class="bg-slate-800/60 rounded-xl p-2.5"><div class="text-slate-400 text-[10px] mb-0.5">الجنس</div><div id="popupGender" class="font-bold text-white">-</div></div>
        </div>
        <p class="text-[11px] text-slate-500 text-center">تم تسجيل هذا الاطلاع في سجل الشركة</p>
      </div>
    </aside>
  </main>

  <!-- PAGE: ADS -->
  <section id="page-ads" class="page-section hidden flex-1 pt-20 pb-12 px-4 max-w-7xl w-full mx-auto">
    <div class="mb-6"><span class="text-xs font-bold uppercase tracking-wider text-pink-500">Announcements</span>
      <h2 class="text-2xl sm:text-3xl font-extrabold text-white mt-0.5">إعلانات الشركات</h2></div>
    <div class="mb-4"><select id="adsCityFilter" onchange="renderAds()" class="bg-slate-900 border border-slate-700 rounded-xl px-4 py-2 text-sm text-white"><option value="">كل المدن</option></select></div>
    <div id="adsGrid" class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4"></div>
  </section>

  <!-- PAGE: PROFILE -->
  <section id="page-profile" class="page-section hidden flex-1 pt-20 pb-12 px-4 max-w-3xl w-full mx-auto">
    <div class="mb-6"><span class="text-xs font-bold uppercase tracking-wider text-pink-500">My Account</span>
      <h2 class="text-2xl sm:text-3xl font-extrabold text-white mt-0.5">بياناتي</h2></div>
    <div id="profileBody" class="glass-panel rounded-3xl p-6 shadow-xl"></div>
  </section>

  <!-- PAGE: DASHBOARD -->
  <section id="page-dashboard" class="page-section hidden flex-1 pt-20 pb-12 px-4 max-w-7xl w-full mx-auto">
    <div class="mb-6"><span class="text-xs font-bold uppercase tracking-wider text-pink-500">Company</span>
      <h2 class="text-2xl sm:text-3xl font-extrabold text-white mt-0.5">لوحة الشركة</h2></div>
    <div id="dashBody"></div>
  </section>
</div>

<!-- TOAST -->
<div id="toast" class="fixed bottom-6 right-6 z-50 pointer-events-none opacity-0 transition-opacity duration-300">
  <div class="glass-panel px-4 py-2.5 rounded-2xl shadow-2xl text-xs font-semibold text-white bg-slate-900/95 border border-pink-500/40 flex items-center gap-2">
    <i data-lucide="sparkles" class="w-4 h-4 text-pink-400"></i><span id="toastMessage">Ready</span>
  </div>
</div>

<script>
var CITIES = __CITIES__, JOBS = __JOBS__, FIELDS = __FIELDS__;
var S = { token: localStorage.getItem('sp_t'), role: localStorage.getItem('sp_r'), id: localStorage.getItem('sp_i') };
var MAP=null, LAYER=null, USERS=[], ADS=[], SELECTED=null;

function $(id){ return document.getElementById(id); }
function esc(s){ return String(s==null?'':s).replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]}); }
function toast(m, err){
  var t = $('toast'); $('toastMessage').textContent = m; t.style.opacity='1';
  t.querySelector('div').className = 'glass-panel px-4 py-2.5 rounded-2xl shadow-2xl text-xs font-semibold text-white border flex items-center gap-2 ' + (err?'bg-rose-900/95 border-rose-500/40':'bg-slate-900/95 border-pink-500/40');
  clearTimeout(toast.h); toast.h = setTimeout(function(){ t.style.opacity='0'; }, 3500);
}
function api(path, method, body){
  return fetch(path, { method:method||'GET', headers:{ 'Content-Type':'application/json', 'Authorization':'Bearer '+(S.token||'') }, body: body?JSON.stringify(body):undefined })
    .then(function(r){ return r.json().then(function(d){ if(!d.ok) throw new Error(d.error||'Error'); return d; }); });
}
function initIcons(){ if(window.lucide) lucide.createIcons(); }
function saveSession(d){ S={token:d.token, role:d.role, id:d.id}; localStorage.setItem('sp_t',d.token); localStorage.setItem('sp_r',d.role); localStorage.setItem('sp_i',d.id); }
function clearSession(){ S={token:null,role:null,id:null}; localStorage.removeItem('sp_t'); localStorage.removeItem('sp_r'); localStorage.removeItem('sp_i'); }

function switchAuthTab(k){
  $('loginForm').classList.toggle('hidden', k!=='login');
  $('registerForm').classList.toggle('hidden', k!=='register');
  $('tabLoginBtn').className = k==='login' ? 'py-2 rounded-xl bg-slate-800 text-white shadow transition' : 'py-2 rounded-xl text-slate-400 hover:text-white transition';
  $('tabRegisterBtn').className = k==='register' ? 'py-2 rounded-xl bg-slate-800 text-white shadow transition' : 'py-2 rounded-xl text-slate-400 hover:text-white transition';
}
function toggleRegForm(){
  var r = $('regRole').value;
  $('regUserFields').classList.toggle('hide', r!=='user');
  $('regCompanyFields').classList.toggle('hide', r!=='company');
}
function handleLogin(e){
  e.preventDefault();
  api('/api/login','POST',{ role:$('loginRole').value, email:$('loginEmail').value.trim(), password:$('loginPassword').value })
    .then(function(d){ saveSession(d); enterApp(); })
    .catch(function(x){ toast(x.message, true); });
}
function handleRegister(e){
  e.preventDefault();
  var role = $('regRole').value, body;
  if (role==='user'){
    body = { name:$('regName').value.trim(), age:$('regAge').value, gender:$('regGender').value,
             city:$('regCity').value, job:$('regJob').value,
             whatsapp:$('regWa').value, phone:$('regPhone').value,
             lat:parseFloat($('regLat').value)||null, lng:parseFloat($('regLng').value)||null,
             email:$('regEmail').value.trim(), password:$('regPassword').value };
    api('/api/register/user','POST',body).then(function(d){ saveSession(d); enterApp(); }).catch(function(x){ toast(x.message, true); });
  } else {
    body = { name:$('regCName').value.trim(), field:$('regField').value, place:$('regPlace').value,
             phone:$('regCPhone').value, email:$('regEmail').value.trim(), password:$('regPassword').value };
    api('/api/register/company','POST',body).then(function(d){ saveSession(d); enterApp(); }).catch(function(x){ toast(x.message, true); });
  }
}
function handleLogout(){ api('/api/logout','POST').catch(function(){}).then(function(){ clearSession(); location.reload(); }); }

function enterApp(){
  $('authScreen').classList.add('hidden');
  $('appShell').classList.remove('hidden');
  $('currentUserEmail').textContent = S.role + ' / ' + (S.id||'');
  loadAds();
  switchPage(S.role==='company' ? 'dashboard' : 'map');
  if (S.role==='company' && MAP) loadSearch();
  initIcons();
}

function switchPage(name){
  ['map','ads','profile','dashboard'].forEach(function(n){
    var el = $('page-'+n); if(el) el.classList.toggle('hidden', n!==name);
  });
  document.querySelectorAll('.nav-tab').forEach(function(b){
    var on = b.getAttribute('data-nav')===name;
    b.className = 'nav-tab px-3 py-1.5 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition ' + (on?'bg-white text-slate-900 shadow':'text-slate-400 hover:text-white');
  });
  if (name==='map'){ initMainMap(); if(MAP) setTimeout(function(){ MAP.invalidateSize(); }, 100); }
  if (name==='ads') renderAds();
  if (name==='profile') loadProfile();
  if (name==='dashboard') loadDashboard();
  initIcons();
}

function initMainMap(){
  if (MAP) return;
  MAP = L.map('mainMap').setView([31.79,-7.09], 5);
  L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', { maxZoom:19, attribution:'&copy; OpenStreetMap &copy; CARTO' }).addTo(MAP);
  LAYER = L.featureGroup().addTo(MAP);
}
function makePin(u){
  var html = '<div class="ig-marker-wrapper">' +
    '<div class="ig-note-bubble">' + esc(u.job||'') + '</div>' +
    '<div class="w-[44px] h-[44px] rounded-full ig-ring-thick shadow-xl">' +
    (u.pv ? '<img src="/photo/'+u.id+'.jpg?v='+u.pv+'" class="w-full h-full object-cover rounded-full border-2 border-slate-950">' : '<div class="w-full h-full rounded-full bg-slate-800 flex items-center justify-center text-lg">👤</div>') +
    '</div></div>';
  return L.divIcon({ className:'', html:html, iconSize:[44,44], iconAnchor:[22,50] });
}
function renderMarkers(){
  if (!LAYER) return;
  LAYER.clearLayers();
  USERS.forEach(function(u){
    if (typeof u.lat!=='number' || typeof u.lng!=='number') return;
    L.marker([u.lat,u.lng], { icon:makePin(u) }).on('click', function(){ openProfile(u.id); }).addTo(LAYER);
  });
  $('navDbCount').textContent = USERS.length + ' عامل';
}
function resetMapView(){ if(MAP) MAP.setView([31.79,-7.09], 5); }

function openProfile(id){
  var u = USERS.filter(function(x){return x.id===id})[0]; if(!u) return;
  SELECTED = u;
  $('popupAvatar').src = u.pv ? '/photo/'+u.id+'.jpg?v='+u.pv : 'https://placehold.co/150x150/1e293b/ffffff?text=U';
  $('popupName').textContent = u.name;
  $('popupJob').textContent = u.job;
  $('popupCityBadge').textContent = u.city;
  $('popupAddress').textContent = u.city + ' · ' + u.job;
  $('popupAge').textContent = u.age + ' سنة';
  $('popupGender').textContent = u.gender==='femme' ? 'امرأة' : 'رجل';
  $('profilePopup').classList.remove('hidden');
  if (MAP) MAP.setView([u.lat,u.lng], 12);
  if (S.role==='company'){
    api('/api/company/view','POST',{ id:u.id, city:u.city }).then(function(d){
      if (d.user){
        $('popupWa').href = 'https://wa.me/'+d.user.whatsapp;
        $('popupTel').href = 'tel:+'+d.user.phone;
      }
    }).catch(function(){});
  }
  initIcons();
}
function closeProfilePopup(){ $('profilePopup').classList.add('hidden'); SELECTED=null; }

// ───── Load users (company search or public view) ─────
function loadSearch(){
  if (S.role!=='company'){ USERS=[]; return; }
  api('/api/search').then(function(d){ USERS = d.users; renderMarkers(); }).catch(function(e){ toast(e.message,true); });
}

// ───── Ads ─────
function loadAds(){
  api('/api/ads').then(function(d){ ADS=d.ads; renderAds(); populateCities(); }).catch(function(){});
}
function populateCities(){
  var sel = $('adsCityFilter'); if(!sel) return;
  sel.innerHTML = '<option value="">كل المدن</option>' + CITIES.map(function(c){ return '<option value="'+c[0]+'">'+c[0]+'</option>'; }).join('');
  var sels = ['regCity','regPlace'];
  sels.forEach(function(id){
    var e = $(id); if(!e) return;
    e.innerHTML = CITIES.map(function(c){ return '<option value="'+c[0]+'">'+c[0]+'</option>'; }).join('');
  });
  var j = $('regJob'); if(j) j.innerHTML = JOBS.map(function(x){ return '<option value="'+x+'">'+x+'</option>'; }).join('');
  var f = $('regField'); if(f) f.innerHTML = FIELDS.map(function(x){ return '<option value="'+x+'">'+x+'</option>'; }).join('');
}
function renderAds(){
  var g = $('adsGrid'); if(!g) return;
  var f = $('adsCityFilter'); var c = f ? f.value : '';
  var l = ADS.filter(function(a){ return !c || !a.city || a.city===c; });
  g.innerHTML = l.length ? l.map(function(a){
    return '<div class="glass-panel rounded-2xl p-4"><h3 class="text-sm font-bold text-white mb-1">'+esc(a.title)+'</h3>'+
      '<p class="text-xs text-slate-400 mb-3">'+esc(a.desc)+'</p>'+
      '<div class="text-[11px] text-slate-500 mb-2">🏢 '+esc(a.company)+' · '+esc(a.field)+(a.city?' · 📍 '+esc(a.city):'')+'</div>'+
      '<a href="tel:+'+esc(a.phone)+'" class="inline-block px-3 py-1.5 rounded-lg bg-emerald-500 text-white text-xs font-bold">📞 +'+esc(a.phone)+'</a></div>';
  }).join('') : '<p class="text-xs text-slate-400 italic col-span-3">لا توجد إعلانات.</p>';
}

// ───── Profile ─────
function loadProfile(){
  if (S.role!=='user'){ $('profileBody').innerHTML='<p class="text-sm text-slate-400">هذه الصفحة للباحثين عن عمل فقط.</p>'; return; }
  api('/api/me').then(function(d){
    var u = d.user;
    $('profileBody').innerHTML =
      '<div class="space-y-3">'+
      '<div class="flex items-center gap-3"><div class="w-20 h-20 rounded-full ig-ring-thick"><img src="'+(u.pv?'/photo/'+u.id+'.jpg?v='+u.pv:'https://placehold.co/150x150/1e293b/ffffff?text=U')+'" class="w-full h-full object-cover rounded-full"></div>'+
      '<div><div class="text-lg font-bold text-white">'+esc(u.name)+'</div><div class="text-xs text-pink-500">'+esc(u.job)+'</div><div class="text-xs text-slate-400">'+esc(u.city)+' · '+u.age+' سنة</div></div></div>'+
      '<button onclick="doDeleteAccount()" class="px-4 py-2 rounded-xl bg-rose-600 text-white text-xs font-bold">حذف حسابي</button>'+
      '</div>';
  }).catch(function(e){ toast(e.message,true); });
}
function doDeleteAccount(){
  if (!confirm('حذف حسابك نهائيا؟')) return;
  api('/api/user','DELETE').then(function(){ clearSession(); location.reload(); }).catch(function(e){ toast(e.message,true); });
}

// ───── Dashboard (company) ─────
function loadDashboard(){
  if (S.role!=='company'){ $('dashBody').innerHTML='<p class="text-sm text-slate-400">هذه الصفحة للشركات فقط.</p>'; return; }
  $('dashBody').innerHTML =
    '<div class="glass-panel rounded-3xl p-6 mb-4">'+
    '<h3 class="text-sm font-bold text-white mb-3">نشر إعلان جديد</h3>'+
    '<div class="space-y-2"><input id="adTitle" placeholder="عنوان الإعلان" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-sm text-white">'+
    '<textarea id="adDesc" rows="2" placeholder="الوصف" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-sm text-white"></textarea>'+
    '<select id="adCity" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-sm text-white"></select>'+
    '<button onclick="doAddAd()" class="px-4 py-2 rounded-xl ig-gradient text-white text-xs font-bold">نشر</button></div></div>'+
    '<div class="glass-panel rounded-3xl p-6"><h3 class="text-sm font-bold text-white mb-3">سجل النشاط</h3>'+
    '<div id="logBody" class="text-xs text-slate-400">...</div></div>';
  populateCities();
  api('/api/company/log').then(function(d){
    $('logBody').innerHTML = d.log.length ? d.log.map(function(e){
      return '<div class="py-1 border-b border-slate-800">'+new Date(e.t).toLocaleString('fr-FR')+' — '+esc(e.type)+(e.name?' · '+esc(e.name):'')+'</div>';
    }).join('') : 'لا نشاط بعد.';
  }).catch(function(){});
}
function doAddAd(){
  api('/api/ads','POST',{ title:$('adTitle').value, desc:$('adDesc').value, city:$('adCity').value })
    .then(function(){ toast('تم النشر'); loadAds(); }).catch(function(e){ toast(e.message,true); });
}

// Quick map search
document.addEventListener('DOMContentLoaded', function(){
  populateCities();
  toggleRegForm();
  initIcons();
  if (S.token) enterApp();
});
</script>
</body>
</html>`;
