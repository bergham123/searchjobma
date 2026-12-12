// SocialPulse — Cloudflare Worker (API + SPA)
// تخزين: KV للجلسات + GitHub للبيانات العامة (people.json)

// ───────────── Listes & Config ─────────────
const REGIONS = ["Morocco","Europe","North America","Middle East","Asia"];
const CONN_TYPES = ["family","friend","relationship"];

// ───────────── Utilitaires ─────────────
class HttpError extends Error { constructor(status, msg){ super(msg); this.status=status; } }
const json = (d, s=200) => new Response(JSON.stringify(d), { status:s, headers:{"Content-Type":"application/json; charset=utf-8"} });
const bad = m => { throw new HttpError(400, m); };
const emailOk = e => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const br = env => env.GITHUB_BRANCH || "main";
const slug = s => String(s).normalize("NFD").replace(/[\u0300-\u036f]/g,"").toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-+|-+$/g,"");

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
  if (!env.GITHUB_TOKEN) throw new HttpError(500, "GITHUB_TOKEN غير مهيأ");
  return fetch(ghUrl(env, "contents/"+path.split("/").map(encodeURIComponent).join("/"))+(o.q||""), {
    method: o.method||"GET",
    headers:{ Authorization:"Bearer "+env.GITHUB_TOKEN, Accept:o.accept||"application/vnd.github+json", "User-Agent":"socialpulse", "Content-Type":"application/json" },
    body: o.body
  });
}
async function ghRead(env, path){
  const r = await gh(env, path, { q:"?ref="+br(env) });
  if (r.status===404) return { data:null, sha:null };
  if (!r.ok) throw new HttpError(502, "GitHub "+r.status);
  const j = await r.json();
  return { data: b64d(j.content), sha: j.sha };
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
    if (r.status!==409 && r.status!==422) throw new HttpError(502, "GitHub write "+r.status);
    await new Promise(x=>setTimeout(x, 300*(i+1)));
  }
  throw new HttpError(409, "تعارض في الكتابة، أعد المحاولة");
}
async function ghSha(env, path){
  const r = await gh(env, path, { q:"?ref="+br(env) });
  return r.ok ? (await r.json()).sha : null;
}
async function ghDelete(env, path, msg){
  const sha = await ghSha(env, path);
  if (!sha) return;
  await gh(env, path, { method:"DELETE", body:JSON.stringify({message:msg, sha, branch:br(env)}) });
}
async function savePhoto(env, id, dataUrl){
  const m = /^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/.exec(dataUrl||"");
  if (!m || m[1].length>400000) bad("الصورة غير صالحة (JPEG أقل من 300KB)");
  const path = "images/people/"+id+".jpg";
  const sha = await ghSha(env, path);
  const body = { message:"photo "+id, content:m[1], branch:br(env) };
  if (sha) body.sha = sha;
  const w = await gh(env, path, { method:"PUT", body:JSON.stringify(body) });
  if (!w.ok) throw new HttpError(502, "فشل رفع الصورة");
}

// ───────────── Sessions ─────────────
async function newSession(env, p){
  const t = crypto.randomUUID()+crypto.randomUUID();
  await env.AUTH_KV.put("s:"+t, JSON.stringify(p), { expirationTtl: 604800 });
  return t;
}
async function getSession(req, env){
  const t = (req.headers.get("Authorization")||"").replace("Bearer ","");
  if (!t) return null;
  const v = await env.AUTH_KV.get("s:"+t);
  return v ? { ...JSON.parse(v), token:t } : null;
}
function need(s){ if(!s) throw new HttpError(401,"يجب تسجيل الدخول"); return s; }

// ───────────── People ─────────────
function cleanPerson(b, id){
  const name = String(b.name||"").trim();
  const handle = String(b.handle||"").trim().replace(/^@/,"");
  if (name.length<2 || name.length>60) bad("الاسم غير صالح");
  if (!/^[a-z0-9._]{2,30}$/i.test(handle)) bad("اسم المستخدم غير صالح");
  const address = String(b.address||"").trim();
  if (address.length<3 || address.length>200) bad("العنوان غير صالح");
  const cityCountry = String(b.cityCountry||"").trim();
  if (!cityCountry) bad("المدينة والدولة مطلوبة");
  const region = REGIONS.includes(b.region) ? b.region : "Morocco";
  const lat = Number(b.lat), lng = Number(b.lng);
  if (!(lat>=-90 && lat<=90 && lng>=-180 && lng<=180)) bad("إحداثيات غير صالحة");
  const note = String(b.note||"").slice(0,140);
  const bio = String(b.bio||"").slice(0,240);
  const avatar = String(b.avatar||"").trim();
  return { id, name, handle, address, cityCountry, region, lat, lng, note, bio, avatar,
           connections: Array.isArray(b.connections)?b.connections:[] };
}

async function listPeople(env){
  const arr = await ghReadJson(env, "data/people.json", []);
  return arr.map(p => ({ ...p, connections: p.connections||[] }));
}

async function addPerson(env, b){
  const id = crypto.randomUUID().slice(0,8);
  let p = cleanPerson(b, id);
  if (b.photo) { await savePhoto(env, id, b.photo); p.pv = Date.now(); }
  p.createdAt = new Date().toISOString();
  await ghUpdate(env, "data/people.json", a => { a=a||[]; a.push(p); return a; }, "add person "+id);
  return { ok:true, person:p };
}

async function updPerson(env, id, b){
  const arr = await ghReadJson(env, "data/people.json", []);
  const old = arr.find(x=>x.id===id);
  if (!old) throw new HttpError(404,"غير موجود");
  let nu = cleanPerson({ ...old, ...b }, id);
  if (b.photo) { await savePhoto(env, id, b.photo); nu.pv = Date.now(); }
  await ghUpdate(env, "data/people.json", a => (a||[]).map(x=>x.id===id?nu:x), "update "+id);
  return { ok:true, person:nu };
}

async function delPerson(env, id){
  const arr = await ghReadJson(env, "data/people.json", []);
  const old = arr.find(x=>x.id===id);
  await ghUpdate(env, "data/people.json",
    a => (a||[]).filter(x=>x.id!==id).map(p => ({ ...p, connections:(p.connections||[]).filter(c=>c.target!==id) })),
    "delete "+id);
  if (old && old.pv) await ghDelete(env, "images/people/"+id+".jpg", "delete photo "+id);
  return { ok:true };
}

async function addConn(env, from, to, type){
  if (!CONN_TYPES.includes(type)) bad("نوع العلاقة غير صالح");
  if (from===to) bad("لا يمكن الربط بالنفس");
  const arr = await ghReadJson(env, "data/people.json", []);
  if (!arr.find(p=>p.id===from) || !arr.find(p=>p.id===to)) throw new HttpError(404,"مستخدم غير موجود");
  await ghUpdate(env, "data/people.json", a => {
    a = a||[];
    const p = a.find(x=>x.id===from);
    p.connections = (p.connections||[]).filter(c=>c.target!==to);
    p.connections.push({ target:to, type });
    return a;
  }, "conn "+from+"->"+to);
  return { ok:true };
}

async function delConn(env, from, to){
  await ghUpdate(env, "data/people.json", a => {
    a = a||[];
    const p = a.find(x=>x.id===from);
    if (p) p.connections = (p.connections||[]).filter(c=>c.target!==to);
    return a;
  }, "del conn "+from+"->"+to);
  return { ok:true };
}

// ───────────── Auth ─────────────
async function register(env, b){
  const email = String(b.email||"").trim().toLowerCase();
  if (!emailOk(email)) bad("بريد غير صالح");
  if (String(b.password||"").length<6) bad("كلمة السر 6 أحرف على الأقل");
  if (await env.AUTH_KV.get("u:"+email)) throw new HttpError(409,"مسجل مسبقا");
  const { salt, hash } = await hashPw(b.password);
  await env.AUTH_KV.put("u:"+email, JSON.stringify({ salt, hash }));
  const token = await newSession(env, { role:"user", email });
  return { ok:true, token, role:"user", email };
}

async function login(env, b){
  const email = String(b.email||"").trim().toLowerCase();
  const rec = JSON.parse(await env.AUTH_KV.get("u:"+email) || "null");
  if (!rec || !(await checkPw(b.password, rec))) throw new HttpError(401,"بيانات غير صحيحة");
  const token = await newSession(env, { role:"user", email });
  return { ok:true, token, role:"user", email };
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
        const r = await gh(env, "images/people/"+id+".jpg", { q:"?ref="+br(env), accept:"application/vnd.github.raw+json" });
        if (!r.ok) return new Response("",{status:404});
        return new Response(r.body, { headers:{ "Content-Type":"image/jpeg", "Cache-Control":"public, max-age=86400" } });
      }

      if (!p.startsWith("/api/")) return new Response("Not found", { status:404 });
      const b = ["POST","PUT","DELETE"].includes(m) ? await req.json().catch(()=>({})) : {};
      const q = Object.fromEntries(url.searchParams);
      const r = m+" "+p;

      if (r==="POST /api/register") return json(await register(env, b));
      if (r==="POST /api/login") return json(await login(env, b));
      if (r==="POST /api/logout"){ const s=await getSession(req,env); if(s) await env.AUTH_KV.delete("s:"+s.token); return json({ok:true}); }

      const s = await getSession(req, env);

      if (r==="GET /api/me"){
        need(s);
        return json({ ok:true, email:s.email });
      }

      if (r==="GET /api/people") return json({ ok:true, people: await listPeople(env) });
      if (r==="POST /api/people"){ need(s); return json(await addPerson(env, b)); }
      if (m==="PUT" && p.startsWith("/api/people/")){ need(s); return json(await updPerson(env, p.slice(12), b)); }
      if (m==="DELETE" && p.startsWith("/api/people/")){ need(s); return json(await delPerson(env, p.slice(12))); }

      if (r==="POST /api/connections"){ need(s); return json(await addConn(env, b.from, b.to, b.type)); }
      if (r==="DELETE /api/connections"){ need(s); return json(await delConn(env, b.from, b.to)); }

      return json({ ok:false, error:"Not found" }, 404);
    } catch(e){
      return json({ ok:false, error:e.message||String(e) }, e.status||500);
    }
  }
};

// ───────────── Frontend (SPA) ─────────────
const page = () => TPL.replace("__REGIONS__", JSON.stringify(REGIONS)).replace("__CONNTYPES__", JSON.stringify(CONN_TYPES));

const TPL = String.raw`<!DOCTYPE html>
<html lang="en" class="dark">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SocialPulse — Live Social Map</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap" rel="stylesheet">
<script src="https://cdn.tailwindcss.com"></script>
<script>tailwind.config={darkMode:'class',theme:{extend:{fontFamily:{sans:['Inter','sans-serif']}}}}</script>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<script src="https://unpkg.com/lucide@latest"></script>
<style>
::-webkit-scrollbar{width:5px;height:5px}::-webkit-scrollbar-thumb{background:rgba(148,163,184,.3);border-radius:9999px}
.ig-gradient{background:linear-gradient(45deg,#f09433 0%,#e6683c 25%,#dc2743 50%,#cc2366 75%,#bc1888 100%)}
.ig-ring{background:linear-gradient(45deg,#f09433 0%,#e6683c 25%,#dc2743 50%,#cc2366 75%,#bc1888 100%);padding:2.5px}
.ig-ring-thick{background:linear-gradient(45deg,#f09433 0%,#e6683c 25%,#dc2743 50%,#cc2366 75%,#bc1888 100%);padding:3.5px}
.leaflet-container{font-family:'Inter',sans-serif!important;background:#090d16!important}
.ig-marker-wrapper{position:relative;display:flex;flex-direction:column;align-items:center;transition:transform .25s cubic-bezier(.34,1.56,.64,1);cursor:pointer}
.ig-marker-wrapper:hover{transform:scale(1.12) translateY(-4px);z-index:9999!important}
.ig-note-bubble{position:relative;background:rgba(23,28,41,.94);color:#fff;border:1px solid rgba(255,255,255,.15);backdrop-filter:blur(10px);padding:3px 8px;border-radius:12px;font-size:10px;font-weight:500;white-space:nowrap;max-width:140px;overflow:hidden;text-overflow:ellipsis;box-shadow:0 6px 16px rgba(0,0,0,.35);margin-bottom:4px;animation:floatNote 3s ease-in-out infinite}
.ig-note-bubble::after{content:'';position:absolute;bottom:-4px;left:50%;width:6px;height:6px;background:inherit;border-right:inherit;border-bottom:inherit;transform:translateX(-50%) rotate(45deg)}
@keyframes floatNote{0%,100%{transform:translateY(0)}50%{transform:translateY(-2.5px)}}
.glass-panel{background:rgba(15,23,42,.85);backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);border:1px solid rgba(255,255,255,.1)}
.light .glass-panel{background:rgba(255,255,255,.9);border:1px solid rgba(15,23,42,.08)}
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
        <div class="w-full h-full bg-slate-950 rounded-[13px] flex items-center justify-center"><i data-lucide="radar" class="w-7 h-7 text-pink-500"></i></div>
      </div>
      <h1 class="text-2xl font-extrabold tracking-tight text-white">SocialPulse</h1>
      <p class="text-xs text-slate-400 mt-1">Instagram-Style Live Social Map</p>
    </div>
    <div class="grid grid-cols-2 gap-1 p-1 rounded-2xl bg-slate-900/90 border border-slate-800 mb-6 text-xs font-semibold">
      <button id="tabLoginBtn" onclick="switchAuthTab('login')" class="py-2 rounded-xl bg-slate-800 text-white shadow transition">Sign In</button>
      <button id="tabRegisterBtn" onclick="switchAuthTab('register')" class="py-2 rounded-xl text-slate-400 hover:text-white transition">Create Account</button>
    </div>
    <form id="loginForm" onsubmit="handleLogin(event)" class="space-y-4">
      <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1.5">Email</label>
        <div class="relative"><i data-lucide="at-sign" class="w-4 h-4 text-slate-500 absolute left-3.5 top-3"></i>
          <input type="email" id="loginEmail" required placeholder="you@example.com" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl pl-10 pr-4 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-pink-500 transition">
        </div></div>
      <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1.5">Password</label>
        <div class="relative"><i data-lucide="lock" class="w-4 h-4 text-slate-500 absolute left-3.5 top-3"></i>
          <input type="password" id="loginPassword" required placeholder="••••••••" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl pl-10 pr-4 py-2.5 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-pink-500 transition">
        </div></div>
      <button type="submit" class="w-full py-3 rounded-xl ig-gradient text-white font-bold text-sm shadow-lg hover:opacity-95 transition flex items-center justify-center gap-2">
        <span>Sign In to SocialMap</span><i data-lucide="arrow-right" class="w-4 h-4"></i>
      </button>
      <div class="pt-2"><button type="button" onclick="quickDemo()" class="w-full py-2.5 rounded-xl bg-slate-800/80 hover:bg-slate-800 border border-slate-700 text-xs font-semibold text-slate-200 flex items-center justify-center gap-2 transition">
        <i data-lucide="sparkles" class="w-4 h-4 text-amber-400"></i><span>Demo Account</span>
      </button></div>
    </form>
    <form id="registerForm" onsubmit="handleRegister(event)" class="hidden space-y-3.5">
      <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">Full Name</label>
        <input type="text" id="regFullName" required placeholder="Sara Alami" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-pink-500"></div>
      <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">Email</label>
        <input type="email" id="regEmail" required placeholder="sara@example.com" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-pink-500"></div>
      <div><label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-400 mb-1">Password</label>
        <input type="password" id="regPassword" required placeholder="••••••" class="w-full bg-slate-900/90 border border-slate-700/80 rounded-xl px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-pink-500"></div>
      <button type="submit" class="w-full py-3 rounded-xl ig-gradient text-white font-bold text-sm shadow-lg hover:opacity-95 transition">Register & Enter Map</button>
    </form>
  </div>
</div>

<!-- APP SHELL -->
<div id="appShell" class="hidden min-h-screen flex flex-col">
  <nav class="fixed top-0 left-0 right-0 z-40 glass-panel border-b border-slate-800/90 px-3 sm:px-5 py-2.5">
    <div class="max-w-7xl mx-auto flex items-center justify-between gap-2">
      <div class="flex items-center gap-2.5">
        <button onclick="switchPage('map')" class="flex items-center gap-2 text-left">
          <div class="w-9 h-9 rounded-xl ig-ring shadow"><div class="w-full h-full bg-slate-950 rounded-[9px] flex items-center justify-center"><i data-lucide="radar" class="w-4 h-4 text-pink-500"></i></div></div>
          <div class="hidden sm:block"><div class="text-sm font-extrabold text-white leading-none">SocialPulse</div><div class="text-[10px] text-slate-400 mt-0.5">Live Social Map</div></div>
        </button>
        <div class="flex items-center gap-2 px-3 py-1.5 rounded-xl bg-slate-900/90 border border-slate-800">
          <span class="relative flex h-2 w-2"><span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span><span class="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span></span>
          <span id="navDbCount" class="text-xs font-bold text-white">0 People</span>
        </div>
      </div>
      <div class="flex items-center gap-1 bg-slate-900/95 p-1 rounded-2xl border border-slate-800">
        <button onclick="switchPage('map')" data-nav="map" class="nav-tab px-3 py-1.5 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition"><i data-lucide="map" class="w-3.5 h-3.5"></i><span>Map</span></button>
        <button onclick="switchPage('search')" data-nav="search" class="nav-tab px-3 py-1.5 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition"><i data-lucide="search" class="w-3.5 h-3.5"></i><span>Search</span></button>
        <button onclick="switchPage('add')" data-nav="add" class="nav-tab px-3 py-1.5 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition"><i data-lucide="user-plus" class="w-3.5 h-3.5"></i><span>Add</span></button>
        <button onclick="switchPage('manage')" data-nav="manage" class="nav-tab px-3 py-1.5 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition"><i data-lucide="sliders-horizontal" class="w-3.5 h-3.5"></i><span>Manage</span></button>
      </div>
      <div class="flex items-center gap-2">
        <button onclick="toggleTheme()" class="p-2 rounded-xl bg-slate-900 border border-slate-800 text-slate-300 hover:text-pink-500 transition"><i id="themeIcon" data-lucide="sun" class="w-4 h-4"></i></button>
        <div class="flex items-center gap-2 pl-2 border-l border-slate-800">
          <span id="currentUserEmail" class="text-xs font-semibold text-slate-200 hidden lg:inline max-w-[140px] truncate"></span>
          <button onclick="handleLogout()" class="px-2.5 py-1.5 rounded-xl bg-rose-500/15 hover:bg-rose-500 text-rose-500 hover:text-white text-xs font-semibold flex items-center gap-1 transition"><i data-lucide="log-out" class="w-3.5 h-3.5"></i><span class="hidden sm:inline">Logout</span></button>
        </div>
      </div>
    </div>
  </nav>

  <!-- PAGE: MAP -->
  <main id="page-map" class="page-section relative flex-1 w-full h-screen pt-14 overflow-hidden">
    <div id="mainMap" class="w-full h-full z-0"></div>
    <div class="fixed top-16 left-3 right-3 sm:left-4 sm:right-auto sm:w-[430px] z-20 flex flex-col gap-2 pointer-events-none">
      <div class="pointer-events-auto glass-panel rounded-2xl shadow-2xl px-3.5 py-2 flex items-center border border-slate-700/80">
        <i data-lucide="search" class="w-4 h-4 text-pink-500 mr-2.5 shrink-0"></i>
        <input type="text" id="mapQuickSearch" placeholder="Jump to person, city..." autocomplete="off" class="w-full bg-transparent text-xs sm:text-sm text-white placeholder-slate-400 focus:outline-none">
        <button onclick="resetMainMapView()" class="ml-2 px-2.5 py-1 rounded-lg bg-slate-800 text-[11px] font-semibold text-slate-300 hover:text-pink-500 shrink-0">World</button>
      </div>
      <div id="mapQuickDropdown" class="hidden pointer-events-auto glass-panel rounded-2xl shadow-2xl max-h-64 overflow-y-auto border border-slate-700/80"></div>
    </div>
    <div id="networkLegendBanner" class="hidden fixed bottom-5 left-1/2 -translate-x-1/2 z-20 w-[92%] sm:w-auto">
      <div class="glass-panel px-4 py-2.5 rounded-2xl shadow-2xl flex flex-wrap items-center justify-center gap-3 sm:gap-5 border border-pink-500/40">
        <div class="flex items-center gap-2 text-xs font-bold text-white"><span class="w-2 h-2 rounded-full bg-pink-500 animate-ping"></span><span id="legendFocusName">Network View</span></div>
        <div class="flex items-center gap-3 text-[11px] font-semibold">
          <span class="flex items-center gap-1.5 text-amber-400"><span class="w-3 h-1 rounded-full bg-amber-400"></span> Family</span>
          <span class="flex items-center gap-1.5 text-sky-400"><span class="w-3 h-1 rounded-full bg-sky-400"></span> Friends</span>
          <span class="flex items-center gap-1.5 text-rose-500"><span class="w-3 h-1 rounded-full bg-rose-500"></span> Love</span>
        </div>
        <button onclick="closeProfilePopup()" class="text-[11px] bg-slate-800 hover:bg-slate-700 text-white px-2.5 py-1 rounded-lg transition">Clear Lines</button>
      </div>
    </div>
    <aside id="profilePopup" class="hidden fixed z-30 bottom-0 sm:bottom-auto sm:top-16 right-0 sm:right-4 w-full sm:w-[400px] max-h-[82vh] sm:max-h-[calc(100vh-5rem)] glass-panel rounded-t-3xl sm:rounded-3xl shadow-2xl flex flex-col overflow-hidden border border-slate-700/80">
      <div class="px-5 pt-4 pb-3 border-b border-slate-800 flex items-center justify-between shrink-0">
        <span id="popupRegionBadge" class="text-[11px] font-bold uppercase tracking-wider px-2.5 py-0.5 rounded-full bg-pink-500/15 text-pink-500 border border-pink-500/20">Region</span>
        <div class="flex items-center gap-1.5">
          <button onclick="editCurrentPopupUser()" class="p-1.5 rounded-full bg-slate-800 hover:bg-amber-500 hover:text-white text-slate-300 transition"><i data-lucide="pencil" class="w-3.5 h-3.5"></i></button>
          <button onclick="closeProfilePopup()" class="p-1.5 rounded-full bg-slate-800 hover:bg-rose-500 hover:text-white text-slate-300 transition"><i data-lucide="x" class="w-4 h-4"></i></button>
        </div>
      </div>
      <div class="overflow-y-auto p-5 space-y-4 flex-1">
        <div class="flex items-start gap-3.5">
          <div class="relative shrink-0"><div class="w-20 h-20 rounded-full ig-ring-thick shadow-lg"><img id="popupAvatar" src="" alt="" class="w-full h-full object-cover rounded-full border-2 border-slate-950" onerror="this.src='https://placehold.co/150x150/1e293b/ffffff?text=User'"></div><span class="absolute bottom-1 right-1 w-4 h-4 rounded-full bg-emerald-500 border-2 border-slate-950"></span></div>
          <div class="flex-1 min-w-0">
            <h2 id="popupName" class="text-lg font-extrabold text-white truncate">Name</h2>
            <p id="popupHandle" class="text-xs font-semibold text-pink-500">@handle</p>
            <div class="mt-2 flex items-start gap-1.5 text-xs text-slate-300 bg-slate-800/80 px-2.5 py-1.5 rounded-xl"><i data-lucide="map-pin" class="w-3.5 h-3.5 text-rose-500 shrink-0 mt-0.5"></i><span id="popupAddress" class="leading-snug font-medium"></span></div>
          </div>
        </div>
        <div class="bg-gradient-to-r from-pink-500/10 via-purple-500/10 to-amber-500/10 border border-pink-500/20 rounded-2xl p-3">
          <div class="text-[10px] font-bold uppercase tracking-wider text-pink-500 mb-0.5">Live Map Note</div>
          <p id="popupNote" class="text-sm font-semibold text-white italic">"Note"</p>
          <p id="popupBio" class="text-xs text-slate-400 mt-1"></p>
        </div>
        <div class="grid grid-cols-2 gap-2">
          <button onclick="fitNetworkBounds()" class="py-2 px-3 rounded-xl ig-gradient text-white text-xs font-bold shadow flex items-center justify-center gap-1.5"><i data-lucide="share-2" class="w-3.5 h-3.5"></i><span>Fit All</span></button>
          <button onclick="zoomToSelectedPin()" class="py-2 px-3 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold flex items-center justify-center gap-1.5"><i data-lucide="crosshair" class="w-3.5 h-3.5 text-pink-500"></i><span>Center</span></button>
        </div>
        <div>
          <h3 class="text-xs font-bold uppercase tracking-wider text-slate-400 mb-2.5">Network Connections (<span id="popupConnCount">0</span>)</h3>
          <div class="grid grid-cols-4 gap-1 p-1 rounded-xl bg-slate-900 mb-3 text-[11px] font-semibold">
            <button onclick="setPopupConnFilter('all')" data-pfilter="all" class="pfilter-btn py-1.5 rounded-lg bg-slate-800 text-white shadow-sm">All</button>
            <button onclick="setPopupConnFilter('family')" data-pfilter="family" class="pfilter-btn py-1.5 rounded-lg text-slate-400">Family</button>
            <button onclick="setPopupConnFilter('friend')" data-pfilter="friend" class="pfilter-btn py-1.5 rounded-lg text-slate-400">Friends</button>
            <button onclick="setPopupConnFilter('relationship')" data-pfilter="relationship" class="pfilter-btn py-1.5 rounded-lg text-slate-400">Love</button>
          </div>
          <div id="popupConnectionsList" class="space-y-2"></div>
        </div>
      </div>
    </aside>
  </main>

  <!-- PAGE: SEARCH -->
  <section id="page-search" class="page-section hidden flex-1 pt-20 pb-12 px-4 max-w-7xl w-full mx-auto">
    <div class="mb-6"><span class="text-xs font-bold uppercase tracking-wider text-pink-500">Global Directory</span>
      <h2 class="text-2xl sm:text-3xl font-extrabold text-white mt-0.5">Search People & Places</h2>
      <p class="text-xs text-slate-400 mt-1">Click any card to jump to their pin on the map.</p>
      <div class="text-xs font-bold px-3.5 py-2 rounded-2xl bg-pink-500/10 text-pink-500 border border-pink-500/20 self-start inline-block mt-2">Total: <span id="searchPageTotalCount">0</span></div>
    </div>
    <div class="glass-panel rounded-3xl p-4 sm:p-5 mb-6 shadow-xl">
      <div class="flex flex-col sm:flex-row gap-3">
        <div class="relative flex-1"><i data-lucide="search" class="w-5 h-5 text-pink-500 absolute left-4 top-3.5"></i>
          <input type="text" id="directorySearchInput" oninput="renderDirectoryPage()" placeholder="Search name, @handle, address..." class="w-full bg-slate-900/90 border border-slate-700 rounded-2xl pl-12 pr-4 py-3 text-sm text-white placeholder-slate-400 focus:outline-none focus:border-pink-500"></div>
        <select id="directoryRegionFilter" onchange="renderDirectoryPage()" class="bg-slate-900/90 border border-slate-700 rounded-2xl px-4 py-3 text-sm text-slate-200 focus:outline-none focus:border-pink-500">
          <option value="all">All Regions</option></select>
      </div>
    </div>
    <div id="directoryCardsGrid" class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4"></div>
  </section>

  <!-- PAGE: ADD -->
  <section id="page-add" class="page-section hidden flex-1 pt-20 pb-12 px-4 max-w-7xl w-full mx-auto">
    <div class="mb-6"><span class="text-xs font-bold uppercase tracking-wider text-pink-500">Create Profile</span>
      <h2 class="text-2xl sm:text-3xl font-extrabold text-white mt-0.5">Add New Person</h2></div>
    <form onsubmit="handleAddNewPerson(event)" class="grid grid-cols-1 lg:grid-cols-12 gap-6">
      <div class="lg:col-span-7 space-y-5">
        <div class="glass-panel rounded-3xl p-5 sm:p-6 shadow-xl space-y-4">
          <h3 class="text-sm font-bold uppercase tracking-wider text-slate-400 flex items-center gap-2"><i data-lucide="user" class="w-4 h-4 text-pink-500"></i> 1. Identity</h3>
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div><label class="block text-xs font-semibold text-slate-400 mb-1">Full Name *</label>
              <input type="text" id="addName" required class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-pink-500"></div>
            <div><label class="block text-xs font-semibold text-slate-400 mb-1">Username (@handle) *</label>
              <input type="text" id="addHandle" required placeholder="@omar.ben" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-pink-500"></div>
          </div>
          <div><label class="block text-xs font-semibold text-slate-400 mb-1">Profile Picture URL</label>
            <input type="url" id="addAvatarUrl" value="https://images.unsplash.com/photo-1507003211169-0a1dd7228f2d?w=200&h=200&fit=crop&crop=faces" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-pink-500"></div>
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div><label class="block text-xs font-semibold text-slate-400 mb-1">Full Address *</label>
              <input type="text" id="addAddress" required class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-pink-500"></div>
            <div><label class="block text-xs font-semibold text-slate-400 mb-1">City & Country *</label>
              <input type="text" id="addCityCountry" required class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-pink-500"></div>
          </div>
          <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div><label class="block text-xs font-semibold text-slate-400 mb-1">Region</label>
              <select id="addMacroRegion" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-pink-500"></select></div>
            <div><label class="block text-xs font-semibold text-slate-400 mb-1">Live Map Note</label>
              <input type="text" id="addNote" value="New on SocialMap 📍" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-pink-500"></div>
          </div>
          <div><label class="block text-xs font-semibold text-slate-400 mb-1">Short Bio</label>
            <input type="text" id="addBio" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-pink-500"></div>
        </div>
      </div>
      <div class="lg:col-span-5 flex flex-col gap-5">
        <div class="glass-panel rounded-3xl p-5 shadow-xl flex-1 flex flex-col">
          <h3 class="text-sm font-bold uppercase tracking-wider text-slate-400 flex items-center gap-2 mb-3"><i data-lucide="map-pin" class="w-4 h-4 text-rose-500"></i> 2. Pin Location</h3>
          <div id="addPickerMap" class="w-full h-72 sm:h-80 rounded-2xl overflow-hidden border border-slate-700 z-10"></div>
          <div class="grid grid-cols-2 gap-3 mt-3">
            <div><label class="block text-[10px] font-bold uppercase text-slate-400 mb-1">Latitude</label>
              <input type="number" step="any" id="addLat" required value="33.9981" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-xs font-mono text-white"></div>
            <div><label class="block text-[10px] font-bold uppercase text-slate-400 mb-1">Longitude</label>
              <input type="number" step="any" id="addLng" required value="-6.8498" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-xs font-mono text-white"></div>
          </div>
          <button type="submit" class="mt-5 w-full py-3.5 rounded-2xl ig-gradient text-white font-bold text-sm shadow-xl hover:opacity-95 transition flex items-center justify-center gap-2"><i data-lucide="check-circle-2" class="w-4 h-4"></i><span>Save Person</span></button>
        </div>
      </div>
    </form>
  </section>

  <!-- PAGE: MANAGE -->
  <section id="page-manage" class="page-section hidden flex-1 pt-20 pb-12 px-4 max-w-7xl w-full mx-auto">
    <div class="mb-6"><span class="text-xs font-bold uppercase tracking-wider text-pink-500">Administration</span>
      <h2 class="text-2xl sm:text-3xl font-extrabold text-white mt-0.5">Edit & Delete People</h2></div>
    <div class="glass-panel rounded-3xl overflow-hidden shadow-xl border border-slate-800">
      <div class="overflow-x-auto"><table class="w-full text-left border-collapse">
        <thead><tr class="border-b border-slate-800 text-[11px] font-bold uppercase tracking-wider text-slate-400 bg-slate-900/50">
          <th class="py-3.5 px-4">Person</th><th class="py-3.5 px-4">Address & Region</th><th class="py-3.5 px-4">Coordinates</th><th class="py-3.5 px-4 text-right">Actions</th>
        </tr></thead>
        <tbody id="manageUsersTableBody" class="divide-y divide-slate-800/80 text-xs"></tbody>
      </table></div>
    </div>
  </section>
</div>

<!-- EDIT USER MODAL -->
<div id="editUserModal" class="hidden fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-md flex items-center justify-center p-4 overflow-y-auto">
  <div class="glass-panel w-full max-w-2xl rounded-3xl shadow-2xl border border-slate-700 overflow-hidden my-8">
    <div class="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
      <h3 class="text-base font-bold text-white flex items-center gap-2"><i data-lucide="user-cog" class="w-5 h-5 text-pink-500"></i> Edit Person</h3>
      <button onclick="closeEditModal()" class="p-1.5 rounded-full bg-slate-800 hover:bg-rose-500 text-slate-300 hover:text-white transition"><i data-lucide="x" class="w-4 h-4"></i></button>
    </div>
    <form onsubmit="handleSaveEditedUser(event)" class="p-6 space-y-4 max-h-[80vh] overflow-y-auto">
      <input type="hidden" id="editUserId">
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <div><label class="block text-xs font-semibold text-slate-400 mb-1">Full Name</label>
          <input type="text" id="editName" required class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3.5 py-2 text-sm text-white"></div>
        <div><label class="block text-xs font-semibold text-slate-400 mb-1">Username</label>
          <input type="text" id="editHandle" required class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3.5 py-2 text-sm text-white"></div>
      </div>
      <div><label class="block text-xs font-semibold text-slate-400 mb-1">Avatar URL</label>
        <input type="url" id="editAvatar" required class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3.5 py-2 text-sm text-white"></div>
      <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
        <div><label class="block text-xs font-semibold text-slate-400 mb-1">Address</label>
          <input type="text" id="editAddress" required class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3.5 py-2 text-sm text-white"></div>
        <div><label class="block text-xs font-semibold text-slate-400 mb-1">City & Country</label>
          <input type="text" id="editCityCountry" required class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3.5 py-2 text-sm text-white"></div>
      </div>
      <div class="grid grid-cols-3 gap-3">
        <div><label class="block text-xs font-semibold text-slate-400 mb-1">Region</label>
          <select id="editMacroRegion" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-sm text-white"></select></div>
        <div><label class="block text-xs font-semibold text-slate-400 mb-1">Lat</label>
          <input type="number" step="any" id="editLat" required class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-sm text-white font-mono"></div>
        <div><label class="block text-xs font-semibold text-slate-400 mb-1">Lng</label>
          <input type="number" step="any" id="editLng" required class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-sm text-white font-mono"></div>
      </div>
      <div><label class="block text-xs font-semibold text-slate-400 mb-1">Note</label>
        <input type="text" id="editNote" class="w-full bg-slate-900 border border-slate-700 rounded-xl px-3.5 py-2 text-sm text-white"></div>
      <div class="pt-4 flex justify-end gap-2">
        <button type="button" onclick="closeEditModal()" class="px-4 py-2.5 rounded-xl bg-slate-800 text-xs font-semibold text-slate-300">Cancel</button>
        <button type="submit" class="px-5 py-2.5 rounded-xl ig-gradient text-white text-xs font-bold shadow-lg">Save Changes</button>
      </div>
    </form>
  </div>
</div>

<!-- DELETE CONFIRM MODAL -->
<div id="deleteConfirmModal" class="hidden fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-md flex items-center justify-center p-4">
  <div class="glass-panel w-full max-w-sm rounded-3xl p-6 border border-rose-500/30 shadow-2xl text-center">
    <div class="w-12 h-12 rounded-2xl bg-rose-500/15 text-rose-500 flex items-center justify-center mx-auto mb-3"><i data-lucide="trash-2" class="w-6 h-6"></i></div>
    <h3 class="text-base font-bold text-white">Delete Person?</h3>
    <p id="deleteConfirmText" class="text-xs text-slate-400 mt-1.5">This will remove the person and all their connections.</p>
    <div class="grid grid-cols-2 gap-2.5 mt-5">
      <button onclick="closeDeleteModal()" class="py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-200">Cancel</button>
      <button id="confirmDeleteBtn" class="py-2.5 rounded-xl bg-rose-600 hover:bg-rose-500 text-xs font-bold text-white shadow">Yes, Delete</button>
    </div>
  </div>
</div>

<!-- TOAST -->
<div id="toast" class="fixed bottom-6 right-6 z-50 pointer-events-none opacity-0 transition-opacity duration-300">
  <div class="glass-panel px-4 py-2.5 rounded-2xl shadow-2xl text-xs font-semibold text-white bg-slate-900/95 border border-pink-500/40 flex items-center gap-2">
    <i data-lucide="sparkles" class="w-4 h-4 text-pink-400"></i><span id="toastMessage">Ready</span>
  </div>
</div>

<script>
// ───────────── Globals ─────────────
var REGIONS = __REGIONS__, CONN_TYPES = __CONNTYPES__;
var S = { token: localStorage.getItem('sp_t'), email: localStorage.getItem('sp_e') };
var MAP=null, MK=null, LAYER=null, PICKMAP=null, PICKMK=null;
var PEOPLE = [], RES = [], FILTER = 'all', SELECTED = null, EDIT_ID = null, DEL_ID = null;

// ───────────── Helpers ─────────────
function $(id){ return document.getElementById(id); }
function esc(s){ return String(s==null?'':s).replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]}); }
function toast(m, err){
  var t = $('toast'); $('toastMessage').textContent = m;
  t.style.opacity = '1';
  t.querySelector('div').className = 'glass-panel px-4 py-2.5 rounded-2xl shadow-2xl text-xs font-semibold text-white border flex items-center gap-2 ' + (err?'bg-rose-900/95 border-rose-500/40':'bg-slate-900/95 border-pink-500/40');
  clearTimeout(toast.h); toast.h = setTimeout(function(){ t.style.opacity='0'; }, 3500);
}
function api(path, method, body){
  return fetch(path, {
    method: method||'GET',
    headers: { 'Content-Type':'application/json', 'Authorization':'Bearer '+(S.token||'') },
    body: body ? JSON.stringify(body) : undefined
  }).then(function(r){ return r.json().then(function(d){ if(!d.ok) throw new Error(d.error||'Error'); return d; }); });
}
function avatarOf(p){ return p.avatar || 'https://placehold.co/150x150/1e293b/ffffff?text='+encodeURIComponent(p.name||'?'); }
function initIcons(){ if(window.lucide) lucide.createIcons(); }
function saveSession(d){ S={token:d.token, email:d.email}; localStorage.setItem('sp_t',d.token); localStorage.setItem('sp_e',d.email); }
function clearSession(){ S={token:null,email:null}; localStorage.removeItem('sp_t'); localStorage.removeItem('sp_e'); }

// ───────────── Auth ─────────────
function switchAuthTab(k){
  $('loginForm').classList.toggle('hidden', k!=='login');
  $('registerForm').classList.toggle('hidden', k!=='register');
  $('tabLoginBtn').className = k==='login' ? 'py-2 rounded-xl bg-slate-800 text-white shadow transition' : 'py-2 rounded-xl text-slate-400 hover:text-white transition';
  $('tabRegisterBtn').className = k==='register' ? 'py-2 rounded-xl bg-slate-800 text-white shadow transition' : 'py-2 rounded-xl text-slate-400 hover:text-white transition';
  initIcons();
}
function handleLogin(e){
  e.preventDefault();
  api('/api/login','POST',{ email:$('loginEmail').value.trim(), password:$('loginPassword').value })
    .then(function(d){ saveSession(d); enterApp(); })
    .catch(function(x){ toast(x.message, true); });
}
function handleRegister(e){
  e.preventDefault();
  api('/api/register','POST',{ name:$('regFullName').value.trim(), email:$('regEmail').value.trim(), password:$('regPassword').value })
    .then(function(d){ saveSession(d); enterApp(); })
    .catch(function(x){ toast(x.message, true); });
}
function quickDemo(){
  // إنشاء حساب تجريبي فوري
  var email = 'demo'+Math.floor(Math.random()*9999)+'@socialpulse.local';
  api('/api/register','POST',{ name:'Demo User', email:email, password:'demo1234' })
    .then(function(d){ saveSession(d); enterApp(); })
    .catch(function(){
      api('/api/login','POST',{ email:email, password:'demo1234' })
        .then(function(d){ saveSession(d); enterApp(); })
        .catch(function(x){ toast(x.message, true); });
    });
}
function handleLogout(){
  api('/api/logout','POST').catch(function(){}).then(function(){ clearSession(); location.reload(); });
}

// ───────────── App lifecycle ─────────────
function enterApp(){
  $('authScreen').classList.add('hidden');
  $('appShell').classList.remove('hidden');
  $('currentUserEmail').textContent = S.email || '';
  loadPeople().then(function(){ switchPage('map'); });
  initIcons();
}
function switchPage(name){
  ['map','search','add','manage'].forEach(function(n){
    var el = $('page-'+n); if(el) el.classList.toggle('hidden', n!==name);
  });
  document.querySelectorAll('.nav-tab').forEach(function(b){
    var on = b.getAttribute('data-nav')===name;
    b.className = 'nav-tab px-3 py-1.5 rounded-xl text-xs font-semibold flex items-center gap-1.5 transition ' + (on?'bg-white text-slate-900 shadow':'text-slate-400 hover:text-white');
  });
  if(name==='map' && MAP) setTimeout(function(){ MAP.invalidateSize(); }, 100);
  if(name==='search') renderDirectoryPage();
  if(name==='manage') renderManageTable();
  if(name==='add') initPicker();
  initIcons();
}

// ───────────── Map ─────────────
function initMainMap(){
  if(MAP) return;
  MAP = L.map('mainMap').setView([31.79,-7.09], 5);
  L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
    maxZoom: 19, attribution: '&copy; OpenStreetMap &copy; CARTO'
  }).addTo(MAP);
  LAYER = L.featureGroup().addTo(MAP);
  renderMarkers();
}
function makePin(p){
  var html = '<div class="ig-marker-wrapper" data-pin="'+p.id+'">' +
    (p.note?'<div class="ig-note-bubble">'+esc(p.note.slice(0,40))+'</div>':'') +
    '<div class="w-[44px] h-[44px] rounded-full ig-ring-thick shadow-xl">' +
    '<img src="'+esc(avatarOf(p))+'" class="w-full h-full object-cover rounded-full border-2 border-slate-950" onerror="this.src=\'https://placehold.co/100x100/1e293b/ffffff?text=U\'">' +
    '</div></div>';
  return L.divIcon({ className:'', html:html, iconSize:[44,44], iconAnchor:[22,50] });
}
function renderMarkers(){
  if(!LAYER) return;
  LAYER.clearLayers();
  PEOPLE.forEach(function(p){
    if(typeof p.lat!=='number' || typeof p.lng!=='number') return;
    L.marker([p.lat, p.lng], { icon: makePin(p) })
      .on('click', function(){ openProfile(p.id); })
      .addTo(LAYER);
  });
  $('navDbCount').textContent = PEOPLE.length + ' People';
  $('searchPageTotalCount').textContent = PEOPLE.length;
}
function resetMainMapView(){ if(MAP) MAP.setView([20,0], 2); }
function cityXY(){ return [31.79,-7.09]; }

// ───────────── Profile popup ─────────────
function openProfile(id){
  var p = PEOPLE.filter(function(x){return x.id===id})[0];
  if(!p) return;
  SELECTED = p;
  $('popupAvatar').src = avatarOf(p);
  $('popupName').textContent = p.name;
  $('popupHandle').textContent = '@' + (p.handle||'user');
  $('popupAddress').textContent = p.address + ', ' + p.cityCountry;
  $('popupNote').textContent = '"' + (p.note||'—') + '"';
  $('popupBio').textContent = p.bio||'';
  $('popupRegionBadge').textContent = p.region||'Region';
  var conns = (p.connections||[]).map(function(c){
    return Object.assign({}, c, { person: PEOPLE.filter(function(x){return x.id===c.target})[0] });
  }).filter(function(c){return c.person});
  $('popupConnCount').textContent = conns.length;
  renderPopupConnections(conns);
  $('profilePopup').classList.remove('hidden');
  $('networkLegendBanner').classList.remove('hidden');
  $('legendFocusName').textContent = p.name;
  if(MAP) MAP.setView([p.lat, p.lng], 12);
  initIcons();
}
function renderPopupConnections(conns){
  var f = FILTER==='all' ? conns : conns.filter(function(c){return c.type===FILTER});
  var el = $('popupConnectionsList');
  if(!f.length){ el.innerHTML = '<p class="text-xs text-slate-400 italic">No connections.</p>'; return; }
  el.innerHTML = f.map(function(c){
    var color = c.type==='family'?'amber-400':c.type==='friend'?'sky-400':'rose-500';
    return '<div class="flex items-center gap-2 p-2 rounded-xl bg-slate-800/60 hover:bg-slate-800 cursor-pointer" onclick="openProfile(\''+c.target+'\')">'+
      '<img src="'+esc(avatarOf(c.person))+'" class="w-9 h-9 rounded-full object-cover">'+
      '<div class="flex-1 min-w-0"><div class="text-xs font-bold text-white truncate">'+esc(c.person.name)+'</div>'+
      '<div class="text-[10px] text-'+color+' font-semibold">'+c.type+'</div></div></div>';
  }).join('');
}
function setPopupConnFilter(t){
  FILTER = t;
  document.querySelectorAll('.pfilter-btn').forEach(function(b){
    var on = b.getAttribute('data-pfilter')===t;
    b.className = 'pfilter-btn py-1.5 rounded-lg ' + (on?'bg-slate-800 text-white shadow-sm':'text-slate-400');
  });
  if(SELECTED) openProfile(SELECTED.id);
}
function closeProfilePopup(){
  $('profilePopup').classList.add('hidden');
  $('networkLegendBanner').classList.add('hidden');
  SELECTED = null;
}
function fitNetworkBounds(){ if(SELECTED && MAP) MAP.setView([SELECTED.lat, SELECTED.lng], 11); }
function zoomToSelectedPin(){ if(SELECTED && MAP) MAP.setView([SELECTED.lat, SELECTED.lng], 15); }

// ───────────── Search / directory ─────────────
function renderDirectoryPage(){
  if(!$('directoryCardsGrid')) return;
  var q = ($('directorySearchInput').value||'').toLowerCase();
  var reg = $('directoryRegionFilter').value;
  var f = PEOPLE.filter(function(p){
    if(reg!=='all' && p.region!==reg) return false;
    if(!q) return true;
    return (p.name||'').toLowerCase().includes(q) ||
           (p.handle||'').toLowerCase().includes(q) ||
           (p.address||'').toLowerCase().includes(q) ||
           (p.cityCountry||'').toLowerCase().includes(q);
  });
  $('directoryCardsGrid').innerHTML = f.length ? f.map(function(p){
    return '<div class="glass-panel rounded-2xl p-4 cursor-pointer hover:border-pink-500/50 transition" onclick="switchPage(\'map\');openProfile(\''+p.id+'\')">'+
      '<div class="flex items-center gap-3">'+
      '<div class="w-14 h-14 rounded-full ig-ring-thick shrink-0"><img src="'+esc(avatarOf(p))+'" class="w-full h-full object-cover rounded-full border-2 border-slate-950"></div>'+
      '<div class="min-w-0"><div class="text-sm font-bold text-white truncate">'+esc(p.name)+'</div>'+
      '<div class="text-xs text-pink-500">@'+esc(p.handle||'')+'</div>'+
      '<div class="text-[11px] text-slate-400 truncate">'+esc(p.cityCountry||'')+'</div></div></div></div>';
  }).join('') : '<p class="text-xs text-slate-400 italic col-span-3">No results.</p>';
  initIcons();
}

// ───────────── Add person ─────────────
function initPicker(){
  if(PICKMAP) return;
  PICKMAP = L.map('addPickerMap').setView([33.9981,-6.8498], 12);
  L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
    maxZoom:19, attribution:'&copy; OpenStreetMap &copy; CARTO'
  }).addTo(PICKMAP);
  function upd(lat,lng){
    $('addLat').value = lat.toFixed(6);
    $('addLng').value = lng.toFixed(6);
    if(PICKMK) PICKMK.setLatLng([lat,lng]);
    else PICKMK = L.marker([lat,lng]).addTo(PICKMAP);
  }
  PICKMAP.on('click', function(e){ upd(e.latlng.lat, e.latlng.lng); });
  upd(33.9981,-6.8498);
}
function handleAddNewPerson(e){
  e.preventDefault();
  var body = {
    name: $('addName').value.trim(),
    handle: $('addHandle').value.trim().replace(/^@/,''),
    avatar: $('addAvatarUrl').value.trim(),
    address: $('addAddress').value.trim(),
    cityCountry: $('addCityCountry').value.trim(),
    region: $('addMacroRegion').value,
    lat: parseFloat($('addLat').value),
    lng: parseFloat($('addLng').value),
    note: $('addNote').value.trim(),
    bio: $('addBio').value.trim(),
    connections: []
  };
  api('/api/people','POST',body
