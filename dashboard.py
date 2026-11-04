"""Web dashboard for the anti-raid bot. Discord login, signed-cookie sessions, no database.

Render env vars needed:
  DASHBOARD_URL         https://your-service.onrender.com   (no trailing slash)
  DASHBOARD_SECRET      any long random string (signs login cookies)
  DISCORD_CLIENT_SECRET Developer Portal > your app > OAuth2 > Client Secret
Also add  <DASHBOARD_URL>/dashboard/callback  under OAuth2 > Redirects in the Developer Portal.
Without these three variables the dashboard stays off and the bot runs as before.

Who gets in: anyone with Manage Server in a server the bot is in (checked live on every request),
plus the bot owner (BOT_OWNER_ID) everywhere.
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from collections import defaultdict, deque
from datetime import datetime
from urllib.parse import urlencode

import aiohttp
import discord
from aiohttp import web

BASE = os.environ.get("DASHBOARD_URL", "").rstrip("/")
SECRET = os.environ.get("DASHBOARD_SECRET", "").encode()
CLIENT_SECRET = os.environ.get("DISCORD_CLIENT_SECRET", "")
WEEK = 7 * 86400

events = defaultdict(lambda: deque(maxlen=60))  # guild_id -> recent threat-log entries (memory only)


def record(guild_id, title, description):
    """Called from the bot's threat() so every threat-log post also shows up in the dashboard feed."""
    clean = lambda s: str(s).replace("*", "").replace("`", "")
    events[guild_id].appendleft({"t": time.time(), "title": clean(title), "text": clean(description)[:300]})


def _sign(data):
    raw = base64.urlsafe_b64encode(json.dumps(data).encode()).decode()
    return raw + "." + hmac.new(SECRET, raw.encode(), hashlib.sha256).hexdigest()


def _read(token):
    try:
        raw, sig = token.rsplit(".", 1)
        good = hmac.new(SECRET, raw.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig.encode(), good.encode()):
            return None
        data = json.loads(base64.urlsafe_b64decode(raw))
        return data if data["exp"] > time.time() else None
    except Exception:
        return None


def setup(app, bot, ns):
    """Register dashboard routes on the bot's aiohttp app. `ns` = the bot module's globals()."""
    if not (BASE and SECRET and CLIENT_SECRET):
        logging.warning("Dashboard off: set DASHBOARD_URL, DASHBOARD_SECRET and DISCORD_CLIENT_SECRET")
        return
    secure = BASE.startswith("https")
    redirect = BASE + "/dashboard/callback"

    def set_cookie(resp, name, val, age):
        resp.set_cookie(name, val, max_age=age, httponly=True, secure=secure, samesite="Lax", path="/")

    def allowed(uid, guild):
        if uid == ns["BOT_OWNER_ID"]:
            return True
        m = guild.get_member(uid)
        return bool(m and m.guild_permissions.manage_guild)

    def guarded(fn):
        async def inner(req):
            s = _read(req.cookies.get("ds", ""))
            if not s:
                return web.json_response({"error": "login"}, status=401)
            if req.method == "POST" and req.headers.get("X-Dash") != "1":
                return web.json_response({"error": "bad request"}, status=403)
            guild = None
            if "gid" in req.match_info:
                guild = bot.get_guild(int(req.match_info["gid"]))
                if not guild or not allowed(s["uid"], guild):
                    return web.json_response({"error": "unknown server"}, status=404)
            return await fn(req, s, guild)
        return inner

    # ---- login flow ----
    async def login(req):
        st = secrets.token_urlsafe(16)
        r = web.HTTPFound("https://discord.com/oauth2/authorize?" + urlencode({
            "client_id": os.environ.get("DISCORD_CLIENT_ID") or bot.user.id, "redirect_uri": redirect,
            "response_type": "code", "scope": "identify", "state": st, "prompt": "none"}))
        set_cookie(r, "dst", st, 600)
        raise r

    async def callback(req):
        state, code = req.query.get("state", ""), req.query.get("code")
        if not code or not hmac.compare_digest(state.encode(), req.cookies.get("dst", "x").encode()):
            raise web.HTTPFound("/dashboard")
        async with aiohttp.ClientSession() as http:
            async with http.post("https://discord.com/api/oauth2/token", data={
                    "client_id": os.environ.get("DISCORD_CLIENT_ID") or bot.user.id,
                    "client_secret": CLIENT_SECRET, "grant_type": "authorization_code",
                    "code": code, "redirect_uri": redirect}) as r:
                tok = await r.json()
            if "access_token" not in tok:
                raise web.HTTPFound("/dashboard")
            async with http.get("https://discord.com/api/users/@me",
                                headers={"Authorization": "Bearer " + tok["access_token"]}) as r:
                me = await r.json()
        resp = web.HTTPFound("/dashboard")
        set_cookie(resp, "ds", _sign({"uid": int(me["id"]), "name": me.get("global_name") or me["username"],
                                      "exp": time.time() + WEEK}), WEEK)
        resp.del_cookie("dst")
        raise resp

    async def logout(req):
        resp = web.HTTPFound("/dashboard")
        resp.del_cookie("ds")
        raise resp

    async def page(req):
        return web.Response(text=PAGE, content_type="text/html", headers={"Cache-Control": "no-store"})

    # ---- API ----
    def member_name(guild, uid):
        m = guild.get_member(uid)
        return m.display_name if m else str(uid)

    def status(guild):
        g = ns["gcfg"](guild.id)
        lc = ns["get_log_channel"](guild)
        return {"enabled": g["enabled"], "locked": len(g["locked"]), "log_channel": str(lc.id) if lc else None,
                "events": list(events[guild.id])}

    def is_owner(uid, guild):
        return uid == ns["BOT_OWNER_ID"] or uid == guild.owner_id

    @guarded
    async def me(req, s, _):
        gs = [g for g in bot.guilds if allowed(s["uid"], g)]
        return web.json_response({"name": s["name"], "guilds": [{"id": str(g.id), "name": g.name} for g in gs],
                                  "changelog": [{"title": t, "items": i} for t, i in ns["CHANGELOG"]]})

    @guarded
    async def detail(req, s, guild):
        g = ns["gcfg"](guild.id)
        d = status(guild)
        d.update({
            "name": guild.name, "members": guild.member_count,
            "channels": [{"id": str(c.id), "name": c.name} for c in guild.text_channels],
            "prefix": g.get("prefix") or ns["PREFIX"], "exempt_staff": g["exempt_staff"],
            "trusted": [{"id": str(u), "name": member_name(guild, u)} for u in g["trusted"]],
            "counts": {"warned": len(g["warns"]), "blacklisted": len(g["blacklist"]),
                       "quarantined": len(g["quarantined"])},
            "limits": [
                f"Invites: {ns['INVITE_LIMIT']} in {ns['INVITE_WINDOW']}s",
                f"Flood: {ns['FLOOD_LIMIT']} msgs in {ns['FLOOD_WINDOW']}s",
                f"Duplicates: {ns['DUP_LIMIT']} in {ns['DUP_WINDOW']}s",
                f"Mentions: {ns['MENTION_LIMIT']} per message",
                f"Join raid: {ns['JOIN_LIMIT']} joins in {ns['JOIN_WINDOW']}s",
                f"Auto-mute: {ns['MUTE_MINUTES']} min"],
        })
        d["owner"] = is_owner(s["uid"], guild)
        if d["owner"]:  # Nuke Guard: same owner-only rule as /antinuke
            cfgd = await ns["get_guild_settings"](guild.id)
            inc = (await ns["_load"](guild.id))["incidents"][-10:][::-1]
            d["nuke"] = {"enabled": cfgd["enabled"], "incidents": [{
                "t": datetime.fromisoformat(i["created_at"]).timestamp(),
                "title": i["outcome"].get("label") or i["action"],
                "text": f"{member_name(guild, int(i['executor_id']))} · {i['event_count']}/{i['threshold']} in "
                        f"{i['window_seconds']}s · roles stripped {i['outcome'].get('rolesRemoved', 0)}"
                        f" · reverted {i['outcome'].get('reverted', 0)} · "
                        f"{'banned' if i['outcome'].get('banned') else 'not banned'}"}
                for i in inc if "rolesRemoved" in i["outcome"]]}
        return web.json_response(d)

    @guarded
    async def scan(req, s, guild):
        if not is_owner(s["uid"], guild):
            return web.json_response({"error": "owner only"}, status=403)
        return web.json_response(await ns["scan_data"](guild))

    @guarded
    async def nuke(req, s, guild):
        if not is_owner(s["uid"], guild):
            return web.json_response({"error": "owner only"}, status=403)
        on = bool((await req.json()).get("value"))
        await ns["set_guild_enabled"](guild.id, on)
        await ns["threat"](guild, "🛡️ Nuke Guard " + ("enabled" if on else "disabled"),
                           f"By **{s['name']}** via the dashboard.",
                           color=discord.Color.green() if on else discord.Color.orange())
        return web.json_response({"enabled": on})

    @guarded
    async def state(req, s, guild):
        return web.json_response(status(guild))

    @guarded
    async def set_enabled(req, s, guild):
        on = bool((await req.json()).get("value"))
        g = ns["gcfg"](guild.id)
        g["enabled"] = on
        ns["save_config"]()
        extra = ""
        if not on and g["locked"]:
            extra = f" Lockdown lifted ({await ns['lift_lockdown'](guild)} channel(s) restored)."
        await ns["threat"](guild, "🟢 Anti-raid enabled" if on else "🔴 Anti-raid disabled",
                           f"By **{s['name']}** via the dashboard.{extra}",
                           color=discord.Color.green() if on else discord.Color.orange())
        return web.json_response(status(guild))

    @guarded
    async def set_lockdown(req, s, guild):
        on = bool((await req.json()).get("value"))
        if on:
            n = await ns["lockdown_guild"](guild, f"Dashboard lockdown by {s['name']}")
            await ns["threat"](guild, "🔒 Manual lockdown", f"By **{s['name']}** via the dashboard. **{n}** channel(s) locked.",
                               color=discord.Color.dark_red())
        else:
            n = await ns["lift_lockdown"](guild)
            await ns["threat"](guild, "🔓 Lockdown lifted", f"By **{s['name']}** via the dashboard. **{n}** channel(s) restored.",
                               color=discord.Color.green())
        return web.json_response(status(guild))

    @guarded
    async def settings(req, s, guild):
        body = await req.json()
        g = ns["gcfg"](guild.id)
        cid = str(body.get("log_channel", ""))
        if cid.isdigit() and any(c.id == int(cid) for c in guild.text_channels):
            g["log_channel"] = int(cid)
        pfx = str(body.get("prefix", "")).strip()
        if 0 < len(pfx) <= 5 and " " not in pfx:
            g["prefix"] = None if pfx == ns["PREFIX"] else pfx
        g["exempt_staff"] = bool(body.get("exempt_staff"))
        ns["save_config"]()
        return web.json_response({"ok": True})

    @guarded
    async def trusted(req, s, guild):
        body = await req.json()
        g = ns["gcfg"](guild.id)
        for key in ("add", "remove"):
            v = str(body.get(key, "")).strip()
            if v.isdigit():
                uid = int(v)
                if key == "add" and uid not in g["trusted"]:
                    g["trusted"].append(uid)
                elif key == "remove" and uid in g["trusted"]:
                    g["trusted"].remove(uid)
        ns["save_config"]()
        return web.json_response([{"id": str(u), "name": member_name(guild, u)} for u in g["trusted"]])

    r = app.router
    r.add_get("/dashboard", page)
    r.add_get("/dashboard/login", login)
    r.add_get("/dashboard/callback", callback)
    r.add_get("/dashboard/logout", logout)
    r.add_get("/api/me", me)
    r.add_get(r"/api/guild/{gid:\d+}", detail)
    r.add_get(r"/api/guild/{gid:\d+}/state", state)
    r.add_get(r"/api/guild/{gid:\d+}/scan", scan)
    r.add_post(r"/api/guild/{gid:\d+}/nuke", nuke)
    r.add_post(r"/api/guild/{gid:\d+}/enabled", set_enabled)
    r.add_post(r"/api/guild/{gid:\d+}/lockdown", set_lockdown)
    r.add_post(r"/api/guild/{gid:\d+}/settings", settings)
    r.add_post(r"/api/guild/{gid:\d+}/trusted", trusted)
    logging.info("Dashboard ready at %s/dashboard", BASE)


PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Anti-raid · control panel</title>
<style>
:root{color-scheme:dark light;--bg:#0a0e1a;--card:#111832;--card2:#171f40;--ink:#e8ecff;--mut:#8e9ac4;--line:#232c4d;--acc:#7c8cff;--accfg:#0a0e1a;--ok:#3ddc97;--bad:#ff5d73;--warn:#ffb454;--grid:rgba(124,140,255,.07);--glow:rgba(124,140,255,.16)}
@media(prefers-color-scheme:light){:root{--bg:#f1f3fb;--card:#fff;--card2:#f5f7ff;--ink:#121833;--mut:#5d6890;--line:#dfe4f3;--acc:#4a58e8;--accfg:#fff;--ok:#0f8a5b;--bad:#d1243d;--warn:#b86e00;--grid:rgba(74,88,232,.06);--glow:rgba(74,88,232,.12)}}
*{box-sizing:border-box}
body{margin:0;color:var(--ink);font:15px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;background:radial-gradient(900px 420px at 70% -10%,var(--glow),transparent 70%),linear-gradient(var(--grid) 1px,transparent 1px) 0 0/34px 34px,linear-gradient(90deg,var(--grid) 1px,transparent 1px) 0 0/34px 34px,var(--bg);background-attachment:fixed}
a{color:var(--acc)}h1,h2{margin:0;letter-spacing:-.02em}h2{font-size:15px;margin-bottom:10px}
.mut{color:var(--mut);font-size:13px}.mono{font-family:ui-monospace,Menlo,monospace;font-size:12.5px}
.layout{display:grid;grid-template-columns:230px 1fr;min-height:100vh}
aside{position:sticky;top:0;height:100vh;padding:20px 14px;border-right:1px solid var(--line);display:flex;flex-direction:column;gap:18px;background:color-mix(in srgb,var(--bg) 70%,transparent);backdrop-filter:blur(8px)}
.brand b{display:block;font-size:19px;letter-spacing:-.03em}.brand small{color:var(--mut)}
nav{display:flex;flex-direction:column;gap:4px;overflow:auto;flex:1}
nav button{display:flex;align-items:center;gap:10px;text-align:left;background:transparent;border:1px solid transparent;color:var(--ink);border-radius:10px;padding:8px 10px;cursor:pointer;font:inherit}
nav button i{font-style:normal;width:28px;height:28px;border-radius:8px;display:grid;place-items:center;background:var(--card2);border:1px solid var(--line);font-weight:700;flex:none}
nav button span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
nav button.on{background:var(--card);border-color:var(--acc)}nav button.on i{background:var(--acc);color:var(--accfg);border-color:var(--acc)}
.me{display:flex;flex-direction:column;font-size:13px;color:var(--mut)}
main{padding:22px;padding-bottom:calc(40px + env(safe-area-inset-bottom,0px));max-width:1100px;width:100%}
.hero{--st:var(--mut);display:grid;grid-template-columns:auto 1fr auto;gap:16px 20px;align-items:center;background:linear-gradient(135deg,var(--card),var(--card2));border:1px solid var(--line);border-left:4px solid var(--st);border-radius:16px;padding:20px;margin-bottom:14px}
.hero.armed{--st:var(--ok)}.hero.locked{--st:var(--bad)}.hero.idle{--st:var(--warn)}
.ring{width:64px;height:64px;border-radius:50%;display:grid;place-items:center;font-size:28px;border:3px solid var(--st);box-shadow:0 0 0 7px color-mix(in srgb,var(--st) 16%,transparent)}
.hero.locked .ring{animation:pulse 1.8s ease-in-out infinite}
@keyframes pulse{50%{box-shadow:0 0 0 14px color-mix(in srgb,var(--st) 4%,transparent)}}
@media(prefers-reduced-motion:reduce){.hero.locked .ring{animation:none}}
.hd h1{font-size:24px}.hd p{margin:2px 0 0;color:var(--st);font-weight:600}
.ctl{display:flex;gap:14px;align-items:center;flex-wrap:wrap}
.sw{display:flex;align-items:center;gap:10px;font-weight:600}
.switch{width:48px;height:28px;border-radius:99px;border:1px solid var(--line);background:var(--card2);padding:2px;cursor:pointer;position:relative;transition:background .15s}
.switch i{display:block;width:22px;height:22px;border-radius:50%;background:var(--mut);transition:transform .15s,background .15s}
.switch.on{background:color-mix(in srgb,var(--ok) 30%,var(--card2));border-color:var(--ok)}.switch.on i{transform:translateX(20px);background:var(--ok)}
.tiles{grid-column:1/-1;display:grid;grid-template-columns:repeat(4,1fr);gap:10px}
.tiles div{background:color-mix(in srgb,var(--bg) 55%,transparent);border:1px solid var(--line);border-radius:12px;padding:10px 14px;color:var(--mut);font-size:13px}
.tiles b{display:block;font:700 24px/1.2 ui-monospace,Menlo,monospace;color:var(--ink)}
.grid{display:grid;grid-template-columns:1.35fr 1fr;gap:14px;align-items:start}.col{display:flex;flex-direction:column;gap:14px;min-width:0}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:18px}
.row{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:center}
button,.btn{font:inherit;font-weight:600;border:1px solid var(--acc);background:var(--acc);color:var(--accfg);border-radius:10px;padding:8px 14px;cursor:pointer;text-decoration:none;display:inline-block}
button.alt{background:transparent;color:var(--acc)}button.danger{background:var(--bad);border-color:var(--bad);color:#fff}button:disabled{opacity:.5}
input[type=text],select{font:inherit;color:var(--ink);background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:8px 11px;max-width:100%}
input:focus,select:focus,button:focus-visible{outline:2px solid var(--acc);outline-offset:1px}
label.f{display:block;margin:12px 0 5px;font-size:13px;color:var(--mut)}
.ev{border-left:3px solid var(--acc);background:var(--card2);border-radius:0 10px 10px 0;padding:8px 12px;margin-bottom:8px;overflow-wrap:anywhere}
.ev.bad{border-color:var(--bad)}.ev.ok{border-color:var(--ok)}.ev.warn{border-color:var(--warn)}
.ev time{float:right;color:var(--mut);font:12px ui-monospace,Menlo,monospace;margin-left:10px}
.chips{display:flex;gap:6px;flex-wrap:wrap}.chip{background:var(--card2);border:1px solid var(--line);border-radius:99px;padding:3px 4px 3px 12px;font-size:13px}
.chip button{border:0;background:transparent;color:var(--bad);padding:0 8px}
.pill{display:inline-block;background:var(--card2);border:1px solid var(--line);border-radius:99px;padding:2px 10px;font-size:12.5px;margin:0 6px 6px 0}.pill.bad{color:var(--bad);border-color:var(--bad)}
details{border-top:1px solid var(--line);padding:8px 0}details:first-of-type{border-top:0}summary{cursor:pointer}ul{margin:6px 0 2px;padding-left:20px}
.login{max-width:380px;margin:14vh auto 0;text-align:center}.login .ring{margin:0 auto 14px;--st:var(--acc)}
@media(max-width:820px){.layout{grid-template-columns:1fr}
 aside{position:sticky;z-index:5;height:auto;flex-direction:row;align-items:center;padding:10px 12px;border-right:0;border-bottom:1px solid var(--line);gap:10px}
 .brand small,.me span{display:none}nav{flex-direction:row;overflow-x:auto}nav button{flex:none}.me{flex:none}
 main{padding:14px;padding-bottom:calc(40px + env(safe-area-inset-bottom,0px))}.grid{grid-template-columns:1fr}
 .hero{grid-template-columns:auto 1fr}.ctl{grid-column:1/-1}.tiles{grid-template-columns:repeat(2,1fr)}}
</style></head><body><div id="app"></div>
<script>
const $=s=>document.querySelector(s),app=$('#app');let ME,G,gid,timer,scanCache='';
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const kind=t=>/🚨|🔒|🛡️|⚠️|🔴/.test(t)?'bad':/🟢|🔓|📋|✅/.test(t)?'ok':'';
async function api(p,body){const r=await fetch(p,body?{method:'POST',headers:{'Content-Type':'application/json','X-Dash':'1'},body:JSON.stringify(body)}:{});
 if(r.status===401)throw{login:1};const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||r.status);return j}
function loginView(){app.innerHTML='<div class="card login"><div class="ring">🛡️</div><h1>Anti-raid control panel</h1><p class="mut">Sign in with the Discord account you moderate with.</p><a class="btn" href="/dashboard/login">Sign in with Discord</a></div>'}
async function init(){try{ME=await api('/api/me')}catch(e){return loginView()}
 if(!ME.guilds.length){app.innerHTML='<div class="card login"><div class="ring">🫥</div><h2>No servers yet</h2><p class="mut">You need Manage Server in a server the bot has joined.</p><a href="/dashboard/logout">Sign out</a></div>';return}
 gid=(ME.guilds.find(g=>g.id===location.hash.slice(1))||ME.guilds[0]).id;await load()}
async function load(){G=await api('/api/guild/'+gid);location.hash=gid;shell();status();feed();sec();trust();clearInterval(timer);
 timer=setInterval(async()=>{if(document.hidden)return;try{Object.assign(G,await api(`/api/guild/${gid}/state`));status();feed()}catch(e){if(e.login)loginView()}},10000)}
function shell(){const nav=ME.guilds.map(g=>`<button data-act="tab" data-id="${g.id}" class="${g.id===gid?'on':''}"><i>${esc(([...g.name][0]||'?').toUpperCase())}</i><span>${esc(g.name)}</span></button>`).join('');
 const chans=G.channels.map(c=>`<option value="${c.id}" ${c.id===G.log_channel?'selected':''}>#${esc(c.name)}</option>`).join('');
 const log=ME.changelog.map((c,i)=>`<details ${i===ME.changelog.length-1?'open':''}><summary><b>Update ${i+1} — ${esc(c.title)}</b></summary><ul>${c.items.map(x=>`<li>${esc(x).replace(/`([^`]+)`/g,'<span class="mono">$1</span>')}</li>`).join('')}</ul></details>`).join('');
 app.innerHTML=`<div class="layout"><aside><div class="brand"><b>Anti-raid</b><small>control panel</small></div><nav>${nav}</nav>
 <div class="me"><span>${esc(ME.name)}</span><a href="/dashboard/logout">Sign out</a></div></aside>
 <main><section id="status"></section><div class="grid"><div class="col">
  <section class="card"><h2>Threat feed</h2><div id="feed"></div></section><section class="card" id="sec"></section></div>
 <div class="col"><section class="card"><h2>Settings</h2>
  <label class="f" for="logch">Threat-log channel</label><select id="logch"><option value="">(none)</option>${chans}</select>
  <label class="f" for="pfx">Command prefix</label><input type="text" id="pfx" size="6" maxlength="5" value="${esc(G.prefix)}">
  <label class="f"><input type="checkbox" id="ex" ${G.exempt_staff?'checked':''}> Moderators with Manage Messages are exempt from auto-mod</label>
  <p><button data-act="save">Save settings</button> <span class="mut" id="saved"></span></p></section>
 <section class="card"><h2>Trusted members</h2><p class="mut">Skipped by auto-mod.</p><div class="chips" id="trust"></div>
  <p><input type="text" id="tid" placeholder="User ID" inputmode="numeric"> <button class="alt" data-act="trustadd">Add</button></p></section>
 <section class="card"><h2>What’s new</h2><p class="mut">Oldest to newest, same as /whatsnew.</p>${log}</section>
 <section class="card"><h2>Detection limits</h2><p class="mut">Set in the bot’s config; change them there and redeploy.</p>${G.limits.map(l=>`<span class="pill">${esc(l)}</span>`).join('')}</section>
 </div></div></main></div>`}
function status(){const c=G.counts,st=G.locked?'locked':G.enabled?'armed':'idle';
 const txt={locked:`Lockdown active · ${G.locked} channel(s) locked`,armed:'Anti-raid is armed and watching',idle:'Anti-raid is switched off'}[st];
 const el=$('#status');el.className='hero '+st;
 el.innerHTML=`<div class="ring">${G.locked?'🔒':G.enabled?'🛡️':'💤'}</div><div class="hd"><h1>${esc(G.name)}</h1><p>${txt}</p></div>
 <div class="ctl"><label class="sw">Anti-raid <button class="switch ${G.enabled?'on':''}" role="switch" aria-checked="${G.enabled}" data-act="toggle"><i></i></button></label>
 <button data-act="lock" class="${G.locked?'':'danger'}">${G.locked?'Lift lockdown':'Lock server'}</button></div>
 <div class="tiles"><div><b>${G.members}</b>members</div><div><b>${c.warned}</b>warned</div><div><b>${c.quarantined}</b>quarantined</div><div><b>${c.blacklisted}</b>blacklisted</div></div>`}
const evHtml=e=>`<div class="ev ${kind(e.title)}"><time>${new Date(e.t*1000).toLocaleString()}</time><b>${esc(e.title)}</b><div class="mut">${esc(e.text)}</div></div>`;
function feed(){$('#feed').innerHTML=G.events.length?G.events.map(evHtml).join(''):'<p class="mut">All quiet. Nothing since the bot last restarted.</p>'}
function scanHtml(d){const row=i=>`<div class="ev ${i.perms.includes('administrator')?'bad':'warn'}"><b>${esc(i.name)}</b><div class="mut">${i.members!==undefined?i.members+' member(s) · ':''}${esc(i.perms.join(', ').replaceAll('_',' '))}${i.whitelisted===undefined?'':i.whitelisted?' · whitelisted':' · NOT whitelisted'}${i.outranks?' · outranks the bot':''}</div></div>`;
 const part=(t,a)=>`<h2 style="margin-top:14px">${t} (${a.length})</h2>`+(a.length?a.map(row).join(''):'<p class="mut">None.</p>');
 return (d.everyone.length?`<p><span class="pill bad">@everyone has: ${esc(d.everyone.join(', ').replaceAll('_',' '))}</span></p>`:'')+part('Roles',d.roles)+part('Bots',d.bots)+part('Humans (not owner or whitelisted)',d.humans)}
function sec(){const el=$('#sec');if(!G.owner){el.remove();return}const n=G.nuke;
 el.innerHTML=`<div class="row"><h2 style="margin:0">Nuke Guard</h2><div class="ctl"><label class="sw">${n.enabled?'On':'Off'} <button class="switch ${n.enabled?'on':''}" role="switch" aria-checked="${n.enabled}" data-act="nuke"><i></i></button></label>
 <button class="alt" data-act="scan">Run permission scan</button></div></div><div id="scan">${scanCache}</div>
 <h2 style="margin-top:14px">Recent incidents</h2>${n.incidents.length?n.incidents.map(e=>evHtml({...e,title:'🚨 '+e.title})).join(''):'<p class="mut">None.</p>'}`}
function trust(){$('#trust').innerHTML=G.trusted.length?G.trusted.map(t=>`<span class="chip">${esc(t.name)} <span class="mono mut">${t.id}</span><button data-act="untrust" data-id="${t.id}" aria-label="Remove">✕</button></span>`).join(''):'<span class="mut">No one yet.</span>'}
app.onclick=async e=>{const b=e.target.closest('[data-act]');if(!b)return;const a=b.dataset.act,p='/api/guild/'+gid;b.disabled=true;
 try{if(a==='tab'){gid=b.dataset.id;scanCache='';await load();return}
  if(a==='toggle'){Object.assign(G,await api(p+'/enabled',{value:!G.enabled}));status()}
  if(a==='lock'){if(!G.locked&&!confirm('Lock every channel @everyone can talk in?')){return}Object.assign(G,await api(p+'/lockdown',{value:!G.locked}));status()}
  if(a==='scan'){scanCache=scanHtml(await api(p+'/scan'));$('#scan').innerHTML=scanCache}
  if(a==='nuke'){G.nuke.enabled=(await api(p+'/nuke',{value:!G.nuke.enabled})).enabled;sec()}
  if(a==='save'){await api(p+'/settings',{log_channel:$('#logch').value,prefix:$('#pfx').value,exempt_staff:$('#ex').checked});$('#saved').textContent='Saved'}
  if(a==='trustadd'){G.trusted=await api(p+'/trusted',{add:$('#tid').value});$('#tid').value='';trust()}
  if(a==='untrust'){G.trusted=await api(p+'/trusted',{remove:b.dataset.id});trust()}
 }catch(err){if(err.login)loginView();else alert(err.message)}finally{b.disabled=false}};
init();
</script></body></html>"""
