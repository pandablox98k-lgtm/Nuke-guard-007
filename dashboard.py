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
        return web.json_response({"name": s["name"], "guilds": [{"id": str(g.id), "name": g.name} for g in gs]})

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
<title>Anti-raid dashboard</title>
<style>
:root{color-scheme:light dark;--bg:#eef1f4;--card:#fff;--ink:#14202b;--mut:#5b6b7a;--line:#d6dde4;--ok:#1c7c54;--bad:#b3261e;--acc:#24507a;--accfg:#fff}
@media(prefers-color-scheme:dark){:root{--bg:#10161c;--card:#18212a;--ink:#e6edf3;--mut:#8b9bab;--line:#2a3744;--ok:#4cc38a;--bad:#ff7b72;--acc:#7fb0e0;--accfg:#10161c}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 ui-sans-serif,system-ui,sans-serif}
main{max-width:880px;margin:0 auto;padding:16px;padding-bottom:calc(32px + env(safe-area-inset-bottom,0px))}
header{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:12px}
h1,h2{margin:0;font-size:18px}h2{font-size:16px;margin-bottom:8px}a{color:var(--acc)}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin-bottom:12px}
.row{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:center}
.mut{color:var(--mut);font-size:13px}.mono{font-family:ui-monospace,Menlo,monospace;font-size:13px}
button,.btn{font:inherit;border:1px solid var(--acc);background:var(--acc);color:var(--accfg);border-radius:8px;padding:8px 14px;cursor:pointer;text-decoration:none;display:inline-block}
button.alt{background:transparent;color:var(--acc)}button.danger{background:var(--bad);border-color:var(--bad);color:#fff}
button:disabled{opacity:.5}
.tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px}.tabs button{background:transparent;color:var(--ink);border-color:var(--line)}
.tabs button.on{background:var(--acc);color:var(--accfg);border-color:var(--acc)}
.pill{display:inline-block;border:1px solid var(--line);border-radius:99px;padding:1px 10px;font-size:13px;margin-right:6px}
.pill.ok{color:var(--ok);border-color:var(--ok)}.pill.bad{color:var(--bad);border-color:var(--bad)}
input[type=text],select{font:inherit;color:var(--ink);background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:7px 10px;max-width:100%}
label{display:block;margin:10px 0 4px;font-size:13px;color:var(--mut)}
.ev{border-top:1px solid var(--line);padding:8px 0}.ev:first-child{border-top:0}
.chips{display:flex;gap:6px;flex-wrap:wrap}.chip{border:1px solid var(--line);border-radius:99px;padding:2px 4px 2px 12px}
.chip button{border:0;background:transparent;color:var(--bad);padding:0 8px}
</style></head><body><main id="app"></main>
<script>
const $=s=>document.querySelector(s),app=$('#app');let ME,G,gid,timer;
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function api(p,body){const r=await fetch(p,body?{method:'POST',headers:{'Content-Type':'application/json','X-Dash':'1'},body:JSON.stringify(body)}:{});
 if(r.status===401)throw{login:1};const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||r.status);return j}
function loginView(){app.innerHTML='<div class="card" style="margin-top:12vh;text-align:center"><h1>Anti-raid dashboard</h1><p class="mut">Sign in with the Discord account you moderate with.</p><a class="btn" href="/dashboard/login">Sign in with Discord</a></div>'}
async function init(){try{ME=await api('/api/me')}catch(e){return loginView()}
 if(!ME.guilds.length){app.innerHTML='<div class="card"><h2>No servers yet</h2><p class="mut">You need the Manage Server permission in a server the bot has joined.</p><a href="/dashboard/logout">Sign out</a></div>';return}
 gid=(ME.guilds.find(g=>g.id===location.hash.slice(1))||ME.guilds[0]).id;await load()}
async function load(){G=await api('/api/guild/'+gid);location.hash=gid;shell();status();feed();sec();trust();clearInterval(timer);
 timer=setInterval(async()=>{if(document.hidden)return;try{Object.assign(G,await api(`/api/guild/${gid}/state`));status();feed()}catch(e){if(e.login)loginView()}},10000)}
function shell(){const tabs=ME.guilds.map(g=>`<button data-act="tab" data-id="${g.id}" class="${g.id===gid?'on':''}">${esc(g.name)}</button>`).join('');
 const chans=G.channels.map(c=>`<option value="${c.id}" ${c.id===G.log_channel?'selected':''}>#${esc(c.name)}</option>`).join('');
 app.innerHTML=`<header><h1>Anti-raid</h1><span class="mut">${esc(ME.name)} · <a href="/dashboard/logout">Sign out</a></span></header>
 <div class="tabs">${tabs}</div><section class="card" id="status"></section>
 <section class="card"><h2>Threat feed</h2><div id="feed"></div></section>
 <section class="card" id="sec"></section>
 <section class="card"><h2>Settings</h2>
  <label for="logch">Threat-log channel</label><select id="logch"><option value="">(none)</option>${chans}</select>
  <label for="pfx">Command prefix</label><input type="text" id="pfx" size="6" maxlength="5" value="${esc(G.prefix)}">
  <label><input type="checkbox" id="ex" ${G.exempt_staff?'checked':''}> Moderators with Manage Messages are exempt from auto-mod</label>
  <p><button data-act="save">Save settings</button> <span class="mut" id="saved"></span></p></section>
 <section class="card"><h2>Trusted members</h2><p class="mut">Skipped by auto-mod.</p><div class="chips" id="trust"></div>
  <p><input type="text" id="tid" placeholder="User ID" inputmode="numeric"> <button class="alt" data-act="trustadd">Add</button></p></section>
 <section class="card"><h2>Detection limits</h2><p class="mut">Set in the bot’s config section; change them there and redeploy.</p>
  <p>${G.limits.map(l=>`<span class="pill">${esc(l)}</span>`).join('')}</p></section>`}
function status(){const c=G.counts;$('#status').innerHTML=`<div class="row"><div><h2>${esc(G.name)}</h2>
 <span class="pill ${G.enabled?'ok':''}">Anti-raid ${G.enabled?'on':'off'}</span><span class="pill ${G.locked?'bad':''}">${G.locked?G.locked+' channel(s) locked':'No lockdown'}</span></div>
 <div><button data-act="toggle" class="alt">${G.enabled?'Disable':'Enable'} anti-raid</button> <button data-act="lock" class="${G.locked?'':'danger'}">${G.locked?'Lift lockdown':'Lock server'}</button></div></div>
 <p class="mut">${G.members} members · ${c.warned} warned · ${c.quarantined} quarantined · ${c.blacklisted} blacklisted</p>`}
function feed(){$('#feed').innerHTML=G.events.length?G.events.map(e=>`<div class="ev"><b>${esc(e.title)}</b> <span class="mut">${new Date(e.t*1000).toLocaleString()}</span><div>${esc(e.text)}</div></div>`).join(''):'<p class="mut">Nothing since the bot last restarted.</p>'}
let scanCache='';
function scanHtml(d){const row=i=>`<div class="ev">${i.perms.includes('administrator')?'🔴':'🟠'} <b>${esc(i.name)}</b> <span class="mut">${i.members!==undefined?i.members+' member(s) · ':''}${esc(i.perms.join(', ').replaceAll('_',' '))}${i.whitelisted===undefined?'':i.whitelisted?' · whitelisted':' · NOT whitelisted'}${i.outranks?' · outranks the bot':''}</span></div>`;
 const part=(t,a)=>`<h2 style="margin-top:12px">${t} (${a.length})</h2>`+(a.length?a.map(row).join(''):'<p class="mut">None.</p>');
 return (d.everyone.length?`<p><span class="pill bad">@everyone has: ${esc(d.everyone.join(', ').replaceAll('_',' '))}</span></p>`:'')+part('Roles',d.roles)+part('Bots',d.bots)+part('Humans (not owner or whitelisted)',d.humans)}
function sec(){const el=$('#sec');if(!G.owner){el.remove();return}const n=G.nuke;
 el.innerHTML=`<div class="row"><div><h2>Nuke Guard</h2><span class="pill ${n.enabled?'ok':''}">${n.enabled?'On':'Off'}</span></div>
 <div><button class="alt" data-act="nuke">${n.enabled?'Disable':'Enable'}</button> <button data-act="scan">Run permission scan</button></div></div>
 <div id="scan">${scanCache}</div><h2 style="margin-top:12px">Recent incidents</h2>
 ${n.incidents.length?n.incidents.map(e=>`<div class="ev"><b>${esc(e.title)}</b> <span class="mut">${new Date(e.t*1000).toLocaleString()}</span><div>${esc(e.text)}</div></div>`).join(''):'<p class="mut">None.</p>'}`}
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
