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
START = time.time()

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

    def health(guild):
        lat = bot.latency
        return {"ping": round(lat * 1000) if lat == lat and lat != float("inf") else None,
                "uptime": int(time.time() - START), "channels": len(guild.channels)}

    def status(guild):
        g = ns["gcfg"](guild.id)
        lc = ns["get_log_channel"](guild)
        return {"enabled": g["enabled"], "locked": len(g["locked"]), "log_channel": str(lc.id) if lc else None,
                "events": list(events[guild.id]), "health": health(guild)}

    def is_owner(uid, guild):
        return uid == ns["BOT_OWNER_ID"] or uid == guild.owner_id

    @guarded
    async def me(req, s, _):
        gs = [g for g in bot.guilds if allowed(s["uid"], g)]
        return web.json_response({"name": s["name"],
                                  "bot": {"name": bot.user.name, "avatar": str(bot.user.display_avatar.url)},
                                  "guilds": [{"id": str(g.id), "name": g.name, "icon": str(g.icon.url) if g.icon else None,
                                              "role": "Owner" if is_owner(s["uid"], g) else "Manage Server"} for g in gs],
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
            "quarantined": [{"id": str(u), "name": member_name(guild, int(u))} for u in g["quarantined"]],
            "blacklist": [{"id": str(u), "name": (b.get("display") or b.get("name") or str(u)),
                           "reason": b.get("reason") or "No reason given"} for u, b in g["blacklist"].items()],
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
<title>Dashboard · Command Center</title>
<style>
:root{color-scheme:dark;--bg:#060a16;--panel:#0b1020;--panel2:#10172f;--line:#1c2547;--ink:#f1f3ff;--mut:#8a93b8;--acc:#6366f1;--accl:#a5b4fc;--ok:#4ade80;--bad:#fb7185;--warn:#fbbf24;--teal:#5eead4}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;color:var(--ink);font:16px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;min-height:100vh;
background:radial-gradient(1.5px 1.5px at 24px 36px,rgba(255,255,255,.55),transparent),radial-gradient(1px 1px at 98px 150px,rgba(255,255,255,.35),transparent),radial-gradient(1.5px 1.5px at 170px 78px,rgba(255,255,255,.4),transparent),radial-gradient(1px 1px at 60px 190px,rgba(255,255,255,.3),transparent),radial-gradient(900px 420px at 80% -10%,rgba(99,102,241,.16),transparent 70%),var(--bg);background-size:210px 210px,210px 210px,210px 210px,210px 210px,100% 100%,100% 100%;background-attachment:fixed}
a{color:var(--accl)}h1,h2,h3{margin:0;letter-spacing:-.02em;font-weight:600}
.mut,.sub{color:var(--mut)}.sub{margin:4px 0 0;font-size:15px}.mono{font-family:ui-monospace,Menlo,monospace;font-size:12.5px}
.ic{width:20px;height:20px;flex:none}
.eyebrow{font-size:13px;font-weight:600;letter-spacing:.2em;color:var(--teal);margin-bottom:6px}
.big{font-size:clamp(32px,6vw,44px);line-height:1.1}.h1{font-size:clamp(30px,6vw,40px);line-height:1.1;margin-top:26px}.h2{font-size:22px}
hr{border:0;border-top:1px solid var(--line);margin:22px 0}
button,.btn{font:inherit;font-weight:500;display:inline-flex;align-items:center;gap:10px;border:1px solid var(--line);background:rgba(255,255,255,.02);color:var(--ink);border-radius:12px;padding:10px 18px;cursor:pointer;text-decoration:none}
button.pri{background:var(--acc);border-color:var(--acc)}button.green{background:rgba(74,222,128,.08);border-color:rgba(74,222,128,.5);color:#d9ffe8}
button.danger{background:var(--bad);border-color:var(--bad);color:#2a0710}button:disabled{opacity:.5}
button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--acc);outline-offset:1px}
input[type=text],select{font:inherit;color:var(--ink);background:#0b1124;border:1px solid var(--line);border-radius:12px;padding:10px 14px;max-width:100%}
label.f{display:block;margin:16px 0 6px;font-size:14px;color:var(--mut)}
.wrap{max-width:1000px;margin:0 auto;padding:calc(28px + env(safe-area-inset-top,0px)) 20px calc(48px + env(safe-area-inset-bottom,0px))}
.btns{display:flex;gap:12px;flex-wrap:wrap;margin-top:18px}
.panel{background:linear-gradient(180deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:24px;padding:22px;margin-top:18px}
.ph{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap;margin-bottom:14px}
.search{display:flex;align-items:center;gap:12px;background:#0b1124;border:1px solid var(--line);border-radius:16px;padding:0 16px;margin:16px 0;color:var(--mut)}
.search input{flex:1;min-width:0;background:transparent;border:0;padding:15px 0;font:inherit;color:var(--ink);outline:0}
.count{display:flex;align-items:center;gap:10px;color:var(--teal);font-weight:600;margin:6px 0 12px}.badge{background:var(--panel2);border:1px solid var(--line);color:var(--mut);border-radius:99px;padding:0 10px;font-size:14px}
.cards{display:grid;gap:14px;grid-template-columns:repeat(auto-fill,minmax(280px,1fr))}
.gc{background:#0a0f1f;border:1px solid var(--line);border-radius:22px;padding:16px;display:flex;flex-direction:column;gap:14px}
.gh{display:flex;align-items:center;gap:14px}.gh>div{flex:1;min-width:0}.gh b{display:block;font-size:19px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.gh small{display:flex;align-items:center;gap:6px;color:var(--mut);font-size:14px}.gh small .ic{width:16px;height:16px}
.av{width:56px;height:56px;border-radius:16px;object-fit:cover;background:var(--panel2);border:1px solid var(--line);display:grid;place-items:center;font-weight:700;font-size:22px;flex:none}
.av.sm{width:40px;height:40px;border-radius:12px;font-size:16px}
.heart{border:0;background:transparent;padding:6px;color:var(--mut)}.heart.on{color:var(--bad)}.heart.on svg{fill:var(--bad)}
.mg{justify-content:space-between;width:100%;border-radius:14px}
/* shell */
.shell{display:grid;grid-template-columns:292px 1fr;min-height:100vh}
aside{position:sticky;top:0;height:100vh;display:flex;flex-direction:column;background:rgba(8,12,26,.92);border-right:1px solid var(--line);backdrop-filter:blur(10px);z-index:20}
.sh{display:flex;align-items:center;gap:12px;padding:calc(16px + env(safe-area-inset-top,0px)) 16px 14px;border-bottom:1px solid var(--line)}
.sh b{display:block;font-size:19px;line-height:1.2}.sh small{color:var(--mut)}
.sw{margin:12px 14px 0;display:flex;align-items:center;gap:12px;border:1px solid var(--line);background:#0b1124;border-radius:16px;padding:8px 12px;width:calc(100% - 28px);text-align:left}
.sw div{min-width:0;flex:1}.sw b{display:block;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;line-height:1.2}.sw small{color:var(--accl)}
.ns{margin:10px 14px 0;display:flex;align-items:center;gap:10px;border:1px solid var(--line);background:#0b1124;border-radius:14px;padding:0 12px;color:var(--mut)}
.ns input{flex:1;min-width:0;background:transparent;border:0;outline:0;color:var(--ink);font:inherit;padding:11px 0}
kbd{border:1px solid var(--line);border-radius:6px;padding:0 7px;font:13px ui-monospace,Menlo,monospace;color:var(--mut)}
nav{flex:1;overflow:auto;padding:8px 14px 14px}
.grp{font-size:13px;letter-spacing:.16em;color:var(--mut);margin:18px 6px 6px}
nav button{width:100%;border:0;background:transparent;border-radius:12px;padding:11px 12px;color:#d5dafc;font-size:17px}
nav button.on{background:rgba(99,102,241,.18);color:var(--accl)}
.me{padding:12px 16px calc(14px + env(safe-area-inset-bottom,0px));border-top:1px solid var(--line);display:flex;justify-content:space-between;align-items:center;font-size:14px;color:var(--mut)}
.body{min-width:0}
.top{display:none}
main{max-width:1000px;padding:28px 28px calc(48px + env(safe-area-inset-bottom,0px))}
.pill{display:inline-flex;align-items:center;gap:10px;border:1px solid var(--line);background:rgba(255,255,255,.03);border-radius:99px;padding:8px 18px;margin-top:16px}
.dot{width:12px;height:12px;border-radius:50%;background:var(--st,var(--mut));box-shadow:0 0 10px var(--st,transparent)}
.ok{--st:var(--ok)}.bad{--st:var(--bad)}.warn{--st:var(--warn)}
.card2{border:1px solid var(--line);background:#0a0f1f;border-radius:20px;padding:18px;margin-top:14px}.card2 h3{font-size:19px;margin-bottom:10px}
.kv{display:flex;justify-content:space-between;gap:14px;padding:9px 0;border-top:1px solid var(--line);flex-wrap:wrap}.kv:first-of-type{border-top:0}.kv span{color:var(--mut)}
.tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-top:18px}
.tiles div{background:#0a0f1f;border:1px solid var(--line);border-radius:18px;padding:14px 16px;color:var(--mut);font-size:14px}
.tiles b{display:block;font:700 28px/1.2 ui-monospace,Menlo,monospace;color:var(--ink)}
.ctl{display:flex;gap:14px;align-items:center;flex-wrap:wrap}.lab{display:flex;align-items:center;gap:10px;font-weight:600}
.switch{width:50px;height:30px;border-radius:99px;padding:2px;background:#0b1124}
.switch i{display:block;width:24px;height:24px;border-radius:50%;background:var(--mut);transition:transform .15s,background .15s}
.switch.on{background:rgba(74,222,128,.2);border-color:var(--ok)}.switch.on i{transform:translateX(20px);background:var(--ok)}
.ev{border-left:3px solid var(--acc);background:#0a0f1f;border-radius:0 14px 14px 0;padding:10px 14px;margin-bottom:10px;overflow-wrap:anywhere}
.ev.bad{border-color:var(--bad)}.ev.ok{border-color:var(--ok)}.ev.warn{border-color:var(--warn)}
.ev time{float:right;color:var(--mut);font:12px ui-monospace,Menlo,monospace;margin-left:10px}
.chips{display:flex;gap:8px;flex-wrap:wrap}.chip{display:inline-flex;align-items:center;gap:6px;background:#0a0f1f;border:1px solid var(--line);border-radius:99px;padding:3px 4px 3px 14px;font-size:14px}
.chip button{border:0;background:transparent;color:var(--bad);padding:2px 10px}
.tag{display:inline-block;background:#0a0f1f;border:1px solid var(--line);border-radius:99px;padding:3px 12px;font-size:14px;margin:0 8px 8px 0}.tag.bad{color:var(--bad);border-color:var(--bad)}
details{border-top:1px solid var(--line);padding:10px 0}details:first-of-type{border-top:0}summary{cursor:pointer}ul{margin:8px 0 2px;padding-left:20px}
.login{max-width:420px;margin:16vh auto 0;text-align:center}.login .ring{width:68px;height:68px;margin:0 auto 14px;border-radius:50%;display:grid;place-items:center;border:2px solid var(--acc);color:var(--accl)}
.scrim{display:none}
@media(max-width:860px){
 .shell{display:block}
 aside{position:fixed;inset:0 auto 0 0;width:min(78vw,320px);transform:translateX(-102%);transition:transform .2s;height:100%}
 .shell.open aside{transform:none}.shell.open .scrim{display:block;position:fixed;inset:0;background:rgba(0,0,0,.55);z-index:15}
 .top{display:flex;align-items:center;gap:14px;position:sticky;top:0;z-index:10;padding:calc(12px + env(safe-area-inset-top,0px)) 18px 12px;background:rgba(6,10,22,.92);backdrop-filter:blur(8px);border-bottom:1px solid var(--line);font-size:20px}
 .top button{border:0;background:transparent;padding:4px}
 main{padding:20px 18px calc(48px + env(safe-area-inset-bottom,0px))}.tiles{grid-template-columns:repeat(2,1fr)}.h1{margin-top:20px}}
@media(prefers-reduced-motion:reduce){*{transition:none!important}}
</style></head><body><div id="app"></div>
<script>
const $=s=>document.querySelector(s),app=$('#app');let ME,G,gid,page='summary',timer,scanCache='',term='',pq='';
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const P={shield:'<path d="M12 3l7 3v5c0 5-3.5 8.5-7 10-3.5-1.5-7-5-7-10V6z"/>',alert:'<path d="M12 3l7 3v5c0 5-3.5 8.5-7 10-3.5-1.5-7-5-7-10V6z"/><path d="M12 8v4M12 15h.01"/>',
siren:'<path d="M7 18v-6a5 5 0 0110 0v6"/><path d="M5 18h14v3H5zM12 2v2M4.5 6.5L6 8M19.5 6.5L18 8"/>',lock:'<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 018 0v3"/>',
grid:'<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
pulse:'<path d="M3 12h4l3-8 4 16 3-8h4"/>',spark:'<path d="M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8z"/>',
cog:'<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2"/>',
users:'<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c0-3.5 3-6 6.5-6s6.5 2.5 6.5 6M16 4.5a3.5 3.5 0 010 7M18 14.5c2.2.7 3.5 2.7 3.5 5.5"/>',
sliders:'<path d="M4 6h8M18 6h2M4 12h2M12 12h8M4 18h10M20 18h0"/><circle cx="15" cy="6" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="17" cy="18" r="2"/>',
menu:'<path d="M4 6h16M4 12h16M4 18h16"/>',search:'<circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4"/>',heart:'<path d="M12 20s-7-4.5-7-10a4 4 0 017-2.5A4 4 0 0119 10c0 5.5-7 10-7 10z"/>',
compass:'<circle cx="12" cy="12" r="9"/><path d="M15.5 8.5l-2 5-5 2 2-5z"/>',refresh:'<path d="M20 11a8 8 0 00-14-4M4 5v4h4M4 13a8 8 0 0014 4M20 19v-4h-4"/>',
out:'<path d="M9 4H5v16h4M16 8l4 4-4 4M20 12H9"/>',arrow:'<path d="M5 12h14M13 6l6 6-6 6"/>',chev:'<path d="M9 6l6 6-6 6"/>'};
const ic=n=>`<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${P[n]}</svg>`;
const NAV=[['PROTECTION & RECOVERY',[['antiraid','Anti-Raid','siren'],['antinuke','Anti-Nuke','shield'],['watch','Risk Watchlist','alert'],['quarantine','Quarantine','lock']]],
['OVERVIEW',[['summary','Summary','grid'],['feed','Threat Feed','pulse'],['updates','Updates','spark']]],
['CONFIGURE',[['trusted','Trusted Members','users'],['settings','Settings','cog'],['limits','Detection Limits','sliders']]]];
const kind=t=>/🚨|🔒|🛡️|⚠️|🔴/.test(t)?'bad':/🟢|🔓|📋|✅/.test(t)?'ok':'';
const fmtUp=s=>{const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);return(d?d+'d ':'')+h+'h '+m+'m'};
const evHtml=e=>`<div class="ev ${kind(e.title)}"><time>${new Date(e.t*1000).toLocaleString()}</time><b>${esc(e.title)}</b><div class="mut">${esc(e.text)}</div></div>`;
const evList=(a,n)=>a.length?a.slice(0,n||99).map(evHtml).join(''):'<p class="mut">All quiet. Nothing since the bot last restarted.</p>';
const av=(g,c)=>g.icon?`<img class="av ${c||''}" src="${esc(g.icon)}" alt="">`:`<div class="av ${c||''}">${esc(([...g.name][0]||'?').toUpperCase())}</div>`;
const panel=(t,sub,body,extra)=>`<section class="panel"><div class="ph"><div><h2 class="h2">${t}</h2>${sub?`<p class="sub">${sub}</p>`:''}</div>${extra||''}</div>${body}</section>`;
const sw=(label,on,act)=>`<label class="lab">${label} <button class="switch ${on?'on':''}" role="switch" aria-checked="${on}" data-act="${act}"><i></i></button></label>`;
async function api(p,body){const r=await fetch(p,body?{method:'POST',headers:{'Content-Type':'application/json','X-Dash':'1'},body:JSON.stringify(body)}:{});
 if(r.status===401)throw{login:1};const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||r.status);return j}
function favs(){try{return JSON.parse(localStorage.getItem('fav')||'[]')}catch(e){return[]}}
function toggleFav(id){const f=favs(),i=f.indexOf(id);i<0?f.push(id):f.splice(i,1);try{localStorage.setItem('fav',JSON.stringify(f))}catch(e){}}
function loginView(){app.innerHTML=`<div class="panel login"><div class="ring">${ic('shield')}</div><h1>Command Center</h1><p class="sub">Sign in with the Discord account you moderate with.</p><p><a class="btn pri" href="/dashboard/login">Sign in with Discord</a></p></div>`}
/* ---------- server picker ---------- */
function cardsHtml(){const f=favs(),t=pq.toLowerCase();
 const l=ME.guilds.filter(g=>g.name.toLowerCase().includes(t)).sort((a,b)=>(f.includes(b.id)-f.includes(a.id))||a.name.localeCompare(b.name));
 $('#cnt').textContent=l.length;
 $('#cards').innerHTML=l.length?l.map(g=>`<div class="gc"><div class="gh">${av(g)}<div><b>${esc(g.name)}</b><small>${ic('cog')} ${esc(g.role)}</small></div>
 <button class="heart ${f.includes(g.id)?'on':''}" data-act="fav" data-id="${g.id}" aria-label="Favorite">${ic('heart')}</button></div>
 <button class="mg" data-act="open" data-id="${g.id}">Manage server ${ic('arrow')}</button></div>`).join(''):'<p class="mut">No servers match.</p>'}
function pickerView(){clearInterval(timer);history.replaceState(null,'','#');
 app.innerHTML=`<div class="wrap"><div class="eyebrow">COMMAND CENTER</div><h1 class="big">Choose a server</h1><p class="sub">Select a community you can manage.</p>
 <div class="btns"><button data-act="refresh">${ic('refresh')} Refresh</button><a class="btn" href="/dashboard/logout">${ic('out')} Sign out</a></div><hr>
 <section class="panel" style="margin-top:0"><h2 class="h2">Your communities</h2><p class="sub">Favorites stay at the top on this browser.</p>
 <label class="search">${ic('search')}<input id="pq" type="text" placeholder="Search servers…" value="${esc(pq)}" autocomplete="off"></label>
 <div class="count">${ic('cog')} Servers <span class="badge" id="cnt"></span></div><div class="cards" id="cards"></div></section></div>`;cardsHtml()}
/* ---------- dashboard shell ---------- */
function navHtml(){const t=term.toLowerCase();return NAV.map(([g,items])=>{const it=items.filter(i=>i[1].toLowerCase().includes(t));
 return it.length?`<div class="grp">${g}</div>`+it.map(i=>`<button data-act="nav" data-page="${i[0]}" class="${i[0]===page?'on':''}">${ic(i[2])}${i[1]}</button>`).join(''):''}).join('')||'<p class="mut" style="padding:8px">No matches.</p>'}
function shell(){const g=ME.guilds.find(x=>x.id===gid);
 app.innerHTML=`<div class="shell" id="shell"><div class="scrim" data-act="menu"></div><aside>
 <div class="sh"><img class="av sm" src="${esc(ME.bot.avatar)}" alt=""><div><b>${esc(ME.bot.name)}</b><small>Dashboard</small></div></div>
 <button class="sw" data-act="servers">${av(g,'sm')}<div><b>${esc(g.name)}</b><small>Switch Server ›</small></div></button>
 <label class="ns">${ic('search')}<input id="ns" type="text" placeholder="Search settings, commands…" autocomplete="off"><kbd>/</kbd></label>
 <nav id="nav">${navHtml()}</nav><div class="me"><span>${esc(ME.name)}</span><a href="/dashboard/logout">Sign out</a></div></aside>
 <div class="body"><header class="top"><button data-act="menu" aria-label="Menu">${ic('menu')}</button><b>${esc(ME.bot.name)}</b></header><main id="main"></main></div></div>`}
function pill(){const st=G.locked?['bad',`Lockdown active · ${G.locked} channel(s) locked`]:G.enabled?['ok','Anti-raid is armed and watching']:['warn','Anti-raid is switched off'];
 return `<div class="pill ${st[0]}"><span class="dot"></span>${st[1]}</div>`}
function head(t,sub){return `<div class="eyebrow">COMMAND CENTER</div><h1 class="big">${esc(G.name)}</h1><p class="sub">Configure, protect, and grow your community.</p>${pill()}<hr><h2 class="h1" style="margin-top:0">${t}</h2><p class="sub">${sub}</p>`}
const ownerOnly='<p class="mut">Only the server owner (or the bot owner) can see this section.</p>';
const PAGES={
summary:()=>{const c=G.counts,h=G.health;return head('Overview','High-level metrics and recent activity for this community.')+
 panel('Server health &amp; readiness','Read-only checks and recorded activity for this server.',
 `<p class="sub" style="margin:0 0 4px">Checked ${esc(G.checked)} · Gateway connected · ${G.members} members · ${h.channels} cached channels</p>
 <div class="card2"><h3>Current process health</h3>
 <div class="kv"><span>Gateway heartbeat</span><b>${h.ping===null?'—':h.ping+' ms'}</b></div><div class="kv"><span>Uptime</span><b>${fmtUp(h.uptime)}</b></div>
 <div class="kv"><span>Anti-raid</span><b>${G.enabled?'Armed':'Off'}</b></div>${G.nuke?`<div class="kv"><span>Nuke Guard</span><b>${G.nuke.enabled?'On':'Off'}</b></div>`:''}
 <div class="kv"><span>Locked channels</span><b>${G.locked}</b></div></div>
 <div class="tiles"><div><b>${G.members}</b>members</div><div><b>${c.warned}</b>warned</div><div><b>${c.quarantined}</b>quarantined</div><div><b>${c.blacklisted}</b>blacklisted</div></div>`,
 '<button data-act="reload">Refresh</button>')+panel('Recent activity','Latest threat-log entries.',evList(G.events,5))},
antiraid:()=>head('Anti-Raid','Mass-join, spam, invite and mention protection.')+panel('Controls','',
 `<div class="ctl">${sw('Anti-raid',G.enabled,'toggle')}<button data-act="lock" class="${G.locked?'':'danger'}">${ic('lock')} ${G.locked?'Lift lockdown':'Lock server'}</button></div>`)+panel('Latest threats','',evList(G.events,8)),
antinuke:()=>{if(!G.owner)return head('Anti-Nuke','Mass-deletion and permission-abuse protection.')+panel('Anti-Nuke','',ownerOnly);const n=G.nuke;
 return head('Anti-Nuke','Mass-deletion and permission-abuse protection.')+panel('Nuke Guard','',`<div class="ctl">${sw(n.enabled?'On':'Off',n.enabled,'nuke')}</div>`)+
 panel('Recent incidents','',n.incidents.length?n.incidents.map(e=>evHtml({...e,title:'🚨 '+e.title})).join(''):'<p class="mut">None.</p>')},
watch:()=>{const scan=G.owner?panel('Permission scan','Who and what holds dangerous permissions.',`<button data-act="scan">Run permission scan</button><div id="scan" style="margin-top:12px">${scanCache}</div>`):'';
 return head('Risk Watchlist','Blacklisted accounts and risky permissions.')+panel(`Blacklist (${G.blacklist.length})`,'Banned on sight if they join.',
 G.blacklist.length?G.blacklist.map(b=>`<div class="ev bad"><b>${esc(b.name)}</b> <span class="mono mut">${b.id}</span><div class="mut">${esc(b.reason)}</div></div>`).join(''):'<p class="mut">Nobody blacklisted.</p>')+scan},
quarantine:()=>head('Quarantine','Members whose roles were removed and saved.')+panel(`Quarantined (${G.quarantined.length})`,`Release with <span class="mono">${esc(G.prefix)}unquarantine @user</span>.`,
 G.quarantined.length?`<div class="chips">${G.quarantined.map(m=>`<span class="chip" style="padding-right:14px">${esc(m.name)} <span class="mono mut">${m.id}</span></span>`).join('')}</div>`:'<p class="mut">Nobody is quarantined.</p>'),
feed:()=>head('Threat Feed','Everything the bot has logged since its last restart.')+panel('Threat feed','',evList(G.events)),
updates:()=>head('Updates','Oldest to newest, same as /whatsnew.')+panel('What’s new','',ME.changelog.map((c,i)=>`<details ${i===ME.changelog.length-1?'open':''}><summary><b>Update ${i+1} — ${esc(c.title)}</b></summary><ul>${c.items.map(x=>`<li>${esc(x).replace(/`([^`]+)`/g,'<span class="mono">$1</span>')}</li>`).join('')}</ul></details>`).join('')),
trusted:()=>head('Trusted Members','Skipped by auto-mod.')+panel('Trusted members','',`<div class="chips">${G.trusted.length?G.trusted.map(t=>`<span class="chip">${esc(t.name)} <span class="mono mut">${t.id}</span><button data-act="untrust" data-id="${t.id}" aria-label="Remove">✕</button></span>`).join(''):'<span class="mut">No one yet.</span>'}</div>
 <p style="display:flex;gap:10px;flex-wrap:wrap;margin-top:16px"><input type="text" id="tid" placeholder="User ID" inputmode="numeric"> <button data-act="trustadd">Add</button></p>`),
settings:()=>head('Settings','Log channel, prefix and moderator exemptions.')+panel('Settings','',
 `<label class="f" for="logch">Threat-log channel</label><select id="logch"><option value="">(none)</option>${G.channels.map(c=>`<option value="${c.id}" ${c.id===G.log_channel?'selected':''}>#${esc(c.name)}</option>`).join('')}</select>
 <label class="f" for="pfx">Command prefix</label><input type="text" id="pfx" size="6" maxlength="5" value="${esc(G.prefix)}">
 <label class="f"><input type="checkbox" id="ex" ${G.exempt_staff?'checked':''}> Moderators with Manage Messages are exempt from auto-mod</label>
 <p><button class="pri" data-act="save">Save settings</button> <span class="mut" id="saved"></span></p>`),
limits:()=>head('Detection Limits','Set in the bot’s config; change them there and redeploy.')+panel('Limits','',G.limits.map(l=>`<span class="tag">${esc(l)}</span>`).join(''))};
function scanHtml(d){const row=i=>`<div class="ev ${i.perms.includes('administrator')?'bad':'warn'}"><b>${esc(i.name)}</b><div class="mut">${i.members!==undefined?i.members+' member(s) · ':''}${esc(i.perms.join(', ').replaceAll('_',' '))}${i.whitelisted===undefined?'':i.whitelisted?' · whitelisted':' · NOT whitelisted'}${i.outranks?' · outranks the bot':''}</div></div>`;
 const part=(t,a)=>`<h3 style="margin:14px 0 8px">${t} (${a.length})</h3>`+(a.length?a.map(row).join(''):'<p class="mut">None.</p>');
 return(d.everyone.length?`<p><span class="tag bad">@everyone has: ${esc(d.everyone.join(', ').replaceAll('_',' '))}</span></p>`:'')+part('Roles',d.roles)+part('Bots',d.bots)+part('Humans (not owner or whitelisted)',d.humans)}
function show(){if(!PAGES[page])page='summary';$('#main').innerHTML=PAGES[page]();$('#nav').innerHTML=navHtml();history.replaceState(null,'','#'+gid+'/'+page)}
async function openGuild(id,pg){gid=id;if(pg&&PAGES[pg])page=pg;scanCache='';G=await api('/api/guild/'+gid);G.checked=new Date().toLocaleString();shell();show();window.scrollTo(0,0);
 clearInterval(timer);timer=setInterval(async()=>{if(document.hidden)return;try{Object.assign(G,await api(`/api/guild/${gid}/state`));G.checked=new Date().toLocaleString();
  if(['summary','antiraid','feed','quarantine'].includes(page)&&!/INPUT|SELECT/.test(document.activeElement.tagName))show()}catch(e){if(e.login)loginView()}},10000)}
async function init(){try{ME=await api('/api/me')}catch(e){return loginView()}
 if(!ME.guilds.length){app.innerHTML='<div class="panel login"><h2>No servers yet</h2><p class="sub">You need Manage Server in a server the bot has joined.</p><a href="/dashboard/logout">Sign out</a></div>';return}
 const [h,pg]=location.hash.slice(1).split('/');const g=ME.guilds.find(x=>x.id===h)||(ME.guilds.length===1&&ME.guilds[0]);
 g?await openGuild(g.id,pg):pickerView()}
document.addEventListener('input',e=>{if(e.target.id==='pq'){pq=e.target.value;cardsHtml()}if(e.target.id==='ns'){term=e.target.value;$('#nav').innerHTML=navHtml()}});
document.addEventListener('keydown',e=>{if(e.key==='/'&&!/INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName)&&$('#ns')){e.preventDefault();$('#ns').focus()}});
app.onclick=async e=>{const b=e.target.closest('[data-act]');if(!b)return;const a=b.dataset.act,p='/api/guild/'+gid;
 if(a==='menu'){$('#shell').classList.toggle('open');return}
 if(a==='nav'){page=b.dataset.page;$('#shell').classList.remove('open');show();window.scrollTo(0,0);return}
 if(a==='servers'){pickerView();return}
 if(a==='fav'){toggleFav(b.dataset.id);cardsHtml();return}
 b.disabled=true;
 try{if(a==='open'){await openGuild(b.dataset.id,'summary');return}
  if(a==='refresh'){ME=await api('/api/me');cardsHtml();return}
  if(a==='reload'){G=await api(p);G.checked=new Date().toLocaleString();show();return}
  if(a==='toggle'){Object.assign(G,await api(p+'/enabled',{value:!G.enabled}));show()}
  if(a==='lock'){if(!G.locked&&!confirm('Lock every channel @everyone can talk in?'))return;Object.assign(G,await api(p+'/lockdown',{value:!G.locked}));show()}
  if(a==='scan'){scanCache=scanHtml(await api(p+'/scan'));$('#scan').innerHTML=scanCache}
  if(a==='nuke'){G.nuke.enabled=(await api(p+'/nuke',{value:!G.nuke.enabled})).enabled;show()}
  if(a==='save'){await api(p+'/settings',{log_channel:$('#logch').value,prefix:$('#pfx').value,exempt_staff:$('#ex').checked});$('#saved').textContent='Saved'}
  if(a==='trustadd'){G.trusted=await api(p+'/trusted',{add:$('#tid').value});show()}
  if(a==='untrust'){G.trusted=await api(p+'/trusted',{remove:b.dataset.id});show()}
 }catch(err){if(err.login)loginView();else alert(err.message)}finally{b.disabled=false}};
init();
</script></body></html>
"""
