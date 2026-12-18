"""Web dashboard for the anti-raid bot. Discord login, signed-cookie sessions, no database.

Render env vars needed:
  DASHBOARD_URL         https://your-service.onrender.com   (no trailing slash)
  DASHBOARD_SECRET      any long random string (signs login cookies)
  DISCORD_CLIENT_SECRET Developer Portal > your app > OAuth2 > Client Secret
Also add  <DASHBOARD_URL>/dashboard/callback  under OAuth2 > Redirects in the Developer Portal.
Without these three variables the dashboard stays off and the bot runs as before.

Who gets in: the server owner, plus the bot owner (BOT_OWNER_ID) everywhere, plus anyone they delegate (checked live on every request).
Delegates get View or Manage per section (see `dashaccess`).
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
from datetime import datetime, timedelta
from urllib.parse import urlencode

import asyncio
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


SEC_HEADERS = {"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
               "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
               "Content-Security-Policy": "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"}


@web.middleware
async def _sec_headers(req, handler):
    try:
        resp = await handler(req)
    except web.HTTPException as e:  # redirects/errors get the headers too
        for k, v in SEC_HEADERS.items():
            e.headers.setdefault(k, v)
        raise
    for k, v in SEC_HEADERS.items():
        resp.headers.setdefault(k, v)
    return resp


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
        return ns["dash_any"](guild, uid)  # server owner, bot owner, or someone they delegated

    def lvl(uid, guild, scope):
        return ns["dash_level"](guild, uid, scope)

    def perm(scope, need=2):
        """Section gate, checked live on every request (so revoking is instant). need: 1 = view, 2 = manage."""
        def deco(fn):
            async def inner(req, s, guild):
                if lvl(s["uid"], guild, scope) < need:
                    return web.json_response({"error": "No access to that section. Ask the server owner to delegate it."},
                                             status=403)
                return await fn(req, s, guild)
            return inner
        return deco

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
    _login_hits = {}

    def _rate_limited(req):
        now, ip = time.time(), req.headers.get("X-Forwarded-For", req.remote or "?").split(",")[0].strip()
        hits = [t for t in _login_hits.get(ip, []) if now - t < 300]
        hits.append(now)
        _login_hits[ip] = hits
        if len(_login_hits) > 1000:  # bound memory on a small free instance
            _login_hits.clear()
        return len(hits) > 20

    async def login(req):
        if _rate_limited(req):
            return web.Response(text="Too many login attempts. Wait a few minutes.", status=429)
        if not (os.environ.get("DISCORD_CLIENT_ID") or bot.user):
            return web.Response(text="Bot is still starting up. Refresh in a few seconds.", status=503)
        st = secrets.token_urlsafe(16)
        r = web.HTTPFound("https://discord.com/oauth2/authorize?" + urlencode({
            "client_id": os.environ.get("DISCORD_CLIENT_ID") or bot.user.id, "redirect_uri": redirect,
            "response_type": "code", "scope": "identify", "state": st, "prompt": "none"}))
        set_cookie(r, "dst", st, 600)
        raise r

    async def callback(req):
        if _rate_limited(req):
            return web.Response(text="Too many login attempts. Wait a few minutes.", status=429)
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

    def status(guild, uid=None):
        if uid is not None and not lvl(uid, guild, "antiraid"):  # no Anti-Raid access: health only
            return {"health": health(guild)}
        g = ns["gcfg"](guild.id)
        lc = ns["get_log_channel"](guild)
        return {"enabled": g["enabled"], "locked": len(g["locked"]), "log_channel": str(lc.id) if lc else None,
                "events": [{"t": h["t"], "title": h["title"], "text": h["text"]} for h in g["history"]]
                           or list(events[guild.id]),
                "health": health(guild)}

    def limit_rows(guild):
        g = ns["gcfg"](guild.id)
        return [{"key": k, "label": m[0], "min": m[1], "max": m[2], "value": ns["lim"](guild.id, k),
                 "default": ns[k], "custom": k in g["limits"]} for k, m in ns["LIMIT_META"].items()]

    def member_row(guild, m):
        g = ns["gcfg"](guild.id)
        return {"id": str(m.id), "name": m.display_name, "user": str(m), "avatar": str(m.display_avatar.url),
                "quarantined": str(m.id) in g["quarantined"], "muted": bool(m.is_timed_out()),
                "warns": len(g["warns"].get(str(m.id), [])), "blacklisted": str(m.id) in ns["bl_server"](guild.id)}

    def assignable_roles(guild):
        return [r for r in reversed(guild.roles) if not r.is_default() and not r.managed
                and r < guild.me.top_role and not r.permissions.administrator]

    def verify_state(guild):
        v = ns["gcfg"](guild.id)["verify"]
        ur = guild.get_role(v["unverified_role"]) if v.get("unverified_role") else None
        return {"enabled": bool(v["enabled"]), "role": str(v["role"]) if v["role"] else None,
                "member_role": str(v["member_role"]) if v.get("member_role") else None,
                "channel": str(v["channel"]) if v["channel"] else None,
                "unverified": ur.name if ur else None, "locked": bool(v.get("locked"))}

    def can_touch(uid, guild, m):
        if m.id in (guild.owner_id, ns["BOT_OWNER_ID"], bot.user.id):
            return "You can't act on that member."
        if m.id == uid:
            return "You can't act on yourself."
        if m.top_role >= guild.me.top_role:
            return "That member's top role is above or equal to the bot's."
        actor = guild.get_member(uid)
        if uid not in (guild.owner_id, ns["BOT_OWNER_ID"]) and actor and m.top_role >= actor.top_role:
            return "That member's top role is above or equal to yours."
        return None

    def is_owner(uid, guild):
        return ns["dash_root"](guild, uid)

    def delegates(guild):
        out = []
        for u, sc in ns["gcfg"](guild.id)["dash_access"].items():
            m = guild.get_member(int(u))
            out.append({"id": u, "name": m.display_name if m else u, "present": bool(m and not m.bot), "scopes": sc})
        return out

    @guarded
    async def access_cfg(req, s, guild):
        if not is_owner(s["uid"], guild):  # delegates can never delegate further
            return web.json_response({"error": "Only the server owner or bot owner can change dashboard access."}, status=403)
        body = await req.json()
        bad = lambda msg: web.json_response({"error": msg}, status=400)
        uid = str(body.get("user_id", "")).strip()
        if not uid.isdigit():
            return bad("Enter a numeric user ID.")
        store = ns["gcfg"](guild.id)["dash_access"]
        who = f"**{s['name']}** via the dashboard"
        scopes = {k: v for k, v in (body.get("scopes") or {}).items() if k in ns["DASH_SCOPES"] and v in ns["DASH_RANK"]}
        if body.get("revoke") or not scopes:
            if store.pop(uid, None) is not None:
                ns["save_config"]()
                await ns["threat"](guild, "🔑 Dashboard access revoked", f"User ID {uid} by {who}.", color=discord.Color.orange())
        else:
            m = guild.get_member(int(uid))
            if not m or m.bot:
                return bad("They must be a human member of this server.")
            if is_owner(int(uid), guild):
                return bad("They already have full access.")
            if uid not in store and len(store) >= ns["DASH_MAX_DELEGATES"]:
                return bad(f"Limit of {ns['DASH_MAX_DELEGATES']} delegates reached.")
            store[uid] = scopes
            ns["save_config"]()
            await ns["threat"](guild, "🔑 Dashboard access granted",
                               f"{m.mention} by {who}: " + ", ".join(f"{ns['DASH_SCOPES'][k]} ({v})" for k, v in scopes.items()),
                               color=discord.Color.orange(), user=m)
        return web.json_response({"delegates": delegates(guild)})

    def ann_state(guild):
        a = ns["ann_cfg"](guild.id)
        return {"channel": str(a["channel"]) if a["channel"] else "", "role": str(a["role"]) if a["role"] else "",
                "count": a["count"], "history": a["history"][:10],
                "roles": [{"id": str(r.id), "name": r.name} for r in reversed(guild.roles)
                          if not r.is_default() and not r.managed][:100],
                "types": {k: [v[0], v[1]] for k, v in ns["ANN_TYPES"].items()}}

    def inv_state(guild):
        t = ns["inv_cfg"](guild.id)
        return {"enabled": t["enabled"], "tracked": len(t["by"]),
                "top": [{"id": str(r["uid"]), "name": member_name(guild, r["uid"]), "real": r["real"], "joins": r["joins"],
                         "left": r["left"], "fake": r["fake"], "bonus": r["bonus"]}
                        for r in ns["inv_leaderboard"](guild.id, 15)],
                "feed": [{"t": f["t"], "name": member_name(guild, f["uid"]), "goal": f["goal"]} for f in t["feed"][:10]],
                "goals": [[g, i, x] for g, i, x in ns["INVITE_MILESTONES"]]}

    @guarded
    @perm("announce")
    async def invites_cfg(req, s, guild):
        body = await req.json()
        t = ns["inv_cfg"](guild.id)
        bad = lambda msg: web.json_response({"error": msg}, status=400)
        if "enabled" in body:
            t["enabled"] = bool(body["enabled"])
            ns["save_config"]()
            if t["enabled"] and not await ns["inv_refresh"](guild):
                return bad("Tracking is on, but I need the Manage Server permission to see invites.")
        if "bonus" in body:
            b = body["bonus"] or {}
            try:
                uid, amount = int(b.get("user_id")), int(b.get("amount"))
            except (TypeError, ValueError):
                return bad("Enter a user ID and a whole number.")
            m = guild.get_member(uid)
            if not m or m.bot:
                return bad("That person isn't in this server.")
            if not -1000 <= amount <= 1000:
                return bad("Pick an amount between -1000 and 1000.")
            t["bonus"][str(uid)] = t["bonus"].get(str(uid), 0) + amount
            ns["save_config"]()
            await ns["threat"](guild, "📨 Invites adjusted", f"{m.mention} {amount:+d} by **{s['name']}** via the dashboard.",
                               color=discord.Color.orange(), user=m)
            await ns["inv_check_milestones"](guild, uid)
        return web.json_response(inv_state(guild))

    @guarded
    @perm("announce")
    async def announce_cfg(req, s, guild):
        body = await req.json()
        a = ns["ann_cfg"](guild.id)
        bad = lambda msg: web.json_response({"error": msg}, status=400)
        if "channel" in body or "role" in body:
            if "channel" in body:
                cid = str(body["channel"])
                if cid == "":
                    a["channel"] = None
                elif cid in {str(c.id) for c in guild.text_channels}:
                    a["channel"] = int(cid)
                else:
                    return bad("Pick a text channel from this server.")
            if "role" in body:
                rid = str(body["role"])
                if rid == "":
                    a["role"] = None
                elif rid in {str(r.id) for r in guild.roles if not r.is_default()}:
                    a["role"] = int(rid)
                else:
                    return bad("Pick a role from this server.")
            ns["save_config"]()
            return web.json_response(ann_state(guild))
        ping = body.get("ping", "none")
        if ping not in ns["ANN_PINGS"]:
            return bad("Unknown ping option.")
        if ping == "role" and not a["role"]:
            return bad("Set a ping role first.")
        if not a["channel"]:
            return bad("Pick a broadcast channel first.")
        try:
            if body.get("launch"):
                ch, n = await ns["ann_launch"](guild, ping=ping, by_name=s["name"])
                title = "NUKE GUARD 007 IS ONLINE"
            else:
                kind = body.get("kind", "update")
                title, text = str(body.get("title", "")).strip(), str(body.get("body", "")).strip()
                if kind not in ns["ANN_TYPES"]:
                    return bad("Unknown broadcast type.")
                if not title or not text:
                    return bad("Add a title and a message.")
                if len(title) > 80 or len(text) > 1800:
                    return bad("Title max 80 characters, message max 1800.")
                ch, n = await ns["ann_send"](guild, kind=kind, title=title, body=text, ping=ping,
                                             by_name=s["name"], rewards=bool(body.get("rewards")))
        except discord.Forbidden:
            return bad("I can't post in that channel. Check my permissions there.")
        except (discord.HTTPException, ValueError) as ex:
            return bad(str(ex) if isinstance(ex, ValueError) else "Discord refused the message.")
        await ns["threat"](guild, "📡 Broadcast sent", f"#{n:04d} “{title}” in {ch.mention} by **{s['name']}** via the dashboard.",
                           color=discord.Color.green())
        return web.json_response(ann_state(guild))

    @guarded
    async def me(req, s, _):
        gs = [g for g in bot.guilds if allowed(s["uid"], g)]
        return web.json_response({"name": s["name"],
                                  "bot": {"name": bot.user.name, "avatar": str(bot.user.display_avatar.url)},
                                  "guilds": [{"id": str(g.id), "name": g.name, "icon": str(g.icon.url) if g.icon else None,
                                              "role": "Owner" if is_owner(s["uid"], g) else "Delegate"} for g in gs],
                                  "changelog": [{"title": t, "items": i} for t, i in ns["CHANGELOG"]]})

    @guarded
    async def detail(req, s, guild):
        g = ns["gcfg"](guild.id)
        uid = s["uid"]
        L = lambda sc: lvl(uid, guild, sc)
        d = status(guild, uid)
        d.update({
            "name": guild.name, "members": guild.member_count,
            "channels": [{"id": str(c.id), "name": c.name} for c in guild.text_channels],
            "prefix": g.get("prefix") or ns["PREFIX"], "exempt_staff": g["exempt_staff"],
            "trusted": [{"id": str(u), "name": member_name(guild, u)} for u in g["trusted"]],
            "categories": [{"id": str(c.id), "name": c.name} for c in guild.categories],
            "safe": safe_list(guild),
            "structure": safe_structure(guild),
            "counts": {"warned": len(g["warns"]), "blacklisted": len(g["blacklist"]),
                       "quarantined": len(g["quarantined"])},
            "quarantined": [{"id": str(u), "name": member_name(guild, int(u))} for u in g["quarantined"]],
            "blacklist": [{"id": str(u), "name": (b.get("display") or b.get("name") or str(u)),
                           "reason": b.get("reason") or "No reason given"} for u, b in g["blacklist"].items()],
            "limits": [f"{m[0]}: {ns['lim'](guild.id, k)}" for k, m in ns["LIMIT_META"].items()],
            "limit_rows": limit_rows(guild),
            "verify": verify_state(guild),
            "roles": [{"id": str(r.id), "name": r.name} for r in assignable_roles(guild)],
            "warn_mute_at": ns["lim"](guild.id, "WARN_MUTE_AT"),
            "warns": sorted(({"id": u, "name": member_name(guild, int(u)), "count": len(w), "last": w[-1]["reason"]}
                             for u, w in g["warns"].items() if w), key=lambda x: -x["count"]),
        })
        d["owner"] = is_owner(uid, guild)
        # Redact everything the viewer wasn't delegated: the data never leaves the server.
        hidden = {"config": {"prefix": "", "exempt_staff": False, "trusted": [], "categories": [], "safe": [],
                             "structure": [], "limits": [], "limit_rows": []},
                  "verify": {"verify": None, "roles": []},
                  "members": {"blacklist": [], "warns": [], "warn_mute_at": 0},
                  "quarantine": {"quarantined": []}}
        for sc, empty in hidden.items():
            if not L(sc):
                d.update(empty)
        if not (L("config") or L("verify") or L("announce")):
            d["channels"] = []
        d["counts"] = {"warned": d["counts"]["warned"] if L("members") else None,
                       "blacklisted": d["counts"]["blacklisted"] if L("members") else None,
                       "quarantined": d["counts"]["quarantined"] if L("quarantine") else None}
        d["access"] = {sc: ("manage" if L(sc) == 2 else "view") for sc in ns["DASH_SCOPES"] if L(sc)}
        d["announce"] = ann_state(guild) if L("announce") else None
        d["invites"] = inv_state(guild) if L("announce") else None
        d["root"] = d["owner"]
        if d["root"]:
            d["delegates"] = delegates(guild)
        if L("antinuke"):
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
    @perm("antinuke", 1)
    async def scan(req, s, guild):
        return web.json_response(await ns["scan_data"](guild))

    @guarded
    @perm("antinuke")
    async def nuke(req, s, guild):
        on = bool((await req.json()).get("value"))
        await ns["set_guild_enabled"](guild.id, on)
        await ns["threat"](guild, "🛡️ Nuke Guard " + ("enabled" if on else "disabled"),
                           f"By **{s['name']}** via the dashboard.",
                           color=discord.Color.green() if on else discord.Color.orange())
        return web.json_response({"enabled": on})

    @guarded
    async def state(req, s, guild):
        return web.json_response(status(guild, s["uid"]))

    @guarded
    @perm("antiraid")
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
    @perm("antiraid")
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
    @perm("config")
    async def settings(req, s, guild):
        body = await req.json()
        g = ns["gcfg"](guild.id)
        cid = str(body.get("log_channel", ""))
        if cid.isdigit() and any(c.id == int(cid) for c in guild.text_channels):
            g["log_channel"] = int(cid)
        pfx = str(body.get("prefix", "")).strip()
        if 0 < len(pfx) <= 5 and not any(c.isspace() for c in pfx) and "`" not in pfx and not pfx.startswith("<"):
            g["prefix"] = None if pfx == ns["PREFIX"] else pfx
        g["exempt_staff"] = bool(body.get("exempt_staff"))
        ns["save_config"]()
        return web.json_response({"ok": True})

    def safe_structure(guild):
        ok = (discord.TextChannel, discord.ForumChannel)
        groups = []
        top = sorted((c for c in guild.channels if isinstance(c, ok) and c.category is None), key=lambda c: c.position)
        if top:
            groups.append({"id": None, "name": "", "channels": [{"id": str(c.id), "name": c.name} for c in top]})
        for cat in guild.categories:
            chans = [c for c in cat.channels if isinstance(c, ok)]
            if chans:
                groups.append({"id": str(cat.id), "name": cat.name,
                               "channels": [{"id": str(c.id), "name": c.name} for c in chans]})
        return groups

    def safe_list(guild):
        out = []
        for i in ns["gcfg"](guild.id)["safe_channels"]:
            c = guild.get_channel(i)
            if c:
                out.append({"id": str(i), "name": c.name, "category": isinstance(c, discord.CategoryChannel)})
        return out

    @guarded
    @perm("config")
    async def safe_cfg(req, s, guild):
        body = await req.json()
        ids = ns["gcfg"](guild.id)["safe_channels"]
        if body.get("clear"):
            ids.clear()
        a, r_ = str(body.get("add", "")).strip(), str(body.get("remove", "")).strip()
        if a.isdigit():
            c = guild.get_channel(int(a))
            if not isinstance(c, (discord.TextChannel, discord.CategoryChannel, discord.ForumChannel)):
                return web.json_response({"error": "Unknown channel."}, status=400)
            if c.id not in ids:
                ids.append(c.id)
        if r_.isdigit() and int(r_) in ids:
            ids.remove(int(r_))
        ns["save_config"]()
        return web.json_response(safe_list(guild))

    @guarded
    @perm("config")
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

    @guarded
    @perm("config")
    async def limits(req, s, guild):
        body = await req.json()
        g = ns["gcfg"](guild.id)
        changes = {}
        for k, m in ns["LIMIT_META"].items():
            v = str(body.get(k, "")).strip()
            if k not in body or not v:
                continue
            if not v.isdigit() or not m[1] <= int(v) <= m[2]:
                return web.json_response({"error": f"{m[0]} must be a number from {m[1]} to {m[2]}."}, status=400)
            changes[k] = int(v)
        if body.get("reset"):
            g["limits"].clear()
        for k, v in changes.items():
            if v == ns[k]:
                g["limits"].pop(k, None)
            else:
                g["limits"][k] = v
        ns["save_config"]()
        await ns["threat"](guild, "⚙️ Limits changed", f"By **{s['name']}** via the dashboard.",
                           color=discord.Color.blurple())
        return web.json_response(limit_rows(guild))

    @guarded
    @perm("verify")
    async def verify_cfg(req, s, guild):
        body = await req.json()
        v = ns["gcfg"](guild.id)["verify"]
        bad = lambda msg: web.json_response({"error": msg}, status=400)
        if "role" in body:
            rid = str(body["role"])
            if rid == "":
                v["role"] = None
            elif rid in {str(r.id) for r in assignable_roles(guild)}:
                v["role"] = int(rid)
            else:
                return bad("Pick a normal role below the bot's top role, without Administrator.")
        if "member_role" in body:
            mid = str(body["member_role"])
            if mid == "":
                v["member_role"] = None
            elif mid in {str(r.id) for r in assignable_roles(guild)}:
                v["member_role"] = int(mid)
            else:
                return bad("Pick a normal role below the bot's top role, without Administrator.")
        if body.get("sync"):
            if guild.id in ns["verify_sync_running"]:
                return bad("A sync is already running.")
            ns["verify_sync_running"].add(guild.id)
            try:
                r = await ns["verify_sync"](guild, apply=True)
            except discord.HTTPException:
                return bad("I need Manage Roles for that.")
            finally:
                ns["verify_sync_running"].discard(guild.id)
            if r.get("error"):
                return bad(r["error"])
            await ns["threat"](guild, "🔄 Verify sync", f"By **{s['name']}** via the dashboard. -{len(r['remove'])} / +{len(r['add'])} Unverified.",
                               color=discord.Color.orange())
            out = verify_state(guild)
            out["sync_msg"] = (f"Removed Unverified from {len(r['remove'])}, gave it to {len(r['add'])}."
                               + (f" {r['failed']} failed." if r["failed"] else ""))
            return web.json_response(out)
        if body.get("lock") or body.get("unlock"):
            ch = guild.get_channel(v["channel"]) if v["channel"] else None
            if body.get("lock") and (not ch or not v["role"]):
                return bad("Pick the Verified role and the channel (and save) first.")
            try:
                if body.get("lock"):
                    await ns["verify_lock"](guild)
                else:
                    await ns["verify_unlock"](guild)
            except discord.HTTPException:
                return bad("I need Manage Roles and Manage Channels for that.")
            await ns["threat"](guild, "🔒 Verification lock" if body.get("lock") else "🔓 Verification unlock",
                               f"By **{s['name']}** via the dashboard.", color=discord.Color.orange())
            return web.json_response(verify_state(guild))
        if "channel" in body:
            cid = str(body["channel"])
            if cid == "":
                v["channel"] = None
            elif cid.isdigit() and any(c.id == int(cid) for c in guild.text_channels):
                v["channel"] = int(cid)
            else:
                return bad("Unknown channel.")
        if "enabled" in body:
            if body["enabled"] and not v["role"]:
                return bad("Pick the Verified role first.")
            v["enabled"] = bool(body["enabled"])
        if body.get("post"):
            ch = guild.get_channel(v["channel"]) if v["channel"] else None
            if not ch or not v["role"]:
                return bad("Pick both a role and a channel first.")
            try:
                await ns["verify_post_panel"](ch)
            except discord.HTTPException:
                return bad("I can't post in that channel. Give the bot Send Messages and Embed Links there.")
            v["enabled"] = True
        if v["enabled"]:
            try:
                await ns["verify_ensure_unverified"](guild)
            except discord.HTTPException:
                return bad("I need Manage Roles to create the Unverified role.")
        ns["save_config"]()
        await ns["threat"](guild, "✅ Verification updated", f"By **{s['name']}** via the dashboard.",
                           color=discord.Color.green())
        return web.json_response(verify_state(guild))

    @guarded
    @perm("members", 1)
    async def members(req, s, guild):
        q = req.query.get("q", "").strip().lower()
        out = []
        if len(q) >= 2:
            for m in guild.members:
                if q in m.name.lower() or q in m.display_name.lower() or q == str(m.id):
                    out.append(member_row(guild, m))
                    if len(out) >= 12:
                        break
        return web.json_response(out)

    @guarded
    async def member_action(req, s, guild):
        body = await req.json()
        act, uid = str(body.get("action", "")), str(body.get("user_id", ""))
        if lvl(s["uid"], guild, "quarantine" if act in ("quarantine", "unquarantine") else "members") < 2:
            return web.json_response({"error": "No access to that action. Ask the server owner to delegate it."}, status=403)
        reason = (str(body.get("reason", "")).strip() or "No reason")[:300]
        g = ns["gcfg"](guild.id)
        who = f"**{s['name']}** via the dashboard"
        bad = lambda msg: web.json_response({"error": msg}, status=400)
        if act == "unblacklist":
            if ns["bl_server"](guild.id).pop(uid, None) is None:
                return bad("They aren't on this server's blacklist.")
            ns["save_config"]()
            await ns["threat"](guild, "✅ Removed from blacklist", f"**User ID:** {uid}\n**By:** {who}\n"
                               "They stay banned until unbanned.", color=discord.Color.green())
            return web.json_response({"ok": True})
        if not uid.isdigit():
            return bad("Bad user id.")
        m = guild.get_member(int(uid))
        if not m:
            return bad("That member isn't in the server.")
        if act == "clearwarns":
            if (err := can_touch(s["uid"], guild, m)):
                return bad(err)
            g["warns"].pop(uid, None)
            ns["save_config"]()
            await ns["threat"](guild, "🧹 Warnings cleared", f"**User:** {m.mention}\n**By:** {who}",
                               color=discord.Color.green(), user=m)
            return web.json_response({"ok": True, "member": member_row(guild, m)})
        err = can_touch(s["uid"], guild, m)
        if err:
            return bad(err)
        try:
            if act == "warn":
                w = g["warns"].setdefault(uid, [])
                w.append({"by": s["uid"], "reason": reason, "ts": int(time.time())})
                ns["save_config"]()
                extra, at = "", ns["lim"](guild.id, "WARN_MUTE_AT")
                if at and len(w) >= at and not m.is_timed_out():
                    await m.timeout(timedelta(minutes=ns["WARN_MUTE_MINUTES"]), reason=f"{len(w)} warnings")
                    extra = f"\nAuto-muted for {ns['WARN_MUTE_MINUTES']}m."
                await ns["threat"](guild, "⚠️ Warn", f"**User:** {m.mention}\n**By:** {who}\n**Total:** {len(w)}\n"
                                   f"**Reason:** {reason}{extra}", color=discord.Color.orange(), user=m)
            elif act == "mute":
                mins = max(1, min(int(body.get("minutes") or ns["lim"](guild.id, "MUTE_MINUTES")), 40320))
                await m.timeout(timedelta(minutes=mins), reason=f"{s['name']} (dashboard): {reason}")
                await ns["threat"](guild, "🔇 Mute", f"**User:** {m.mention}\n**By:** {who}\n**Length:** {mins}m\n"
                                   f"**Reason:** {reason}", color=discord.Color.orange(), user=m)
            elif act == "unmute":
                await m.timeout(None, reason=f"Unmuted by {s['name']} (dashboard)")
                await ns["threat"](guild, "🔊 Unmute", f"**User:** {m.mention}\n**By:** {who}",
                                   color=discord.Color.green(), user=m)
            elif act == "quarantine":
                if uid in g["quarantined"]:
                    return bad("Already quarantined.")
                role = await ns["get_quarantine_role"](guild, create=False)
                lock_task = None
                if not role:
                    role = await ns["get_quarantine_role"](guild, lock=False)
                    lock_task = asyncio.create_task(ns["lock_channels"](guild, role))
                removable = [r for r in m.roles if not r.is_default() and not r.managed and r != role
                             and r < guild.me.top_role]
                g["quarantined"][uid] = [r.id for r in removable]
                ns["save_config"]()
                keep = [r for r in m.roles if not r.is_default() and r not in removable and r != role]
                await m.edit(roles=keep + [role], reason=f"Quarantined by {s['name']} (dashboard): {reason}")
                if lock_task:
                    await lock_task
                await ns["threat"](guild, "🧪 Quarantine", f"**User:** {m.mention}\n**By:** {who}\n"
                                   f"**Roles stripped:** {len(removable)}\n**Reason:** {reason}",
                                   color=discord.Color.orange(), user=m)
            elif act == "unquarantine":
                saved = g["quarantined"].get(uid)
                if saved is None:
                    return bad("That member isn't quarantined.")
                role = await ns["get_quarantine_role"](guild, create=False)
                restore = [r for r in (guild.get_role(i) for i in saved)
                           if r and not r.managed and r < guild.me.top_role]
                keep = [r for r in m.roles if not r.is_default() and r != role]
                await m.edit(roles=list({r.id: r for r in keep + restore}.values()),
                             reason=f"Unquarantined by {s['name']} (dashboard)")
                del g["quarantined"][uid]
                ns["save_config"]()
                await ns["threat"](guild, "✅ Unquarantine", f"**User:** {m.mention}\n**By:** {who}\n"
                                   f"**Roles restored:** {len(restore)}", color=discord.Color.green(), user=m)
            else:
                return bad("Unknown action.")
        except discord.HTTPException:
            return bad("Discord refused that. Check the bot's permissions and role position.")
        return web.json_response({"ok": True, "member": member_row(guild, m)})

    @guarded
    async def help_api(req, s, _):
        return web.json_response([
            {"emoji": e, "title": t, "secure": t in ns["SECURE_MODULES"],
             "rows": [{"usage": u, "desc": d} for u, d in rows]}
            for e, t, rows in ns["help_pages"](ns["PREFIX"])])

    @guarded
    async def games_api(req, s, _):
        games = ns["_all_games"]()
        usage = {n: a for n, (_d, _c, a) in ns["ARCADE"].items()}
        cats = [("classic", "🏛", "Classic")] + [(k, e, t) for k, (e, t) in ns["ARCADE_CATS"].items() if k != "classic"]
        out = []
        for k, e, t in cats:
            rows = [{"usage": (n + " " + usage[n]).strip() if usage.get(n) else n, "desc": d.split(" (")[0]}
                    for n, (d, c) in games.items() if c == k]
            if rows:
                out.append({"emoji": e, "title": t, "secure": False, "rows": rows})
        return web.json_response(out)

    if _sec_headers not in app.middlewares:
        app.middlewares.append(_sec_headers)
    r = app.router
    r.add_get("/dashboard", page)
    r.add_get("/dashboard/login", login)
    r.add_get("/dashboard/callback", callback)
    r.add_get("/dashboard/logout", logout)
    r.add_get("/api/me", me)
    r.add_get("/api/help", help_api)
    r.add_get("/api/games", games_api)
    r.add_get(r"/api/guild/{gid:\d+}", detail)
    r.add_get(r"/api/guild/{gid:\d+}/state", state)
    r.add_get(r"/api/guild/{gid:\d+}/scan", scan)
    r.add_post(r"/api/guild/{gid:\d+}/nuke", nuke)
    r.add_post(r"/api/guild/{gid:\d+}/enabled", set_enabled)
    r.add_post(r"/api/guild/{gid:\d+}/lockdown", set_lockdown)
    r.add_post(r"/api/guild/{gid:\d+}/settings", settings)
    r.add_post(r"/api/guild/{gid:\d+}/trusted", trusted)
    r.add_post(r"/api/guild/{gid:\d+}/safe", safe_cfg)
    r.add_post(r"/api/guild/{gid:\d+}/limits", limits)
    r.add_get(r"/api/guild/{gid:\d+}/members", members)
    r.add_post(r"/api/guild/{gid:\d+}/verify", verify_cfg)
    r.add_post(r"/api/guild/{gid:\d+}/announce", announce_cfg)
    r.add_post(r"/api/guild/{gid:\d+}/invites", invites_cfg)
    r.add_post(r"/api/guild/{gid:\d+}/member", member_action)
    r.add_post(r"/api/guild/{gid:\d+}/access", access_cfg)
    logging.info("Dashboard ready at %s/dashboard", BASE)


LANDING = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Anti-Raid Bot</title><meta name="theme-color" content="#0a0710">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Chakra+Petch:wght@500;600;700&family=JetBrains+Mono:wght@400;600&display=swap" rel="stylesheet">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Ctext y='.9em' font-size='90'%3E%F0%9F%9B%A1%3C/text%3E%3C/svg%3E">
<style>
:root{color-scheme:dark;--bg:#0a0710;--ink:#fff3ec;--mut:#a58f9c;--ember:#ff6b35;--hot:#ff2e93;--lime:#9dff4a;--gold:#ffb020;--line:rgba(255,170,130,.17);--panel:rgba(30,17,30,.6);--grad:linear-gradient(100deg,#ffb020,#ff6b35 45%,#ff2e93)}
[hidden]{display:none!important}
*{box-sizing:border-box}html{scroll-behavior:smooth;-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 "Chakra Petch",system-ui,sans-serif;overflow-x:hidden}
body::before{content:"";position:fixed;inset:0;z-index:0;pointer-events:none;background-image:linear-gradient(rgba(255,107,53,.06) 1px,transparent 1px),linear-gradient(90deg,rgba(255,107,53,.06) 1px,transparent 1px);background-size:54px 54px;-webkit-mask-image:radial-gradient(ellipse at 50% 20%,#000 5%,transparent 72%);mask-image:radial-gradient(ellipse at 50% 20%,#000 5%,transparent 72%);animation:grid 16s linear infinite}
@keyframes grid{to{background-position:0 54px,0 0}}
.aurora{position:fixed;inset:0;z-index:0;pointer-events:none;overflow:hidden;filter:blur(70px);opacity:.55}
.aurora i{position:absolute;border-radius:50%;animation:drift 22s ease-in-out infinite alternate}
.aurora i:nth-child(1){width:46vmax;height:46vmax;left:-12vmax;top:-14vmax;background:#ff6b35}
.aurora i:nth-child(2){width:40vmax;height:40vmax;right:-14vmax;top:20vh;background:#ff2e93;animation-duration:28s}
.aurora i:nth-child(3){width:32vmax;height:32vmax;left:30vw;bottom:-16vmax;background:#7a3cff;animation-duration:34s;opacity:.7}
@keyframes drift{to{transform:translate(8vmax,6vmax) scale(1.18)}}
#fx{position:fixed;inset:0;z-index:0;pointer-events:none}
main,nav,footer{position:relative;z-index:1}
.wrap{width:min(1080px,92vw);margin:0 auto}
a{color:inherit;text-decoration:none}
.mono{font-family:"JetBrains Mono",ui-monospace,monospace}
nav{position:sticky;top:0;z-index:20;backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);background:rgba(10,7,16,.55);border-bottom:1px solid var(--line);padding-top:env(safe-area-inset-top,0)}
nav .wrap{display:flex;align-items:center;gap:18px;height:62px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;font-size:15px}
.brand img{width:30px;height:30px;border-radius:9px;box-shadow:0 0 14px rgba(255,107,53,.6)}
.links{margin-left:auto;display:flex;gap:22px;font:500 12px "JetBrains Mono",monospace;letter-spacing:.16em;text-transform:uppercase;color:var(--mut)}
.links a:hover{color:var(--gold)}
.btn{position:relative;display:inline-flex;align-items:center;gap:10px;padding:11px 20px;border-radius:12px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;font-size:13px;border:1px solid var(--line);background:rgba(255,255,255,.04);transition:transform .2s,box-shadow .2s,border-color .2s;overflow:hidden}
.btn:hover{transform:translateY(-2px);border-color:var(--ember);box-shadow:0 0 22px rgba(255,107,53,.35)}
.btn.pri{background:var(--grad);background-size:200% 100%;color:#1a0803;border-color:transparent;animation:flow 5s linear infinite;box-shadow:0 0 26px rgba(255,80,60,.4)}
.btn.pri:hover{box-shadow:0 0 38px rgba(255,46,147,.6)}
.btn.pri::after{content:"";position:absolute;top:0;left:-60%;width:40%;height:100%;background:linear-gradient(100deg,transparent,rgba(255,255,255,.55),transparent);transform:skewX(-20deg);animation:sheen 3.6s ease-in-out infinite}
@keyframes flow{to{background-position:200% 0}}@keyframes sheen{0%,55%{left:-60%}100%{left:130%}}
nav .btn{padding:8px 16px;font-size:12px}
.hero{padding:clamp(54px,10vw,110px) 0 40px;text-align:center}
.pill{display:inline-flex;align-items:center;gap:9px;padding:6px 14px;border:1px solid var(--line);border-radius:99px;font:600 12px "JetBrains Mono",monospace;letter-spacing:.14em;color:var(--mut);background:rgba(255,255,255,.03)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--lime);box-shadow:0 0 0 0 rgba(157,255,74,.7);animation:ping 2s infinite}
@keyframes ping{70%{box-shadow:0 0 0 10px rgba(157,255,74,0)}100%{box-shadow:0 0 0 0 rgba(157,255,74,0)}}
h1{margin:22px 0 10px;font-size:clamp(40px,10vw,92px);line-height:1;letter-spacing:.01em;text-transform:uppercase;font-weight:700;background:linear-gradient(100deg,#fff3ec 0,#ffb020 30%,#ff6b35 55%,#ff2e93 80%,#fff3ec 100%);background-size:250% 100%;-webkit-background-clip:text;background-clip:text;color:transparent;animation:shim 7s linear infinite;filter:drop-shadow(0 0 28px rgba(255,80,60,.35))}
@keyframes shim{to{background-position:250% 0}}
.tag{max-width:640px;margin:0 auto;color:var(--mut);font-size:clamp(16px,2.4vw,19px)}
.cta{display:flex;gap:14px;justify-content:center;flex-wrap:wrap;margin:30px 0 8px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin-top:44px}
.stat{padding:16px 10px;border:1px solid var(--line);border-radius:16px;background:var(--panel);backdrop-filter:blur(8px)}
.stat b{display:block;font-size:30px;font-weight:700;background:var(--grad);-webkit-background-clip:text;background-clip:text;color:transparent}
.stat span{font:500 11px "JetBrains Mono",monospace;letter-spacing:.2em;color:var(--mut);text-transform:uppercase}
section{padding:clamp(48px,8vw,90px) 0}
.eb{font:600 12px "JetBrains Mono",monospace;letter-spacing:.3em;text-transform:uppercase;color:var(--ember)}.eb::before{content:"// ";opacity:.6}
h2{margin:6px 0 10px;font-size:clamp(28px,5vw,44px);text-transform:uppercase;letter-spacing:.02em;line-height:1.1}
.lead{color:var(--mut);max-width:620px;margin:0 0 28px}
.rv{opacity:0;transform:translateY(26px);transition:opacity .8s,transform .8s cubic-bezier(.2,.8,.2,1)}.rv.in{opacity:1;transform:none}
.term{border:1px solid var(--line);border-radius:18px;background:rgba(14,8,16,.78);box-shadow:0 20px 60px rgba(0,0,0,.45),0 0 40px rgba(255,46,147,.08);overflow:hidden}
.tb{display:flex;align-items:center;gap:8px;padding:12px 16px;border-bottom:1px solid var(--line);background:rgba(255,255,255,.03);font:600 12px "JetBrains Mono",monospace;color:var(--mut)}
.tb i{width:11px;height:11px;border-radius:50%;background:#ff5f56}.tb i:nth-child(2){background:#ffbd2e}.tb i:nth-child(3){background:#27c93f}.tb span{margin-left:8px}
.tbody{padding:22px clamp(16px,3vw,30px);font:14px/1.85 "JetBrains Mono",monospace;min-height:340px}
.tbody h3{margin:0;font:700 17px "JetBrains Mono",monospace;color:var(--gold)}.tbody h3::before{content:"## ";color:var(--hot)}
.tbody p{margin:2px 0 14px;color:#e6cfc6}.tbody code{color:var(--lime);background:rgba(157,255,74,.08);padding:1px 7px;border-radius:6px}
.tbody li{margin:2px 0;color:#e6cfc6;list-style:none}.tbody li::before{content:"▸ ";color:var(--ember)}.tbody ul{padding:0;margin:2px 0 14px}
.cur::after{content:"▍";color:var(--ember);animation:blink 1s steps(1) infinite}@keyframes blink{50%{opacity:0}}
.ln{opacity:0;transform:translateX(-10px);transition:.5s}.ln.on{opacity:1;transform:none}
.reactor{display:grid;gap:34px;align-items:center}
@media(min-width:900px){.reactor{grid-template-columns:1.05fr 1fr}}
.orbit{position:relative;width:min(94vw,560px);aspect-ratio:1;margin:0 auto;--ps:running}
.orbit.hold{--ps:paused}
.ring{position:absolute;border-radius:50%;border:1px dashed var(--rc);animation:spin var(--d) linear infinite var(--dir,normal);animation-play-state:var(--ps);box-shadow:inset 0 0 40px -18px var(--rc)}
@keyframes spin{to{transform:rotate(360deg)}}
.nd{position:absolute;width:0;height:0}.nd>i{display:block;animation:spin var(--d) linear infinite var(--ndir,reverse);animation-play-state:var(--ps)}
.nd button{position:absolute;left:0;top:0;transform:translate(-50%,-50%);width:clamp(46px,10.5vw,60px);height:clamp(46px,10.5vw,60px);border-radius:18px;border:1px solid var(--c);background:rgba(18,10,20,.9);color:var(--ink);font-size:clamp(19px,4.6vw,25px);cursor:pointer;display:grid;place-items:center;transition:transform .25s,box-shadow .25s,background .25s;box-shadow:0 0 16px -4px var(--c);padding:0}
.nd button:hover{transform:translate(-50%,-50%) scale(1.15);box-shadow:0 0 26px var(--c)}
.nd button.on{transform:translate(-50%,-50%) scale(1.25);background:var(--c);box-shadow:0 0 34px var(--c)}
.nd button small{position:absolute;top:calc(100% + 5px);font:600 9px "JetBrains Mono",monospace;letter-spacing:.08em;white-space:nowrap;color:var(--ink);text-transform:uppercase;opacity:.85;text-shadow:0 1px 6px #000}
.core{position:absolute;inset:38%;border-radius:50%;display:grid;place-items:center;background:radial-gradient(circle,rgba(255,107,53,.35),rgba(255,46,147,.1) 70%,transparent);z-index:2}
.core img{width:62%;height:62%;border-radius:50%;object-fit:cover;box-shadow:0 0 30px rgba(255,107,53,.8)}
.core::before,.core::after{content:"";position:absolute;inset:0;border-radius:50%;border:2px solid var(--ember);animation:wave 3s ease-out infinite}.core::after{animation-delay:1.5s;border-color:var(--hot)}
@keyframes wave{from{transform:scale(.6);opacity:.9}to{transform:scale(2.1);opacity:0}}
.legend{display:flex;gap:10px;flex-wrap:wrap;justify-content:center;margin-top:18px}
.legend span{display:inline-flex;align-items:center;gap:8px;font:600 11px "JetBrains Mono",monospace;letter-spacing:.14em;color:var(--mut);text-transform:uppercase}.legend b{width:10px;height:10px;border-radius:3px;background:var(--c);box-shadow:0 0 10px var(--c)}
.dp{border:1px solid var(--line);border-radius:22px;padding:26px;background:var(--panel);backdrop-filter:blur(10px);min-height:250px;position:relative;overflow:hidden}
.dp::before{content:"";position:absolute;left:0;top:0;height:3px;width:100%;background:var(--c,var(--ember));box-shadow:0 0 18px var(--c,var(--ember))}
.dp .rt{font:600 11px "JetBrains Mono",monospace;letter-spacing:.24em;color:var(--c);text-transform:uppercase}
.dp h3{margin:6px 0 8px;font-size:28px;text-transform:uppercase}.dp p{color:#e6cfc6;margin:0 0 16px}
.dp.sw{animation:swap .45s ease}@keyframes swap{from{opacity:0;transform:translateY(12px)}}
.chips{display:flex;flex-wrap:wrap;gap:8px}.chip{font:600 12.5px "JetBrains Mono",monospace;padding:6px 12px;border-radius:9px;border:1px solid var(--line);background:rgba(255,255,255,.04);color:var(--lime);cursor:pointer;transition:.2s}.chip:hover{border-color:var(--lime);box-shadow:0 0 14px rgba(157,255,74,.3)}
.hint{font:12px "JetBrains Mono",monospace;color:var(--mut);margin-top:14px}
.owner{display:grid;gap:26px;align-items:center;border:1px solid var(--line);border-radius:26px;padding:clamp(22px,4vw,40px);background:linear-gradient(135deg,rgba(255,107,53,.1),rgba(255,46,147,.08) 60%,rgba(30,17,30,.6));position:relative;overflow:hidden}
@media(min-width:760px){.owner{grid-template-columns:auto 1fr}}
.av{position:relative;width:132px;height:132px;margin:0 auto}
.av img{width:100%;height:100%;border-radius:50%;object-fit:cover;position:relative;z-index:1;border:3px solid #0a0710}
.av::before{content:"";position:absolute;inset:-6px;border-radius:50%;background:conic-gradient(var(--gold),var(--ember),var(--hot),#7a3cff,var(--gold));animation:spin 6s linear infinite}
.owner h3{margin:0;font-size:32px;text-transform:uppercase}.owner .role{font:600 12px "JetBrains Mono",monospace;letter-spacing:.22em;color:var(--ember);text-transform:uppercase}
.owner p{color:#e6cfc6;margin:10px 0 18px;max-width:560px}
.big{text-align:center;border:1px solid var(--line);border-radius:28px;padding:clamp(34px,6vw,64px) 20px;background:radial-gradient(600px 240px at 50% 0,rgba(255,107,53,.22),transparent 70%),var(--panel)}
.big h2{margin-bottom:8px}.big .cta{margin-bottom:0}
footer{padding:30px 0 calc(40px + env(safe-area-inset-bottom,0));text-align:center;color:var(--mut);font:12px "JetBrains Mono",monospace;letter-spacing:.14em}
.dock{position:fixed;z-index:30;left:50%;bottom:calc(14px + env(safe-area-inset-bottom,0));transform:translate(-50%,120px);transition:transform .45s cubic-bezier(.2,.8,.2,1);display:none}
.dock.show{transform:translate(-50%,0)}@media(max-width:700px){.dock{display:block}.links{display:none}nav .btn{margin-left:auto}}
.dock .btn{box-shadow:0 10px 36px rgba(0,0,0,.6),0 0 30px rgba(255,80,60,.5)}
.toast{position:fixed;left:50%;bottom:90px;transform:translateX(-50%);z-index:60;padding:9px 16px;border-radius:10px;background:#1c0f1c;border:1px solid var(--lime);color:var(--lime);font:600 12px "JetBrains Mono",monospace;opacity:0;pointer-events:none;transition:opacity .25s}.toast.on{opacity:1}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}.rv,.ln{opacity:1;transform:none}}
</style></head><body>
<div class="aurora"><i></i><i></i><i></i></div><canvas id="fx"></canvas>
<nav><div class="wrap"><a class="brand" href="#top"><img id="nav-av" alt="" src="data:image/gif;base64,R0lGODlhAQABAAAAACH5BAEKAAEALAAAAAABAAEAAAICTAEAOw=="><span id="nav-name">Anti-Raid</span></a>
<div class="links"><a href="#readme">Readme</a><a href="#modules">Modules</a><a href="#owner">Owner</a></div>
<a class="btn pri dashbtn" href="/dashboard" hidden>Dashboard ↗</a></div></nav>
<main id="top">
<div class="wrap hero">
<span class="pill"><i class="dot"></i><span id="st">CONNECTING…</span></span>
<h1 id="h1">Anti-Raid</h1>
<p class="tag">A Discord bot that guards your server against raids and nukes, keeps members in line, and keeps the community alive with games, invites and announcements.</p>
<div class="cta"><a class="btn pri dashbtn" href="/dashboard" hidden>Open Dashboard</a><a class="btn" id="inv" href="#" hidden>Add to Discord</a><a class="btn" href="#readme">Read me ↓</a></div>
<div class="stats"><div class="stat"><b data-k="servers">0</b><span>Servers</span></div><div class="stat"><b data-k="members">0</b><span>Members</span></div><div class="stat"><b data-k="commands">0</b><span>Commands</span></div><div class="stat"><b data-k="games">0</b><span>Games</span></div><div class="stat"><b id="up">0</b><span>Uptime</span></div></div>
</div>

<section id="readme"><div class="wrap rv"><div class="eb">README</div><h2>What is this?</h2><p class="lead">Everything the bot does, in one scroll.</p>
<div class="term"><div class="tb"><i></i><i></i><i></i><span>README.md</span></div><div class="tbody" id="tb">
<div class="ln"><h3 id="r-name">Anti-Raid</h3><p>A moderation and protection bot for Discord, with a web dashboard to run it all from your browser.</p></div>
<div class="ln"><h3>What it does</h3><ul><li><b>Stops raids.</b> Spots mass joins and spam, and locks the server down automatically.</li><li><b>Stops nukes.</b> Watches the audit log, strips roles and reverts damage from anyone going destructive.</li><li><b>Moderates.</b> Mute, kick, ban, warn, quarantine and blacklist, plus auto-mod.</li><li><b>Verifies.</b> A button gate that keeps bots and raiders out of your channels.</li><li><b>Entertains.</b> A built-in arcade, invite tracking with rewards, and sci-fi announcements.</li></ul></div>
<div class="ln"><h3>Quick start</h3><ul><li>Invite the bot and give it a role above the ones it should manage.</li><li>Run <code class="pf">₹</code><code>help</code> to browse every command.</li><li>Run <code class="pf">₹</code><code>dashboard</code> to get the control panel link.</li></ul></div>
<div class="ln"><h3>Who can use the dashboard</h3><p>The server owner and the bot owner. They can delegate any section to others as view-only or manage.</p><span class="cur"></span></div>
</div></div></div></section>

<section id="modules"><div class="wrap rv"><div class="eb">MODULES</div><h2>The Reactor</h2><p class="lead">Three rings orbit the core. Tap any module to inspect it.</p>
<div class="reactor"><div><div class="orbit" id="orbit"><div class="core"><img id="core-av" alt="" src="data:image/gif;base64,R0lGODlhAQABAAAAACH5BAEKAAEALAAAAAABAAEAAAICTAEAOw=="></div></div>
<div class="legend"><span style="--c:#ff6b35"><b></b>Shield · defend</span><span style="--c:#ff2e93"><b></b>Command · control</span><span style="--c:#9dff4a"><b></b>Pulse · engage</span></div></div>
<div class="dp" id="dp"></div></div></div></section>

<section id="owner"><div class="wrap rv"><div class="eb">ABOUT THE OWNER</div><h2>Who runs this</h2><p class="lead"></p>
<div class="owner"><div class="av"><img id="o-av" alt="" src="data:image/gif;base64,R0lGODlhAQABAAAAACH5BAEKAAEALAAAAAABAAEAAAICTAEAOw=="></div>
<div><div class="role">Bot owner &amp; developer</div><h3 id="o-name">The Owner</h3><p id="o-bio"></p><div class="cta" style="justify-content:flex-start;margin:0"><a class="btn" id="o-link" href="#" target="_blank" rel="noopener" hidden>Say hi</a></div></div></div></div></section>

<section id="go"><div class="wrap rv"><div class="big"><div class="eb">READY?</div><h2>Take control of your server</h2><p class="lead" style="margin:0 auto 24px">Sign in with Discord to open the command centre.</p>
<div class="cta"><a class="btn pri dashbtn" href="/dashboard" hidden>Open Dashboard</a><a class="btn" id="inv2" href="#" hidden>Add to Discord</a></div></div></div></section>
</main>
<footer><div class="wrap">© <span id="yr"></span> <span id="ft-name">Anti-Raid</span> · BUILT FOR DISCORD</div></footer>
<div class="dock" id="dock"><a class="btn pri dashbtn" href="/dashboard" hidden>Dashboard ↗</a></div><div class="toast" id="toast"></div>
<script>
const $=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)],T=(e,t)=>{e.textContent=t};
let PF='₹';
const RINGS=[
{n:'Shield',c:'#ff6b35',inset:0,d:120,dir:'normal',mods:[
['🚨','Anti-Raid','Detects mass joins and spam waves, then locks channels before the damage spreads. Lifts the lockdown when it is safe.',['help raid']],
['🔒','Nuke Guard','Watches the audit log for mass deletes and permission abuse. Strips the attacker\'s roles, reverts changes and bans them.',['/antinuke','/whitelist']],
['🤖','Auto-Mod','Per-channel automod for spam, links and mentions, with trusted users and safe channels.',['help automod']],
['✅','Verification','A button gate with an Unverified role, so new accounts stay out until they pass.',['help verify']],
['🚫','Blacklist','Permanently flags known troublemakers per server so they cannot slip back in.',['help blacklist']],
['🧪','Quarantine','Isolates a suspicious member on the spot, then releases them when cleared.',['help quarantine']]]},
{n:'Command',c:'#ff2e93',inset:17,d:90,dir:'reverse',mods:[
['🛡️','Moderation','Mute, unmute, kick and ban with short durations like 10s, 5m or 2h.',['m @user 10m spam','kick @user','um @user']],
['⚠️','Warnings','Track warnings per member and auto-mute at a limit you set.',['help warn']],
['🎭','Roles','Role tools and role info without leaving chat.',['roleinfo @role']],
['🕵️','Snipe','Recover recently deleted or edited messages.',['help snipe']],
['🖥️','Dashboard','Run everything from the browser: limits, members, verification, logs. Delegate sections to your staff.',['dashboard','dashaccess']]]},
{n:'Pulse',c:'#9dff4a',inset:34,d:65,dir:'normal',mods:[
['🎮','Games','A full arcade of quiz, word, solo and multiplayer games, playable from chat or /play.',['play','games']],
['📡','Announcements','Sci-fi styled broadcasts with ping options, reward buttons and a live preview.',['announce']],
['📨','Invites','Tracks who invited who, shows a leaderboard and posts reward milestones.',['invites','invitetop']],
['📊','Messages','Message stats and activity at a glance.',['help messages']]]}];
const orbit=$('#orbit'),dp=$('#dp');let nodes=[],cur=0,auto=true;
RINGS.forEach((R,ri)=>{const r=document.createElement('div');r.className='ring';r.style.cssText=`inset:${R.inset}%;--rc:${R.c}55;--d:${R.d}s;--dir:${R.dir}`;
 const ndir=R.dir==='normal'?'reverse':'normal';
 R.mods.forEach((m,i)=>{const a=(i/R.mods.length)*2*Math.PI-Math.PI/2+ri*.5,x=50+50*Math.cos(a),y=50+50*Math.sin(a);
  const nd=document.createElement('div');nd.className='nd';nd.style.cssText=`left:${x}%;top:${y}%;--d:${R.d}s;--ndir:${ndir}`;
  const b=document.createElement('button');b.style.setProperty('--c',R.c);b.setAttribute('aria-label',m[1]);b.innerHTML=`${m[0]}<small>${m[1]}</small>`;
  const k=nodes.length;b.onclick=()=>{auto=false;pick(k,true)};nd.append(document.createElement('i'));nd.firstChild.append(b);r.append(nd);nodes.push({b,R,m})});
 orbit.append(r)});
function pick(k,hold){cur=k;const {R,m}=nodes[k];nodes.forEach((n,i)=>n.b.classList.toggle('on',i===k));orbit.classList.toggle('hold',!!hold);
 dp.style.setProperty('--c',R.c);dp.classList.remove('sw');void dp.offsetWidth;dp.classList.add('sw');dp.innerHTML='';
 const mk=(t,c,x)=>{const e=document.createElement(t);e.className=c||'';if(x)e.textContent=x;dp.append(e);return e};
 mk('div','rt',`${R.n} ring · module ${String(k+1).padStart(2,'0')}/${nodes.length}`);mk('h3','',m[0]+' '+m[1]);mk('p','',m[2]);
 const ch=mk('div','chips');m[3].forEach(c=>{const s=document.createElement('button');s.className='chip';const t=c[0]==='/'?c:PF+c;s.textContent=t;s.onclick=()=>{navigator.clipboard&&navigator.clipboard.writeText(t).catch(()=>{});toast('Copied '+t)};ch.append(s)});
 mk('div','hint',hold?'Orbit paused · tap another module':'Auto-scanning modules…')}
setInterval(()=>{if(auto)pick((cur+1)%nodes.length,false)},4200);pick(0,false);
function toast(t){const e=$('#toast');T(e,t);e.classList.add('on');setTimeout(()=>e.classList.remove('on'),1400)}
function fmt(n){return n>=1e6?(n/1e6).toFixed(1)+'M':n>=1e4?(n/1e3).toFixed(1)+'K':String(n)}
function count(el,to){const t0=performance.now(),d=1400;(function f(t){const p=Math.min(1,(t-t0)/d),e=1-Math.pow(1-p,4);T(el,fmt(Math.round(to*e)));if(p<1)requestAnimationFrame(f)})(t0)}
function up(s){const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);return d?d+'d '+h+'h':h?h+'h '+m+'m':m+'m'}
(async()=>{try{const d=await (await fetch('/api/about')).json();PF=d.prefix||PF;
 const nm=d.name||'Anti-Raid';document.title=nm+' · Discord Bot';['#nav-name','#h1','#r-name','#ft-name'].forEach(s=>T($(s),nm));
 $$('.pf').forEach(e=>T(e,PF));
 if(d.avatar)['#nav-av','#core-av'].forEach(s=>$(s).src=d.avatar);
 $$('[data-k]').forEach(e=>count(e,d[e.dataset.k]||0));T($('#up'),up(d.uptime));
 T($('#st'),d.ping!=null?`ONLINE · ${d.ping}ms`:'ONLINE');
 if(d.dashboard)$$('.dashbtn').forEach(e=>e.hidden=false);
 if(d.invite)['#inv','#inv2'].forEach(s=>{$(s).href=d.invite;$(s).hidden=false});
 const o=d.owner||{};T($('#o-name'),o.name||'The Owner');if(o.avatar)$('#o-av').src=o.avatar;else $('#o-av').src=d.avatar||'';
 T($('#o-bio'),o.bio);if(o.link){const l=$('#o-link');l.href=o.link;T(l,o.link_label||'Say hi');l.hidden=false}
 $('#owner .lead').textContent='The person behind '+nm+'.';
}catch(e){T($('#st'),'OFFLINE')}})();
T($('#yr'),new Date().getFullYear());
$$('.dashbtn').forEach(x=>x.addEventListener('click',()=>{try{sessionStorage.setItem('seenHome','1')}catch(_){}}));
const io=new IntersectionObserver(es=>es.forEach(e=>{if(e.isIntersecting){e.target.classList.add('in');io.unobserve(e.target)}}),{threshold:.12});$$('.rv').forEach(e=>io.observe(e));
let typed=false;new IntersectionObserver((es,ob)=>{if(es[0].isIntersecting&&!typed){typed=true;ob.disconnect();$$('#tb .ln').forEach((l,i)=>setTimeout(()=>l.classList.add('on'),i*650))}},{threshold:.25}).observe($('#tb'));
addEventListener('scroll',()=>$('#dock').classList.toggle('show',scrollY>420),{passive:true});
(()=>{const c=$('#fx'),x=c.getContext('2d');let w,h,P=[];const rs=()=>{w=c.width=innerWidth;h=c.height=innerHeight};rs();addEventListener('resize',rs);
 const n=Math.min(70,Math.floor(innerWidth/16));for(let i=0;i<n;i++)P.push({x:Math.random()*w,y:Math.random()*h,r:Math.random()*1.8+.4,v:Math.random()*.5+.15,h:Math.random()<.5?20:330});
 if(matchMedia('(prefers-reduced-motion:reduce)').matches)return;
 (function f(){x.clearRect(0,0,w,h);P.forEach(p=>{p.y-=p.v;p.x+=Math.sin(p.y/60)*.25;if(p.y<-5){p.y=h+5;p.x=Math.random()*w}x.beginPath();x.arc(p.x,p.y,p.r,0,7);x.fillStyle=`hsla(${p.h},100%,65%,.6)`;x.shadowColor=`hsl(${p.h},100%,60%)`;x.shadowBlur=8;x.fill()});requestAnimationFrame(f)})()})();
</script></body></html>
"""


_owner_cache = {}


def landing_setup(app, bot, ns):
    """Public landing page at / plus its stats feed at /api/about. Works even when the dashboard is switched off.

    Optional env vars: OWNER_BIO, OWNER_LINK, OWNER_LINK_LABEL, BOT_INVITE_URL.
    """
    dash_on = bool(BASE and SECRET and CLIENT_SECRET)

    async def owner_info():
        oid = ns.get("BOT_OWNER_ID") or 0
        if not oid:
            return {}
        c = _owner_cache
        if c.get("id") != oid or time.time() - c.get("t", 0) > 3600:
            try:
                u = bot.get_user(oid) or await bot.fetch_user(oid)
                c.update(id=oid, t=time.time(), name=u.global_name or u.name, avatar=str(u.display_avatar.url))
            except Exception:
                c.update(id=oid, t=time.time() - 3000, name=c.get("name") or "Bot Owner", avatar=c.get("avatar"))
        return {"name": c["name"], "avatar": c["avatar"]}

    async def about(req):
        u, lat = bot.user, bot.latency
        cid = os.environ.get("DISCORD_CLIENT_ID") or (u.id if u else "")
        invite = os.environ.get("BOT_INVITE_URL") or (
            f"https://discord.com/oauth2/authorize?client_id={cid}&permissions=1100324662422&scope=bot+applications.commands" if cid else "")
        try:
            games = len(ns["_all_games"]())
        except Exception:
            games = len(ns.get("GAMES", {}))
        owner = await owner_info()
        owner["bio"] = os.environ.get("OWNER_BIO") or ("I build and run this bot. If something breaks or you "
                                                       "have an idea, tell me.")
        owner["link"] = os.environ.get("OWNER_LINK", "")
        owner["link_label"] = os.environ.get("OWNER_LINK_LABEL", "Say hi")
        return web.json_response({
            "name": u.name if u else "Anti-Raid", "avatar": str(u.display_avatar.url) if u else "",
            "prefix": ns.get("PREFIX", "!"), "servers": len(bot.guilds),
            "members": sum(g.member_count or 0 for g in bot.guilds),
            "commands": len([c for c in bot.walk_commands() if not c.hidden]), "games": games,
            "uptime": int(time.time() - START),
            "ping": round(lat * 1000) if lat == lat and lat != float("inf") else None,
            "dashboard": dash_on, "invite": invite, "owner": owner,
        }, headers={"Cache-Control": "public, max-age=15"})

    async def landing(req):
        return web.Response(text=LANDING, content_type="text/html", headers={"Cache-Control": "no-cache"})

    if _sec_headers not in app.middlewares:
        app.middlewares.append(_sec_headers)
    app.router.add_get("/", landing)
    app.router.add_get("/api/about", about)


PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Command Center</title><meta name="theme-color" content="#0a0710">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=Chakra+Petch:wght@500;600;700&family=JetBrains+Mono:wght@400;600;700&display=swap" rel="stylesheet">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Ctext y='.9em' font-size='90'%3E%F0%9F%9B%A1%3C/text%3E%3C/svg%3E">
<style>
:root{color-scheme:dark;--bg:#0a0710;--panel:rgba(30,17,30,.66);--panel2:rgba(42,24,40,.7);--line:rgba(255,170,130,.16);--ink:#fff3ec;--mut:#a58f9c;--acc:#ff6b35;--acc2:#ff2e93;--accl:#ffc9a8;--ok:#9dff4a;--bad:#ff4d7a;--warn:#ffc24a;--teal:#ff6b35;--glow:0 0 18px rgba(255,107,53,.35)}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;color:var(--ink);font:16px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;min-height:100vh;background:radial-gradient(700px 420px at 8% -5%,rgba(255,107,53,.14),transparent 70%),radial-gradient(800px 500px at 100% 105%,rgba(255,46,147,.16),transparent 70%),var(--bg);background-attachment:fixed}
body::before{content:"";position:fixed;inset:0;pointer-events:none;z-index:0;background-image:linear-gradient(rgba(255,107,53,.07) 1px,transparent 1px),linear-gradient(90deg,rgba(255,107,53,.07) 1px,transparent 1px);background-size:48px 48px;-webkit-mask-image:radial-gradient(ellipse at 50% 0,#000 10%,transparent 75%);mask-image:radial-gradient(ellipse at 50% 0,#000 10%,transparent 75%);animation:grid 14s linear infinite}
body::after{content:"";position:fixed;inset:0;pointer-events:none;z-index:50;background:repeating-linear-gradient(0deg,rgba(255,255,255,.018) 0 1px,transparent 1px 3px)}
@keyframes grid{to{background-position:0 48px,0 0}}
@keyframes pulse{0%,100%{box-shadow:0 0 6px var(--st,transparent)}50%{box-shadow:0 0 16px var(--st,transparent),0 0 2px var(--st,transparent)}}
#app{position:relative;z-index:1}
a{color:var(--accl)}h1,h2,h3{margin:0;letter-spacing:-.01em;font-weight:600}
.mut,.sub{color:var(--mut)}.sub{margin:4px 0 0;font-size:15px}.mono{font-family:ui-monospace,Menlo,monospace;font-size:12.5px}
.ic{width:20px;height:20px;flex:none}
.eyebrow{font:600 12px ui-monospace,Menlo,monospace;letter-spacing:.28em;text-transform:uppercase;color:var(--acc);margin-bottom:8px;text-shadow:var(--glow)}.eyebrow::before{content:"// ";opacity:.6}
.big,.h1{background:linear-gradient(100deg,#fff 20%,var(--accl) 60%,var(--acc2));-webkit-background-clip:text;background-clip:text;color:transparent}
.big{font-size:clamp(32px,6vw,44px);line-height:1.1}.h1{font-size:clamp(28px,6vw,38px);line-height:1.1;margin-top:26px;text-transform:uppercase;letter-spacing:.04em;font-weight:700}.h2{font-size:22px}
hr{border:0;border-top:1px solid var(--line);margin:22px 0}
button,.btn{font:inherit;font-weight:500;display:inline-flex;align-items:center;gap:10px;border:1px solid var(--line);background:rgba(255,107,53,.04);color:var(--ink);border-radius:10px;padding:10px 18px;cursor:pointer;text-decoration:none;transition:border-color .15s,box-shadow .15s,background .15s,transform .1s}
button:hover,.btn:hover{border-color:var(--acc);box-shadow:var(--glow);background:rgba(255,107,53,.1)}button:active{transform:translateY(1px)}
button.pri{background:linear-gradient(100deg,var(--acc),var(--acc2));border-color:transparent;color:#1a0803;font-weight:700;box-shadow:0 0 22px rgba(255,107,53,.3)}
button.green{background:rgba(157,255,74,.08);border-color:rgba(157,255,74,.55);color:#efffd9}button.green:hover{box-shadow:0 0 18px rgba(157,255,74,.4);border-color:var(--ok)}
button.danger{background:rgba(255,77,122,.14);border-color:var(--bad);color:#ffd5df}button.danger:hover{background:var(--bad);color:#2a0710;box-shadow:0 0 20px rgba(255,77,122,.5);border-color:var(--bad)}button:disabled{opacity:.5}
button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--acc);outline-offset:2px}
input[type=text],input[type=number],select{font:inherit;color:var(--ink);background:rgba(12,7,14,.7);border:1px solid var(--line);border-radius:10px;padding:10px 14px;max-width:100%;transition:border-color .15s,box-shadow .15s}
input[type=text]:focus,input[type=number]:focus,select:focus{border-color:var(--acc);box-shadow:var(--glow)}
label.f{display:block;margin:16px 0 6px;font:600 12px ui-monospace,Menlo,monospace;letter-spacing:.14em;text-transform:uppercase;color:var(--mut)}
.wrap{max-width:1000px;margin:0 auto;padding:calc(28px + env(safe-area-inset-top,0px)) 20px calc(48px + env(safe-area-inset-bottom,0px))}
.btns{display:flex;gap:12px;flex-wrap:wrap;margin-top:18px}
.panel{position:relative;background:linear-gradient(160deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:16px;padding:22px;margin-top:18px;backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);box-shadow:0 10px 40px rgba(0,0,0,.35),inset 0 1px 0 rgba(255,255,255,.04)}
.panel::before,.panel::after{content:"";position:absolute;width:18px;height:18px;pointer-events:none;border:2px solid var(--acc);filter:drop-shadow(0 0 4px var(--acc))}
.panel::before{top:-1px;left:-1px;border-right:0;border-bottom:0;border-radius:16px 0 0 0}.panel::after{bottom:-1px;right:-1px;border-left:0;border-top:0;border-radius:0 0 16px 0}
.panel h2,.panel h3{letter-spacing:.02em}
.ph{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap;margin-bottom:14px}
.search{display:flex;align-items:center;gap:12px;background:rgba(12,7,14,.7);border:1px solid var(--line);border-radius:12px;padding:0 16px;margin:16px 0;color:var(--mut)}.search:focus-within{border-color:var(--acc);box-shadow:var(--glow)}
.search input{flex:1;min-width:0;background:transparent;border:0;padding:15px 0;font:inherit;color:var(--ink);outline:0}
.count{display:flex;align-items:center;gap:10px;color:var(--acc);font-weight:600;margin:6px 0 12px}.badge{background:rgba(255,107,53,.08);border:1px solid var(--line);color:var(--accl);border-radius:99px;padding:0 10px;font-size:14px}
.cards{display:grid;gap:14px;grid-template-columns:repeat(auto-fill,minmax(280px,1fr))}
.gc{background:rgba(16,9,18,.7);border:1px solid var(--line);border-radius:14px;padding:16px;display:flex;flex-direction:column;gap:14px;transition:border-color .2s,transform .2s,box-shadow .2s}.gc:hover{border-color:rgba(255,107,53,.5);box-shadow:0 0 26px rgba(255,107,53,.12);transform:translateY(-2px)}
.gh{display:flex;align-items:center;gap:14px}.gh>div{flex:1;min-width:0}.gh b{display:block;font-size:19px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.gh small{display:flex;align-items:center;gap:6px;color:var(--mut);font-size:14px}.gh small .ic{width:16px;height:16px}
.av{width:56px;height:56px;border-radius:14px;object-fit:cover;background:var(--panel2);border:1px solid rgba(255,107,53,.35);box-shadow:0 0 14px rgba(255,107,53,.18);display:grid;place-items:center;font-weight:700;font-size:22px;flex:none}
.av.sm{width:40px;height:40px;border-radius:11px;font-size:16px}
.heart{border:0;background:transparent;padding:6px;color:var(--mut)}.heart:hover{box-shadow:none;background:transparent}.heart.on{color:var(--bad)}.heart.on svg{fill:var(--bad)}
.mg{justify-content:space-between;width:100%;border-radius:10px}
/* shell */
.shell{display:grid;grid-template-columns:292px 1fr;min-height:100vh}
aside{position:sticky;top:0;height:100vh;display:flex;flex-direction:column;background:linear-gradient(180deg,rgba(14,8,16,.9),rgba(18,8,22,.9));border-right:1px solid var(--line);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);z-index:20;box-shadow:1px 0 28px rgba(255,107,53,.06)}
.sh{display:flex;align-items:center;gap:12px;padding:calc(16px + env(safe-area-inset-top,0px)) 16px 14px;border-bottom:1px solid var(--line)}
.sh b{display:block;font-size:18px;line-height:1.2;letter-spacing:.14em;text-transform:uppercase;background:linear-gradient(100deg,#fff,var(--acc));-webkit-background-clip:text;background-clip:text;color:transparent}.sh small{color:var(--mut);font-family:ui-monospace,Menlo,monospace;font-size:11px;letter-spacing:.12em}
.sw{margin:12px 14px 0;display:flex;align-items:center;gap:12px;border:1px solid var(--line);background:rgba(12,7,14,.7);border-radius:12px;padding:8px 12px;width:calc(100% - 28px);text-align:left}
.sw div{min-width:0;flex:1}.sw b{display:block;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;line-height:1.2}.sw small{color:var(--accl)}
.ns{margin:10px 14px 0;display:flex;align-items:center;gap:10px;border:1px solid var(--line);background:rgba(12,7,14,.7);border-radius:10px;padding:0 12px;color:var(--mut)}.ns:focus-within{border-color:var(--acc)}
.ns input{flex:1;min-width:0;background:transparent;border:0;outline:0;color:var(--ink);font:inherit;padding:11px 0}
kbd{border:1px solid var(--line);border-radius:6px;padding:0 7px;font:13px ui-monospace,Menlo,monospace;color:var(--accl)}
nav{flex:1;overflow:auto;padding:8px 14px 14px}
.grp{font:600 11px ui-monospace,Menlo,monospace;letter-spacing:.26em;color:var(--mut);margin:20px 6px 6px}.grp::before{content:"▸ ";color:var(--acc)}
nav button{position:relative;width:100%;border:0;background:transparent;border-radius:10px;padding:11px 12px;color:#e0c6bd;font-size:16px}nav button:hover{background:rgba(255,107,53,.06);box-shadow:none;color:#fff}
nav button.on{background:linear-gradient(90deg,rgba(255,107,53,.18),rgba(255,46,147,.06));color:#fff;box-shadow:inset 0 0 0 1px rgba(255,107,53,.25)}
nav button.on::before{content:"";position:absolute;left:-14px;top:20%;bottom:20%;width:3px;border-radius:0 3px 3px 0;background:var(--acc);box-shadow:0 0 10px var(--acc)}
.me{padding:12px 16px calc(14px + env(safe-area-inset-bottom,0px));border-top:1px solid var(--line);display:flex;justify-content:space-between;align-items:center;font-size:14px;color:var(--mut)}
.body{min-width:0}
.top{display:none}
main{max-width:1000px;padding:28px 28px calc(48px + env(safe-area-inset-bottom,0px))}
.pill{display:inline-flex;align-items:center;gap:10px;border:1px solid var(--line);background:rgba(255,107,53,.05);border-radius:99px;padding:8px 18px;margin-top:16px;font-family:ui-monospace,Menlo,monospace;font-size:14px;letter-spacing:.04em}
.dot{width:12px;height:12px;border-radius:50%;background:var(--st,var(--mut));box-shadow:0 0 10px var(--st,transparent);animation:pulse 2.4s ease-in-out infinite}
.ok{--st:var(--ok)}.bad{--st:var(--bad)}.warn{--st:var(--warn)}
.card2{border:1px solid var(--line);background:rgba(16,9,18,.7);border-radius:14px;padding:18px;margin-top:14px}.card2 h3{font-size:18px;margin-bottom:10px}
.kv{display:flex;justify-content:space-between;gap:14px;padding:9px 0;border-top:1px solid var(--line);flex-wrap:wrap}.kv:first-of-type{border-top:0}.kv span{color:var(--mut)}
.tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-top:18px}
.tiles div{position:relative;overflow:hidden;background:rgba(16,9,18,.7);border:1px solid var(--line);border-radius:14px;padding:14px 16px;color:var(--mut);font:600 12px ui-monospace,Menlo,monospace;letter-spacing:.12em;text-transform:uppercase}
.tiles div::after{content:"";position:absolute;left:0;right:0;bottom:0;height:2px;background:linear-gradient(90deg,var(--acc),var(--acc2));opacity:.7}
.tiles b{display:block;font:700 30px/1.2 ui-monospace,Menlo,monospace;color:#fff;letter-spacing:0;text-shadow:0 0 16px rgba(255,107,53,.55)}
.ctl{display:flex;gap:14px;align-items:center;flex-wrap:wrap}.lab{display:flex;align-items:center;gap:10px;font-weight:600}
.switch{width:54px;height:30px;border-radius:99px;padding:2px;background:rgba(12,7,14,.8)}.switch:hover{box-shadow:none}
.switch i{display:block;width:24px;height:24px;border-radius:50%;background:var(--mut);transition:transform .18s,background .18s,box-shadow .18s}
.switch.on{background:rgba(255,107,53,.14);border-color:var(--acc);box-shadow:var(--glow)}.switch.on i{transform:translateX(24px);background:var(--acc);box-shadow:0 0 12px var(--acc)}
.ev{border-left:3px solid var(--acc);background:rgba(16,9,18,.7);border-radius:0 12px 12px 0;padding:10px 14px;margin-bottom:10px;overflow-wrap:anywhere}
.ev.bad{border-color:var(--bad)}.ev.ok{border-color:var(--ok)}.ev.warn{border-color:var(--warn)}
.ev time{float:right;color:var(--mut);font:12px ui-monospace,Menlo,monospace;margin-left:10px}
.chips{display:flex;gap:8px;flex-wrap:wrap}.chip{display:inline-flex;align-items:center;gap:6px;background:rgba(255,107,53,.06);border:1px solid var(--line);border-radius:99px;padding:3px 4px 3px 14px;font-size:14px}
.chip button{border:0;background:transparent;color:var(--bad);padding:2px 10px}.chip button:hover{box-shadow:none;background:transparent}
.tag{display:inline-block;background:rgba(255,107,53,.06);border:1px solid var(--line);border-radius:99px;padding:3px 12px;font-size:14px;margin:0 8px 8px 0}.tag.bad{color:var(--bad);border-color:var(--bad)}
details{border-top:1px solid var(--line);padding:10px 0}details:first-of-type{border-top:0}summary{cursor:pointer}ul{margin:8px 0 2px;padding-left:20px}
.login{max-width:420px;margin:16vh auto 0;text-align:center}.login .ring{width:72px;height:72px;margin:0 auto 14px;border-radius:50%;display:grid;place-items:center;border:2px solid var(--acc);color:var(--accl);box-shadow:var(--glow),inset 0 0 18px rgba(255,107,53,.2)}
.scrim{display:none}.row2{display:flex;justify-content:space-between;gap:10px;align-items:center;flex-wrap:wrap}
::-webkit-scrollbar{width:8px;height:8px}::-webkit-scrollbar-thumb{background:rgba(255,107,53,.25);border-radius:8px}::-webkit-scrollbar-track{background:transparent}
@media(max-width:860px){
 .shell{display:block}
 aside{position:fixed;inset:0 auto 0 0;width:min(78vw,320px);transform:translateX(-102%);transition:transform .2s;height:100%}
 .shell.open aside{transform:none}.shell.open .scrim{display:block;position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:15}
 .top{display:flex;align-items:center;gap:14px;position:sticky;top:0;z-index:10;padding:calc(12px + env(safe-area-inset-top,0px)) 18px 12px;background:rgba(10,7,16,.85);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);border-bottom:1px solid var(--line);font-size:20px}
 .top button{border:0;background:transparent;padding:4px}
 main{padding:20px 18px calc(48px + env(safe-area-inset-bottom,0px))}.tiles{grid-template-columns:repeat(2,1fr)}.h1{margin-top:20px}}
/* ===== v2: motion, depth, help centre ===== */
.aurora{position:fixed;inset:-20%;z-index:0;pointer-events:none;filter:blur(70px);opacity:.55}
.aurora i{position:absolute;border-radius:50%;width:46vmax;height:46vmax;mix-blend-mode:screen}
.aurora i:nth-child(1){left:-8%;top:-12%;background:radial-gradient(circle,rgba(255,107,53,.55),transparent 65%);animation:drift1 22s ease-in-out infinite alternate}
.aurora i:nth-child(2){right:-12%;top:20%;background:radial-gradient(circle,rgba(255,46,147,.5),transparent 65%);animation:drift2 28s ease-in-out infinite alternate}
.aurora i:nth-child(3){left:25%;bottom:-25%;background:radial-gradient(circle,rgba(157,255,74,.28),transparent 65%);animation:drift3 32s ease-in-out infinite alternate}
@keyframes drift1{to{transform:translate(18vw,14vh) scale(1.15)}}
@keyframes drift2{to{transform:translate(-16vw,-10vh) scale(.9)}}
@keyframes drift3{to{transform:translate(-12vw,-16vh) scale(1.2)}}
#fx{position:fixed;inset:0;z-index:0;pointer-events:none;opacity:.75}
#bar{position:fixed;left:0;top:0;height:2px;width:0;z-index:100;opacity:0;background:linear-gradient(90deg,var(--acc),var(--acc2));box-shadow:0 0 12px var(--acc);transition:width .35s ease,opacity .3s}
#toasts{position:fixed;right:18px;bottom:calc(18px + env(safe-area-inset-bottom,0px));z-index:90;display:flex;flex-direction:column;gap:10px;align-items:flex-end;pointer-events:none}
.toast{pointer-events:auto;max-width:min(86vw,360px);padding:12px 16px;border-radius:12px;border:1px solid var(--line);background:rgba(20,11,22,.92);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);box-shadow:0 10px 30px rgba(0,0,0,.5);animation:toastIn .35s cubic-bezier(.2,.9,.2,1) both;overflow-wrap:anywhere}
.toast.ok{border-color:rgba(157,255,74,.6);box-shadow:0 0 22px rgba(157,255,74,.18)}
.toast.bad{border-color:rgba(255,77,122,.7);box-shadow:0 0 22px rgba(255,77,122,.2)}
.toast.out{animation:toastOut .3s ease both}
@keyframes toastIn{from{opacity:0;transform:translateX(30px) scale(.96)}}
@keyframes toastOut{to{opacity:0;transform:translateX(30px)}}
@keyframes rise{from{opacity:0;transform:translateY(16px) scale(.985)}to{opacity:1;transform:none}}
@keyframes slideIn{from{opacity:0;transform:translateX(-12px)}to{opacity:1;transform:none}}
@keyframes shim{to{background-position:-200% 0}}
@keyframes shine{to{background-position:220% 0}}
@keyframes spin{to{transform:rotate(360deg)}}
@keyframes ping{0%{transform:scale(.8);opacity:.9}100%{transform:scale(2.6);opacity:0}}
@keyframes flick{0%,100%,92%,95%,97%{opacity:1}93%{opacity:.35}96%{opacity:.6}}
@keyframes blink{50%{opacity:0}}
@keyframes ripple{to{transform:scale(1);opacity:0}}
@keyframes glowp{0%,100%{box-shadow:0 0 12px rgba(255,107,53,.2)}50%{box-shadow:0 0 26px rgba(255,107,53,.55)}}
main>*,.wrap>*{animation:rise .6s cubic-bezier(.2,.8,.2,1) both}
main>*:nth-child(2){animation-delay:.04s}main>*:nth-child(3){animation-delay:.08s}main>*:nth-child(4){animation-delay:.12s}main>*:nth-child(5){animation-delay:.16s}main>*:nth-child(n+6){animation-delay:.2s}
.wrap>*:nth-child(2){animation-delay:.05s}.wrap>*:nth-child(3){animation-delay:.1s}.wrap>*:nth-child(n+4){animation-delay:.15s}
.cards>.gc,.tiles>div,.hgrid>.hc{animation:rise .55s cubic-bezier(.2,.8,.2,1) both;animation-delay:calc(var(--i,0)*45ms)}
.ev{animation:slideIn .45s ease both;animation-delay:calc(var(--i,0)*50ms)}
.cards.re>.gc,.hgrid.re>.hc{animation:none}
main.noanim>*,main.noanim .tiles>div,main.noanim .ev,main.noanim .hc{animation:none!important}
.big{background-size:220% 100%;animation:shine 9s linear infinite}
.panel{background:radial-gradient(320px circle at var(--mx,-400px) var(--my,-400px),rgba(255,107,53,.09),transparent 62%),linear-gradient(160deg,var(--panel2),var(--panel))}
.gc,.card2,.tiles div{background:radial-gradient(260px circle at var(--mx,-400px) var(--my,-400px),rgba(255,107,53,.11),transparent 62%),linear-gradient(rgba(16,9,18,.7),rgba(16,9,18,.7))}
button,.btn{position:relative;overflow:hidden}nav button{overflow:visible}
.rp{position:absolute;border-radius:50%;pointer-events:none;background:rgba(255,255,255,.35);transform:scale(0);animation:ripple .6s ease-out forwards}
nav button .ic{transition:transform .25s,color .2s,filter .2s}nav button:hover .ic{transform:scale(1.18) rotate(-6deg);color:var(--acc)}
nav button.on .ic{color:var(--acc);filter:drop-shadow(0 0 6px var(--acc))}
.bc{margin-top:16px;border-radius:14px;padding:16px 18px;background:rgba(12,7,14,.7);border:1px solid var(--bc,#ff6b35);border-left-width:4px;box-shadow:0 0 22px -8px var(--bc,#ff6b35);animation:bcin .35s ease both}
.bch{font-size:12px;letter-spacing:.14em;color:var(--bc,#ff6b35);font-weight:700}.bct{font-size:20px;font-weight:800;margin:8px 0}
.bcm{margin:0 0 10px;padding:10px 12px;border-radius:8px;background:rgba(0,0,0,.45);font:13px/1.5 ui-monospace,Menlo,Consolas,monospace;color:var(--bc,#ff6b35);white-space:pre-wrap}
.bcb{white-space:pre-wrap;overflow-wrap:anywhere}.bcl{margin-top:12px;letter-spacing:2px;color:var(--bc,#ff6b35);opacity:.7;font-size:13px}
@keyframes bcin{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
textarea{font:inherit;color:var(--ink);background:rgba(12,7,14,.7);border:1px solid var(--line);border-radius:10px;padding:10px 14px;max-width:100%;width:100%;resize:vertical;transition:border-color .15s,box-shadow .15s}textarea:focus{border-color:var(--acc);box-shadow:var(--glow);outline:0}
.dot{position:relative}.dot::after{content:"";position:absolute;inset:0;border-radius:50%;border:2px solid var(--st,transparent);animation:ping 2.4s ease-out infinite}
.sh .av{animation:glowp 3s ease-in-out infinite}
.gc{transition:border-color .2s,transform .25s cubic-bezier(.2,.8,.2,1),box-shadow .2s}.gc:hover{transform:translateY(-4px)}
.sk{height:16px;border-radius:10px;background:linear-gradient(90deg,rgba(255,255,255,.04) 25%,rgba(255,107,53,.14) 50%,rgba(255,255,255,.04) 75%);background-size:200% 100%;animation:shim 1.3s linear infinite}
.login .ring{position:relative}
.login .ring::before{content:"";position:absolute;inset:-9px;border-radius:50%;border:2px solid transparent;border-top-color:var(--acc2);border-right-color:var(--acc);animation:spin 3s linear infinite}
.login .ring::after{content:"";position:absolute;inset:-18px;border-radius:50%;border:1px dashed rgba(255,107,53,.35);animation:spin 14s linear infinite reverse}
.login h1{font-size:clamp(28px,7vw,38px);letter-spacing:.06em;text-transform:uppercase;margin-top:22px}
.glitch{animation:flick 5s infinite}
.boot{font:13px ui-monospace,Menlo,monospace;color:var(--accl);text-align:left;min-height:62px;margin:14px auto;max-width:300px;white-space:pre-wrap}
.boot::after{content:"\258D";animation:blink 1s steps(2) infinite}
.hhero .search{margin:0 0 14px;padding:0 18px}.hhero .search input{font-size:17px;padding:17px 0}
.hmods{display:flex;gap:8px;flex-wrap:wrap}
.hm{border-radius:99px;padding:7px 14px;font-size:14px;gap:8px}
.hm b{font:600 12px ui-monospace,Menlo,monospace;color:var(--accl);background:rgba(255,107,53,.1);border-radius:99px;padding:1px 8px}
.hm.on{background:linear-gradient(100deg,rgba(255,107,53,.25),rgba(255,46,147,.18));border-color:var(--acc);box-shadow:var(--glow)}
.hgrid{display:grid;gap:12px;grid-template-columns:repeat(auto-fill,minmax(270px,1fr));margin-top:16px}
.hc{display:flex;flex-direction:column;align-items:flex-start;gap:7px;text-align:left;width:100%;border-radius:14px;padding:14px 16px;background:radial-gradient(260px circle at var(--mx,-400px) var(--my,-400px),rgba(255,107,53,.13),transparent 62%),linear-gradient(rgba(16,9,18,.72),rgba(16,9,18,.72))}
.hc code{font:600 14px ui-monospace,Menlo,monospace;color:var(--accl);overflow-wrap:anywhere;text-shadow:0 0 10px rgba(255,107,53,.35)}
.hc .hd{color:#ecd5cc;font-size:14.5px;line-height:1.4;font-weight:400}
.hc .ht{display:flex;justify-content:space-between;width:100%;font:600 11px ui-monospace,Menlo,monospace;letter-spacing:.12em;text-transform:uppercase;color:var(--mut)}
.hc .cp{opacity:0;transition:opacity .2s;color:var(--acc)}.hc:hover .cp,.hc:focus-visible .cp{opacity:1}
.hc.done{border-color:var(--ok);box-shadow:0 0 20px rgba(157,255,74,.25)}
@media(max-width:860px){#toasts{left:14px;right:14px;align-items:stretch}.hc .cp{opacity:1}}
main.ro [data-act="mact"]{display:none}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
/* ===== v3: depth, orbit borders, HUD, motion polish ===== */
@property --ang{syntax:"<angle>";inherits:false;initial-value:0deg}
:root{--mono:"JetBrains Mono",ui-monospace,Menlo,monospace;--disp:"Chakra Petch",ui-sans-serif,system-ui,sans-serif}
h1,h2,h3,.big,.h1,.sh b,.login h1{font-family:var(--disp)}
.tiles b,.eyebrow,.grp,label.f,.hc code,.hm b,kbd,.mono,.hc .ht,.tiles div,.boot,.pill,.ev time,.sh small{font-family:var(--mono)}
::selection{background:rgba(255,107,53,.3);color:#fff}
::-webkit-scrollbar-thumb{background:linear-gradient(var(--acc),var(--acc2))}
@keyframes rise{from{opacity:0;transform:translateY(18px) scale(.985)}}
main>*,.wrap>*,.cards>.gc,.tiles>div,.hgrid>.hc{animation-fill-mode:backwards}
@keyframes brk{from{width:0;height:0;opacity:0}}
.panel::before,.panel::after{animation:brk .8s .15s cubic-bezier(.2,.8,.2,1) backwards;transition:width .3s,height .3s}
.panel:hover::before,.panel:hover::after{width:32px;height:32px}
main.noanim .panel::before,main.noanim .panel::after{animation:none}
.gc,.hc,.tiles>div{transform:perspective(800px) rotateX(var(--rx,0deg)) rotateY(var(--ry,0deg)) translateY(var(--ty,0px));transition:transform .15s ease-out,border-color .2s,box-shadow .25s}
.gc:hover,.hc:hover,.tiles>div:hover{--ty:-4px}
.gc,.hc{position:relative}
.gc::before,.hc::before{content:"";position:absolute;inset:0;border-radius:inherit;padding:1.5px;pointer-events:none;opacity:0;transition:opacity .3s;
 background:conic-gradient(from var(--ang),transparent 0 55%,var(--acc) 75%,var(--acc2) 90%,transparent);
 -webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);-webkit-mask-composite:xor;mask:linear-gradient(#000 0 0) content-box exclude,linear-gradient(#000 0 0);animation:orbit 3s linear infinite}
.gc:hover::before,.hc:hover::before,.hc:focus-visible::before{opacity:1}
@keyframes orbit{to{--ang:360deg}}
.tiles>div::before{content:"";position:absolute;inset:0;background:linear-gradient(110deg,transparent 40%,rgba(255,201,168,.16) 50%,transparent 60%);transform:translateX(-120%);transition:transform .8s;pointer-events:none}
.tiles>div:hover::before{transform:translateX(120%)}
.tiles div::after{transform-origin:left;animation:fillbar 1.2s .3s cubic-bezier(.2,.8,.2,1) backwards}
main.noanim .tiles>div::after{animation:none}
@keyframes fillbar{from{transform:scaleX(0)}}
button.pri,.btn.pri{background:linear-gradient(100deg,var(--acc),var(--acc2),var(--acc));background-size:200% 100%;border-color:transparent;color:#1a0803;font-weight:700;box-shadow:0 0 22px rgba(255,107,53,.3);animation:flow 5s linear infinite}
@keyframes flow{to{background-position:-200% 0}}
button.pri::after,.btn.pri::after{content:"";position:absolute;inset:0;background:linear-gradient(105deg,transparent 35%,rgba(255,255,255,.6) 50%,transparent 65%);transform:translateX(-120%);transition:transform .6s;pointer-events:none}
button.pri:hover::after,.btn.pri:hover::after{transform:translateX(120%)}
.switch i{transition:transform .4s cubic-bezier(.34,1.56,.64,1),background .2s,box-shadow .2s,width .15s}
.switch:active i{width:30px}.switch.on:active i{transform:translateX(18px)}
aside::after{content:"";position:absolute;top:0;right:-1px;width:1px;height:100%;pointer-events:none;background:linear-gradient(180deg,transparent,var(--acc),var(--acc2),transparent);background-size:100% 300%;animation:edge 7s linear infinite}
@keyframes edge{from{background-position:0 300%}to{background-position:0 -100%}}
nav button{transition:background .2s,color .2s,transform .2s}nav button:hover{transform:translateX(3px)}
nav button.on::before{animation:glowp 2.4s ease-in-out infinite}
.pill{transition:border-color .3s,background .3s}
.pill.ok{border-color:rgba(157,255,74,.4);background:rgba(157,255,74,.06)}
.pill.warn{border-color:rgba(255,194,74,.45);background:rgba(255,194,74,.06)}
.pill.bad{border-color:var(--bad);background:rgba(255,77,122,.1);animation:alarm 1.4s ease-in-out infinite}
@keyframes alarm{50%{box-shadow:0 0 22px rgba(255,77,122,.55)}}
.ev{transition:transform .2s,background .2s}.ev:hover{transform:translateX(4px);background:rgba(36,20,34,.85)}
.hud{display:flex;align-items:center;gap:10px;margin:10px 14px 0;padding:7px 12px;border:1px solid var(--line);border-radius:10px;font:12px var(--mono);color:var(--accl);background:rgba(12,7,14,.5)}
.hud .dot{width:8px;height:8px}.hud small{color:var(--mut);font:11px var(--mono)}
.sig{display:inline-flex;gap:2px;align-items:flex-end;height:14px;margin-left:auto}
.sig i{width:3px;border-radius:1px;background:rgba(165,143,156,.35);transition:background .4s}
.sig i:nth-child(1){height:5px}.sig i:nth-child(2){height:8px}.sig i:nth-child(3){height:11px}.sig i:nth-child(4){height:14px}
.sig[data-n="4"] i,.sig[data-n="3"] i:nth-child(-n+3){background:var(--ok)}
.sig[data-n="2"] i:nth-child(-n+2),.sig[data-n="1"] i:nth-child(1){background:var(--warn)}
.toast{position:relative;overflow:hidden;padding-bottom:15px}
.toast::after{content:"";position:absolute;left:0;bottom:0;height:2px;width:100%;transform-origin:left;background:linear-gradient(90deg,var(--acc),var(--acc2));animation:drain 2.8s linear forwards}
.toast.ok::after{background:var(--ok)}.toast.bad::after{background:var(--bad);animation-duration:5.2s}
@keyframes drain{to{transform:scaleX(0)}}
.sweep{position:fixed;left:0;right:0;top:0;height:160px;z-index:2;pointer-events:none;mix-blend-mode:screen;background:linear-gradient(180deg,transparent,rgba(255,107,53,.08) 70%,rgba(255,107,53,.5) 99%,transparent);animation:sweep 1s cubic-bezier(.5,0,.3,1) forwards}
@keyframes sweep{from{transform:translateY(-160px)}to{transform:translateY(100vh);opacity:0}}
.aurora{transform:translate3d(var(--ox,0px),var(--oy,0px),0);transition:transform .2s linear}
/* a11y + touch polish */
:focus-visible{outline:2px solid var(--acc);outline-offset:2px;border-radius:6px}
button,.btn,input,select{min-height:40px}
@media(max-width:640px){main{padding:18px 14px calc(40px + env(safe-area-inset-bottom,0px))}.panel{padding:16px}.cards{grid-template-columns:1fr}h1{font-size:26px}}
</style></head><body><div class="aurora"><i></i><i></i><i></i></div><canvas id="fx"></canvas><div id="bar"></div><div id="toasts"></div><div id="app"></div>
<script>
try{if(!location.hash&&!sessionStorage.getItem('seenHome')){sessionStorage.setItem('t','1');location.replace('/')}}catch(e){}
const $=s=>document.querySelector(s),app=$('#app');let ME,G,gid,page='summary',timer,scanCache='',term='',pq='',mq='',mt;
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
const NAV=[['PROTECTION & RECOVERY',[['antiraid','Anti-Raid','siren'],['antinuke','Anti-Nuke','shield'],['watch','Risk Watchlist','alert'],['quarantine','Quarantine','lock'],['verify','Verification','shield'],['members','Members','users'],['warnings','Warnings','alert']]],
['OVERVIEW',[['summary','Summary','grid'],['feed','Threat Feed','pulse'],['updates','Updates','spark'],['help','Help Centre','compass']]],
['COMMUNITY',[['announce','Announcements','spark'],['invites','Invites','users'],['games','Games','compass']]],
['CONFIGURE',[['access','Dashboard Access','lock'],['trusted','Trusted Members','users'],['safe','Channel Protection','shield'],['settings','Settings','cog'],['limits','Detection Limits','sliders']]]];
const PSC={antiraid:'antiraid',feed:'antiraid',antinuke:'antinuke',watch:'members',warnings:'members',members:'members',quarantine:'quarantine',verify:'verify',announce:'announce',invites:'announce',trusted:'config',safe:'config',settings:'config',limits:'config'};
const can=pg=>pg==='access'?!!G.root:!PSC[pg]||!!G.access[PSC[pg]];
const kind=t=>/🚨|🔒|🛡️|⚠️|🔴/.test(t)?'bad':/🟢|🔓|📋|✅/.test(t)?'ok':'';
const fmtUp=s=>{const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);return(d?d+'d ':'')+h+'h '+m+'m'};
const evHtml=e=>`<div class="ev ${kind(e.title)}"><time>${new Date(e.t*1000).toLocaleString()}</time><b>${esc(e.title)}</b><div class="mut">${esc(e.text)}</div></div>`;
const evList=(a,n)=>a.length?a.slice(0,n||99).map(evHtml).join(''):'<p class="mut">All quiet. Nothing logged yet.</p>';
const av=(g,c)=>g.icon?`<img class="av ${c||''}" src="${esc(g.icon)}" alt="">`:`<div class="av ${c||''}">${esc(([...g.name][0]||'?').toUpperCase())}</div>`;
const panel=(t,sub,body,extra)=>`<section class="panel"><div class="ph"><div><h2 class="h2">${t}</h2>${sub?`<p class="sub">${sub}</p>`:''}</div>${extra||''}</div>${body}</section>`;
const sw=(label,on,act)=>`<label class="lab">${label} <button class="switch ${on?'on':''}" role="switch" aria-checked="${on}" data-act="${act}"><i></i></button></label>`;
const ANNC={update:'#ff6b35',alert:'#ff4d7a',event:'#ff2e93',maintenance:'#ffc24a'};
function annPrev(){const k=$('#annK'),t=$('#annT'),b=$('#annB'),el=$('#annPrev');if(!k||!el)return;const A=G.announce,ty=A.types[k.value],n=A.count+1,bn=((ME.bot&&ME.bot.name)||'NUKE GUARD').toUpperCase();
 el.style.setProperty('--bc',ANNC[k.value]);
 el.innerHTML=`<div class="bch">◤ ${esc(bn)} // SYSTEM BROADCAST ◢</div><div class="bct">${ty[1]} ${esc(t.value||'Your title here')}</div><pre class="bcm">BROADCAST: #${String(n).padStart(4,'0')}\nTYPE: ${ty[0]}\nSTATUS: LIVE</pre><div class="bcb">${esc(b.value||'Your message appears here.')}</div><div class="bcl">${'▰'.repeat(18)}</div>`}
async function api(p,body){busy(1);try{let r;try{r=await fetch(p,body?{method:'POST',headers:{'Content-Type':'application/json','X-Dash':'1'},body:JSON.stringify(body)}:{});
 }catch(e){throw new Error('Network problem - the bot may be waking up (free hosting sleeps). Wait ~30s and retry.')}if(r.status===401)throw{login:1};const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||r.status);return j}finally{busy(-1)}}
function favs(){try{return JSON.parse(localStorage.getItem('fav')||'[]')}catch(e){return[]}}
function toggleFav(id){const f=favs(),i=f.indexOf(id);i<0?f.push(id):f.splice(i,1);try{localStorage.setItem('fav',JSON.stringify(f))}catch(e){}}
/* ---------- server picker ---------- */
function cardsHtml(){const f=favs(),t=pq.toLowerCase();
 const l=ME.guilds.filter(g=>g.name.toLowerCase().includes(t)).sort((a,b)=>(f.includes(b.id)-f.includes(a.id))||a.name.localeCompare(b.name));
 $('#cnt').textContent=l.length;
 $('#cards').innerHTML=l.length?l.map(g=>`<div class="gc"><div class="gh">${av(g)}<div><b>${esc(g.name)}</b><small>${ic('cog')} ${esc(g.role)}</small></div>
 <button class="heart ${f.includes(g.id)?'on':''}" data-act="fav" data-id="${g.id}" aria-label="Favorite">${ic('heart')}</button></div>
 <button class="mg" data-act="open" data-id="${g.id}">Manage server ${ic('arrow')}</button></div>`).join(''):'<p class="mut">No servers match.</p>';stagger($('#cards'))}
function pickerView(){clearInterval(timer);history.replaceState(null,'','#');
 app.innerHTML=`<div class="wrap"><div class="eyebrow">COMMAND CENTER</div><h1 class="big">Choose a server</h1><p class="sub">Select a community you can manage.</p>
 <div class="btns"><button data-act="refresh">${ic('refresh')} Refresh</button><a class="btn" href="/">${ic('compass')} Home &amp; About</a><a class="btn" href="/dashboard/logout">${ic('out')} Sign out</a></div><hr>
 <section class="panel" style="margin-top:0"><h2 class="h2">Your communities</h2><p class="sub">Favorites stay at the top on this browser.</p>
 <label class="search">${ic('search')}<input id="pq" type="text" placeholder="Search servers…" value="${esc(pq)}" autocomplete="off"></label>
 <div class="count">${ic('cog')} Servers <span class="badge" id="cnt"></span></div><div class="cards" id="cards"></div></section></div>`;cardsHtml();setTimeout(()=>{const c=$('#cards');if(c)c.classList.add('re')},900)}
/* ---------- dashboard shell ---------- */
function navHtml(){const t=term.toLowerCase();return NAV.map(([g,items])=>{const it=items.filter(i=>can(i[0])&&i[1].toLowerCase().includes(t));
 return it.length?`<div class="grp">${g}</div>`+it.map(i=>`<button data-act="nav" data-page="${i[0]}" class="${i[0]===page?'on':''}">${ic(i[2])}${i[1]}</button>`).join(''):''}).join('')||'<p class="mut" style="padding:8px">No matches.</p>'}
function shell(){const g=ME.guilds.find(x=>x.id===gid);
 app.innerHTML=`<div class="shell" id="shell"><div class="scrim" data-act="menu"></div><aside>
 <div class="sh"><img class="av sm" src="${esc(ME.bot.avatar)}" alt=""><div><b>${esc(ME.bot.name)}</b><small>Dashboard</small></div></div>
 <button class="sw" data-act="servers">${av(g,'sm')}<div><b>${esc(g.name)}</b><small>Switch Server ›</small></div></button>
 <label class="ns">${ic('search')}<input id="ns" type="text" placeholder="Search settings, commands…" autocomplete="off"><kbd>/</kbd></label>
 <nav id="nav">${navHtml()}</nav><div class="me"><span>${esc(ME.name)}</span><a href="/dashboard/logout">Sign out</a></div></aside>
 <div class="body"><header class="top"><button data-act="menu" aria-label="Menu">${ic('menu')}</button><b>${esc(ME.bot.name)}</b></header><main id="main"></main></div></div>`}
function pill(){if(!G.access.antiraid)return `<div class="pill"><span class="dot"></span>${G.root?'Full access':'Delegated access'}</div>`;const st=G.locked?['bad',`Lockdown active · ${G.locked} channel(s) locked`]:G.enabled?['ok','Anti-raid is armed and watching']:['warn','Anti-raid is switched off'];
 return `<div class="pill ${st[0]}"><span class="dot"></span>${st[1]}</div>`}
function head(t,sub){return `<div class="eyebrow">COMMAND CENTER</div><h1 class="big">${esc(G.name)}</h1><p class="sub">Configure, protect, and grow your community.</p>${pill()}<hr><h2 class="h1" style="margin-top:0">${t}</h2><p class="sub">${sub}</p>`}
const ownerOnly='<p class="mut">Only the server owner (or the bot owner) can see this section.</p>';
const PAGES={
summary:()=>{const c=G.counts,h=G.health;return head('Overview','High-level metrics and recent activity for this community.')+
 panel('Server health &amp; readiness','Read-only checks and recorded activity for this server.',
 `<p class="sub" style="margin:0 0 4px">Checked ${esc(G.checked)} · Gateway connected · ${G.members} members · ${h.channels} cached channels</p>
 <div class="card2"><h3>Current process health</h3>
 <div class="kv"><span>Gateway heartbeat</span><b>${h.ping===null?'—':h.ping+' ms'}</b></div><div class="kv"><span>Uptime</span><b>${fmtUp(h.uptime)}</b></div>
 ${G.access.antiraid?`<div class="kv"><span>Anti-raid</span><b>${G.enabled?'Armed':'Off'}</b></div>`:''}${G.nuke?`<div class="kv"><span>Nuke Guard</span><b>${G.nuke.enabled?'On':'Off'}</b></div>`:''}
 ${G.access.antiraid?`<div class="kv"><span>Locked channels</span><b>${G.locked}</b></div>`:''}</div>
 <div class="tiles"><div><b>${G.members}</b>members</div><div><b>${c.warned??'—'}</b>warned</div><div><b>${c.quarantined??'—'}</b>quarantined</div><div><b>${c.blacklisted??'—'}</b>blacklisted</div></div>`,
 '<button data-act="reload">Refresh</button>')+(G.access.antiraid?panel('Recent activity','Latest threat-log entries.',evList(G.events,5)):'')},
antiraid:()=>head('Anti-Raid','Mass-join, spam, invite and mention protection.')+panel('Controls','',
 `<div class="ctl">${sw('Anti-raid',G.enabled,'toggle')}<button data-act="lock" class="${G.locked?'':'danger'}">${ic('lock')} ${G.locked?'Lift lockdown':'Lock server'}</button></div>`)+panel('Latest threats','',evList(G.events,8)),
antinuke:()=>{if(!G.owner)return head('Anti-Nuke','Mass-deletion and permission-abuse protection.')+panel('Anti-Nuke','',ownerOnly);const n=G.nuke;
 return head('Anti-Nuke','Mass-deletion and permission-abuse protection.')+panel('Nuke Guard','',`<div class="ctl">${sw(n.enabled?'On':'Off',n.enabled,'nuke')}</div>`)+
 panel('Recent incidents','',n.incidents.length?n.incidents.map(e=>evHtml({...e,title:'🚨 '+e.title})).join(''):'<p class="mut">None.</p>')},
watch:()=>{const scan=G.owner?panel('Permission scan','Who and what holds dangerous permissions.',`<button data-act="scan">Run permission scan</button><div id="scan" style="margin-top:12px">${scanCache}</div>`):'';
 return head('Risk Watchlist','Blacklisted accounts and risky permissions.')+panel(`Blacklist (${G.blacklist.length})`,'Banned on sight if they join.',
 G.blacklist.length?G.blacklist.map(b=>`<div class="ev bad"><div class="row2"><div><b>${esc(b.name)}</b> <span class="mono mut">${b.id}</span><div class="mut">${esc(b.reason)}</div></div><button data-act="mact" data-do="unblacklist" data-id="${b.id}">Remove</button></div></div>`).join(''):'<p class="mut">Nobody blacklisted.</p>')+scan},
quarantine:()=>head('Quarantine','Members whose roles were removed and saved.')+panel(`Quarantined (${G.quarantined.length})`,`Release them here or with <span class="mono">${esc(G.prefix)}unquarantine @user</span>.`,
 G.quarantined.length?G.quarantined.map(m=>`<div class="ev warn"><div class="row2"><div><b>${esc(m.name)}</b> <span class="mono mut">${m.id}</span></div><button data-act="mact" data-do="unquarantine" data-id="${m.id}">Release</button></div></div>`).join(''):'<p class="mut">Nobody is quarantined.</p>'),
feed:()=>head('Threat Feed','Saved history: the latest 200 entries, kept across restarts.')+panel('Threat feed','',evList(G.events)),
updates:()=>head('Updates','Oldest to newest, same as /whatsnew.')+panel('What’s new','',ME.changelog.map((c,i)=>`<details ${i===ME.changelog.length-1?'open':''}><summary><b>Update ${i+1} — ${esc(c.title)}</b></summary><ul>${c.items.map(x=>`<li>${esc(x).replace(/`([^`]+)`/g,'<span class="mono">$1</span>')}</li>`).join('')}</ul></details>`).join('')),
trusted:()=>head('Trusted Members','Skipped by auto-mod.')+panel('Trusted members','',`<div class="chips">${G.trusted.length?G.trusted.map(t=>`<span class="chip">${esc(t.name)} <span class="mono mut">${t.id}</span><button data-act="untrust" data-id="${t.id}" aria-label="Remove">✕</button></span>`).join(''):'<span class="mut">No one yet.</span>'}</div>
 <p style="display:flex;gap:10px;flex-wrap:wrap;margin-top:16px"><input type="text" id="tid" placeholder="User ID" inputmode="numeric"> <button data-act="trustadd">Add</button></p>`),
access:()=>{const SC=[['antiraid','Anti-Raid & Threat Feed'],['antinuke','Anti-Nuke'],['quarantine','Quarantine'],['verify','Verification'],['members','Members, Warnings & Watchlist'],['announce','Announcements & Invites'],['config','Settings, Trusted, Channels & Limits']],
 rows=cur=>SC.map(x=>`<label class="f">${x[1]}</label><select data-sc="${x[0]}"><option value="">No access</option><option value="view" ${cur[x[0]]==='view'?'selected':''}>View only</option><option value="manage" ${cur[x[0]]==='manage'?'selected':''}>Manage</option></select>`).join('');
 return head('Dashboard Access','Only the server owner and bot owner open everything. Everyone else needs delegation, section by section.')+
 panel('Delegates','Changes apply instantly and are logged to the threat log. Delegates can never delegate further.',G.delegates.length?G.delegates.map(d=>`<div class="card2" data-uid="${d.id}"><div class="row2"><div><b>${esc(d.name)}</b> <span class="mono mut">${d.id}</span>${d.present?'':' <span class="tag bad">not in server</span>'}</div><button class="danger" data-act="accrevoke">Revoke all</button></div>${rows(d.scopes)}<p><button class="pri" data-act="accsave">Save</button></p></div>`).join(''):'<p class="mut">No one is delegated yet. Only you and the bot owner can open the dashboard.</p>')+
 panel('Delegate someone','They must be in this server. Start with View only and raise it later.',`<div class="card2" data-uid="new"><label class="f" for="accid">User ID</label><input type="text" id="accid" inputmode="numeric" placeholder="User ID">${rows({})}<p><button class="pri" data-act="accadd">Delegate</button></p></div>`)},
safe:()=>{const S=new Set(G.safe.map(t=>t.id)),total=G.structure.reduce((n,g)=>n+g.channels.length,0),
 off=G.structure.reduce((n,g)=>n+g.channels.filter(c=>S.has(c.id)||(g.id&&S.has(g.id))).length,0),
 tog=(id,on,dis)=>`<button class="switch ${on?'on':''}" role="switch" aria-checked="${on}" ${dis?'disabled':''} data-act="safetog" data-id="${id}" data-on="${on?1:0}" aria-label="Auto-mod"><i></i></button>`,
 stat=(on,via)=>on?'<span class="mono" style="color:var(--ok)">AUTO-MOD ON</span>':`<span class="mono" style="color:var(--warn)">${via?'SAFE · VIA CATEGORY':'SAFE HAVEN'}</span>`;
 return head('Channel Protection','Pick where auto-mod is active. Switch a channel off to make it a spam safe haven.')+
 `<div class="tiles"><div>Protected<b>${total-off}</b></div><div>Safe havens<b>${off}</b></div><div>Channels<b>${total}</b></div><div>Categories<b>${G.structure.filter(g=>g.id).length}</b></div></div>`+
 panel('Find a channel','Safe havens skip flood, duplicate and mention-burst checks. Invite links and mass mentions are still blocked.',`<label class="search">${ic('search')}<input type="text" id="sq" placeholder="Filter channels…" oninput="sfilter(this.value)" autocomplete="off"></label><p class="btns" style="margin-top:0"><button class="green" data-act="safeclear">Turn auto-mod on everywhere</button></p>`)+
 G.structure.map(g=>{const gs=g.id&&S.has(g.id);return `<section class="panel sfgrp"><div class="ph"><div><h2 class="h2">${g.id?'📁 '+esc(g.name):'No category'}</h2>${g.id?'<p class="sub">Switch the whole category at once.</p>':''}</div>${g.id?`<div class="ctl">${stat(!gs)}${tog(g.id,!gs)}</div>`:''}</div>${g.channels.map(c=>{const safe=S.has(c.id)||gs;return `<div class="kv sfrow" data-n="${esc(c.name.toLowerCase())}"><b># ${esc(c.name)}</b><div class="ctl">${stat(!safe,gs)}${tog(c.id,!safe,gs)}</div></div>`}).join('')}</section>`}).join('')},
settings:()=>head('Settings','Log channel, prefix and moderator exemptions.')+panel('Settings','',
 `<label class="f" for="logch">Threat-log channel</label><select id="logch"><option value="">(none)</option>${G.channels.map(c=>`<option value="${c.id}" ${c.id===G.log_channel?'selected':''}>#${esc(c.name)}</option>`).join('')}</select>
 <label class="f" for="pfx">Command prefix</label><input type="text" id="pfx" size="6" maxlength="5" value="${esc(G.prefix)}">
 <label class="f"><input type="checkbox" id="ex" ${G.exempt_staff?'checked':''}> Moderators with Manage Messages are exempt from auto-mod</label>
 <p><button class="pri" data-act="save">Save settings</button> <span class="mut" id="saved"></span></p>`),
limits:()=>head('Detection Limits','Per-server auto-mod limits. Changes apply immediately.')+panel('Limits','Defaults come from the bot’s config; yours only affect this server.',
 G.limit_rows.map(r=>`<div class="kv"><span>${esc(r.label)}<br><small class="mut">default ${r.default} · allowed ${r.min}–${r.max}${r.custom?' · customised':''}</small></span><input type="number" class="lim" data-key="${r.key}" min="${r.min}" max="${r.max}" value="${r.value}" style="width:96px"></div>`).join('')+
 `<p style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-top:16px"><button class="pri" data-act="savelim">Save limits</button><button data-act="resetlim">Reset all</button><span class="mut" id="saved"></span></p>`),
verify:()=>{const v=G.verify,roles=sel=>G.roles.map(r=>`<option value="${r.id}" ${r.id===sel?'selected':''}>${esc(r.name)}</option>`).join('');return head('Verification','New joins get Unverified, play a quick game, then get Verified (and Member).')+panel('Verification game','A random game each time: odd emoji out, quick maths or tap-in-order.',
 `<div class="ctl">${sw(v.enabled?'On':'Off',v.enabled,'vtoggle')}</div>
 <label class="f" for="vrole">Verified role (given on pass)</label><select id="vrole"><option value="">(choose)</option>${roles(v.role)}</select>
 <label class="f" for="vmem">Member role (optional, also given on pass)</label><select id="vmem"><option value="">(none)</option>${roles(v.member_role)}</select>
 <label class="f" for="vch">Channel for the Verify button</label><select id="vch"><option value="">(choose)</option>${G.channels.map(c=>`<option value="${c.id}" ${c.id===v.channel?'selected':''}>#${esc(c.name)}</option>`).join('')}</select>
 <p style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-top:16px"><button class="pri" data-act="vpost">Save and post button</button><button data-act="vsave">Save only</button><span class="mut" id="saved"></span></p>`)+
 panel('Channel lock',`Unverified role: ${v.unverified?esc(v.unverified):'created on first save'} · ${v.locked?'🔒 locked':'🔓 not locked'}`,
 `<p class="mut">Locking hides every channel except the verify channel from Unverified members. People already in the server keep access, and new channels are locked automatically.</p>
 <p style="display:flex;gap:10px;flex-wrap:wrap"><button class="danger" data-act="vlock">Lock channels</button><button data-act="vunlock">Unlock</button></p>`)+
 panel('Sync roles','Fix existing members in one go.',`<p class="mut">Removes Unverified from everyone who has the Verified role, and gives Unverified to everyone who doesn't. Bots and members above the bot are skipped.</p><p><button class="danger" data-act="vsync">Scan and fix roles</button></p>`)},
invites:()=>{const I=G.invites,medal=['🥇','🥈','🥉'];
 const rows=I.top.length?I.top.map((r,i)=>`<div class="ev"><div class="row2"><div><b>${medal[i]||'#'+(i+1)} ${esc(r.name)}</b> <span class="mono mut">${r.id}</span><div class="mut">${r.joins} joined · ${r.left} left · ${r.fake} fake${r.bonus?' · bonus '+(r.bonus>0?'+':'')+r.bonus:''}</div></div><b style="font-size:22px">${r.real}</b></div></div>`).join(''):'<p class="mut">No invites tracked yet. Counting starts from the moment tracking is on.</p>';
 const feed=I.feed.length?I.feed.map(f=>`<div class="ev ok"><time>${new Date(f.t*1000).toLocaleString()}</time><b>🎁 ${esc(f.name)} reached ${f.goal} invites</b></div>`).join(''):'<p class="mut">No rewards unlocked yet.</p>';
 return head('Invites','Who invited who. Real invites = joins minus leavers minus fake accounts (under 7 days old).')+
 panel('Tracking',`${I.tracked} member(s) tracked. The bot needs Manage Server to see invites.`,`<div class="ctl">${sw(I.enabled?'On':'Off',I.enabled,'invtoggle')}</div>`)+
 panel('Leaderboard','Top 15 by real invites.',rows)+
 panel('Reward milestones','Reaching one posts a Reward Unlocked message in the broadcast channel.',`<p class="mut">${I.goals.map(g=>g[1]+' '+g[0]+' invites → '+esc(g[2])).join('<br>')}</p>`+feed)+
 panel('Adjust invites','Add or remove invites by hand. Use a negative number to remove.',`<label class="f" for="invU">User ID</label><input type="text" id="invU" inputmode="numeric" placeholder="User ID" autocomplete="off"><label class="f" for="invN">Amount</label><input type="text" id="invN" inputmode="numeric" placeholder="5 or -2" autocomplete="off"><p class="btns"><button class="pri" data-act="invbonus">Apply</button></p>`)},
announce:()=>{const A=G.announce,hist=A.history.length?A.history.map(h=>`<div class="ev"><time>${new Date(h.t*1000).toLocaleString()}</time><b>#${String(h.n).padStart(4,'0')} · ${esc(h.title)}</b><div class="mut">${esc((A.types[h.kind]||['',''])[0])} · by ${esc(h.by)}</div></div>`).join(''):'<p class="mut">Nothing sent yet.</p>';
 return head('Announcements','Send sci-fi broadcasts to your community. Same thing as <span class="mono">'+esc(G.prefix)+'announce</span> in Discord.')+
 panel('Compose broadcast','The preview updates as you type. Nothing is sent until you press Transmit.',
 `<label class="f" for="annK">Type</label><select id="annK">${Object.entries(A.types).map(([k,v])=>`<option value="${k}">${v[1]} ${v[0]}</option>`).join('')}</select>
 <label class="f" for="annT">Title</label><input type="text" id="annT" maxlength="80" placeholder="Big update incoming" autocomplete="off">
 <label class="f" for="annB">Message</label><textarea id="annB" rows="5" maxlength="1800" placeholder="Write your announcement…"></textarea>
 <label class="f" for="annP">Ping</label><select id="annP"><option value="none">No ping</option>${A.role?'<option value="role">Role ping</option>':''}<option value="everyone">@everyone</option></select>
 <label class="f"><input type="checkbox" id="annR"> Attach reward buttons (5 / 25 invites, games, credit shop)</label>
 <div class="bc" id="annPrev"></div>
 <p class="btns"><button class="pri" data-act="annsend">📡 Transmit</button><button data-act="annlaunch">🚀 Post the 007 launch</button></p>`)+
 panel('Channel &amp; ping role','Broadcasts are posted in this channel. The role is used when you pick Role ping.',
 `<label class="f" for="annCh">Broadcast channel</label><select id="annCh"><option value="">(choose)</option>${G.channels.map(c=>`<option value="${c.id}" ${c.id===A.channel?'selected':''}>#${esc(c.name)}</option>`).join('')}</select>
 <label class="f" for="annRole">Ping role</label><select id="annRole"><option value="">(none)</option>${A.roles.map(r=>`<option value="${r.id}" ${r.id===A.role?'selected':''}>${esc(r.name)}</option>`).join('')}</select>
 <p class="btns"><button class="pri" data-act="anncfg">Save</button><span class="mut" id="saved"></span></p>`)+
 panel(`History (${A.count} sent)`,'Latest 10 broadcasts.',hist)},
members:()=>head('Members','Search a member to warn, mute or quarantine them.')+panel('Find a member','',`<label class="search">${ic('search')}<input id="mq" type="text" placeholder="Name or user ID (2+ characters)…" value="${esc(mq)}" autocomplete="off"></label><div id="mres"></div>`),
warnings:()=>head('Warnings',`Auto-mute at ${G.warn_mute_at||'off'} warning(s).`)+panel(`Warned members (${G.warns.length})`,'',G.warns.length?G.warns.map(w=>`<div class="ev warn"><div class="row2"><div><b>${esc(w.name)}</b> <span class="mono mut">${w.id}</span><div class="mut">${w.count} warning(s) · last: ${esc(w.last)}</div></div><button data-act="mact" data-do="clearwarns" data-id="${w.id}">Clear</button></div></div>`).join(''):'<p class="mut">No warnings.</p>')};
const mrow=m=>`<div class="gc" style="margin-bottom:12px"><div class="gh"><img class="av sm" src="${esc(m.avatar)}" alt=""><div><b>${esc(m.name)}</b><small class="mono">${esc(m.user)} · ${m.id}</small></div></div>
 <div>${m.quarantined?'<span class="tag bad">Quarantined</span>':''}${m.muted?'<span class="tag bad">Muted</span>':''}${m.blacklisted?'<span class="tag bad">Blacklisted</span>':''}${m.warns?`<span class="tag">${m.warns} warning(s)</span>`:''}</div>
 <div class="btns" style="margin:0"><button data-act="mact" data-do="warn" data-id="${m.id}">Warn</button><button data-act="mact" data-do="${m.muted?'unmute':'mute'}" data-id="${m.id}">${m.muted?'Unmute':'Mute'}</button><button data-act="mact" data-do="${m.quarantined?'unquarantine':'quarantine'}" data-id="${m.id}">${m.quarantined?'Release':'Quarantine'}</button></div></div>`;
async function runSearch(){const el=$('#mres');if(!el)return;if(mq.trim().length<2){el.innerHTML='<p class="mut">Type at least 2 characters.</p>';return}
 try{const r=await api(`/api/guild/${gid}/members?q=${encodeURIComponent(mq.trim())}`);el.innerHTML=r.length?r.map(mrow).join(''):'<p class="mut">No members found.</p>'}catch(e){if(e.login)loginView()}}
function scanHtml(d){const row=i=>`<div class="ev ${i.perms.includes('administrator')?'bad':'warn'}"><b>${esc(i.name)}</b><div class="mut">${i.members!==undefined?i.members+' member(s) · ':''}${esc(i.perms.join(', ').replaceAll('_',' '))}${i.whitelisted===undefined?'':i.whitelisted?' · whitelisted':' · NOT whitelisted'}${i.outranks?' · outranks the bot':''}</div></div>`;
 const part=(t,a)=>`<h3 style="margin:14px 0 8px">${t} (${a.length})</h3>`+(a.length?a.map(row).join(''):'<p class="mut">None.</p>');
 return(d.everyone.length?`<p><span class="tag bad">@everyone has: ${esc(d.everyone.join(', ').replaceAll('_',' '))}</span></p>`:'')+part('Roles',d.roles)+part('Bots',d.bots)+part('Humans (not owner or whitelisted)',d.humans)}
function sfilter(v){v=v.toLowerCase().trim();document.querySelectorAll('.sfgrp').forEach(g=>{let any=false;g.querySelectorAll('.sfrow').forEach(r=>{const m=!v||r.dataset.n.includes(v);r.style.display=m?'':'none';if(m)any=true});g.style.display=any||!v?'':'none'})}
function show(){if(!PAGES[page]||!can(page))page='summary';$('#main').innerHTML=PAGES[page]();
 const lv=PSC[page]&&G.access[PSC[page]],m=$('#main');m.classList.toggle('ro',lv==='view');
 if(lv==='view'){m.querySelectorAll('button,input,select,textarea').forEach(e=>{if(!(e.dataset.act==='reload'||e.id==='mq'||e.id==='sq'))e.disabled=true});m.insertAdjacentHTML('afterbegin','<div class="pill warn"><span class="dot"></span>View-only access. Ask the server owner for Manage to change things.</div>')}
 $('#nav').innerHTML=navHtml();history.replaceState(null,'','#'+gid+'/'+page);if(page==='members')runSearch();if(page==='announce')annPrev();if(page==='help')loadHelp();if(page==='games')loadGames();const key=gid+'/'+page;post(key!==lastRendered);lastRendered=key}
async function openGuild(id,pg){gid=id;if(pg&&PAGES[pg])page=pg;scanCache='';lastRendered='';skel();try{G=await api('/api/guild/'+gid)}catch(e){if(!e.login)pickerView();throw e}G.checked=new Date().toLocaleString();shell();show();window.scrollTo(0,0);
 clearInterval(timer);timer=setInterval(async()=>{if(document.hidden)return;try{Object.assign(G,await api(`/api/guild/${gid}/state`));G.checked=new Date().toLocaleString();
  if(['summary','antiraid','feed','quarantine'].includes(page)&&!/INPUT|SELECT/.test(document.activeElement.tagName))show()}catch(e){if(e.login)loginView()}},10000)}
async function init(){try{ME=await api('/api/me')}catch(e){return loginView()}
 if(!ME.guilds.length){app.innerHTML='<div class="panel login"><h2>No access yet</h2><p class="sub">Dashboard access is delegated. Ask the server owner to run the dashaccess command for you.</p><a href="/dashboard/logout">Sign out</a></div>';return}
 const [h,pg]=location.hash.slice(1).split('/');const g=ME.guilds.find(x=>x.id===h)||(ME.guilds.length===1&&ME.guilds[0]);
 g?await openGuild(g.id,pg):pickerView()}
document.addEventListener('input',e=>{if(e.target.id==='pq'){pq=e.target.value;cardsHtml()}if(e.target.id==='mq'){mq=e.target.value;clearTimeout(mt);mt=setTimeout(runSearch,300)}if(e.target.id==='ns'){term=e.target.value;$('#nav').innerHTML=navHtml()}if(e.target.id==='hq'){hq=e.target.value;helpGrid(false)}if(e.target.id==='gq'){gq=e.target.value;gameGrid(false)}if(['annK','annT','annB'].includes(e.target.id))annPrev()});
document.addEventListener('keydown',e=>{if(e.key==='/'&&!/INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName)&&$('#ns')){e.preventDefault();$('#ns').focus()}});
app.onclick=async e=>{const b=e.target.closest('[data-act]');if(!b)return;const a=b.dataset.act,p='/api/guild/'+gid;
 if(a==='menu'){$('#shell').classList.toggle('open');return}
 if(a==='hcopy'){const c=b.dataset.cmd;(navigator.clipboard?navigator.clipboard.writeText(c):Promise.reject()).then(()=>toast('Copied '+c,'ok'),()=>toast('Copy failed. Select it by hand.','bad'));b.classList.add('done');setTimeout(()=>b.classList.remove('done'),900);return}
 if(a==='hmod'){hm=+b.dataset.m;helpGrid(true);return}if(a==='gmod'){gm=+b.dataset.m;gameGrid(true);return}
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
  if(a==='save'){await api(p+'/settings',{log_channel:$('#logch').value,prefix:$('#pfx').value,exempt_staff:$('#ex').checked});$('#saved').textContent='Saved';toast('Saved','ok')}
  if(a==='mact'){const d=b.dataset.do,body={action:d,user_id:b.dataset.id};
   if(d==='mute'){const m=prompt('Mute for how many minutes?','60');if(m===null)return;body.minutes=parseInt(m)||60}
   if(d==='warn'||d==='mute'||d==='quarantine'){const r=prompt('Reason (optional)');if(r===null)return;body.reason=r}
   if(d==='clearwarns'&&!confirm('Clear all warnings for this member?'))return;
   if(d==='unblacklist'&&!confirm('Remove from the blacklist? They stay banned until unbanned.'))return;
   await api(p+'/member',body);G=await api(p);G.checked=new Date().toLocaleString();show();return}
  if(a==='vtoggle'){G.verify=await api(p+'/verify',{enabled:!G.verify.enabled});show()}
  if(a==='vsave'||a==='vpost'){G.verify=await api(p+'/verify',{role:$('#vrole').value,member_role:$('#vmem').value,channel:$('#vch').value,post:a==='vpost'});show();$('#saved').textContent=a==='vpost'?'Saved and posted':'Saved'}
  if(a==='invtoggle'){G.invites=await api(p+'/invites',{enabled:!G.invites.enabled});show();return}
  if(a==='invbonus'){const u=$('#invU').value.trim(),n=$('#invN').value.trim();if(!u||!n){toast('Enter a user ID and an amount.','bad');return}G.invites=await api(p+'/invites',{bonus:{user_id:u,amount:n}});show();toast('Invites updated','ok');return}
  if(a==='annsend'){const t=$('#annT').value.trim(),m=$('#annB').value.trim();if(!t||!m){toast('Add a title and a message first.','bad');return}if(!confirm('Transmit this broadcast now?'))return;G.announce=await api(p+'/announce',{kind:$('#annK').value,title:t,body:m,ping:$('#annP').value,rewards:$('#annR').checked});show();toast('Broadcast transmitted','ok');return}
  if(a==='annlaunch'){if(!confirm('Post the Nuke Guard 007 launch announcement with reward buttons?'))return;G.announce=await api(p+'/announce',{launch:true,ping:$('#annP').value});show();toast('Launch broadcast transmitted','ok');return}
  if(a==='anncfg'){G.announce=await api(p+'/announce',{channel:$('#annCh').value,role:$('#annRole').value});show();$('#saved').textContent='Saved'}
  if(a==='vlock'){if(!confirm('Hide every channel except the verify channel from the Unverified role?'))return;G.verify=await api(p+'/verify',{lock:true});show()}
  if(a==='vsync'){if(!confirm('Remove Unverified from verified members and give it to everyone without the Verified role? If channels are locked, unverified members lose access.'))return;const r=await api(p+'/verify',{sync:true});G.verify=r;show();toast(r.sync_msg||'Done','ok')}
  if(a==='vunlock'){if(!confirm('Give Unverified members normal channel access again?'))return;G.verify=await api(p+'/verify',{unlock:true});show()}
  if(a==='savelim'){const body={};document.querySelectorAll('.lim').forEach(i=>body[i.dataset.key]=i.value);G.limit_rows=await api(p+'/limits',body);$('#saved').textContent='Saved';toast('Saved','ok')}
  if(a==='resetlim'){if(!confirm('Reset every limit to the bot default?'))return;G.limit_rows=await api(p+'/limits',{reset:true});show()}
  if(a==='trustadd'){G.trusted=await api(p+'/trusted',{add:$('#tid').value});show()}
  if(a==='accsave'||a==='accadd'||a==='accrevoke'){const box=b.closest('[data-uid]'),uid=a==='accadd'?$('#accid').value.trim():box.dataset.uid;
   if(a==='accrevoke'&&!confirm('Remove all dashboard access for this person?'))return;
   const scopes={};box.querySelectorAll('select[data-sc]').forEach(x=>{if(x.value)scopes[x.dataset.sc]=x.value});
   try{const r=await api(p+'/access',a==='accrevoke'?{user_id:uid,revoke:true}:{user_id:uid,scopes});G.delegates=r.delegates;show()}catch(err){toast(err.message,'bad')}}
  if(a==='safetog'){const y=scrollY,q=$('#sq')?$('#sq').value:'';G.safe=await api(p+'/safe',b.dataset.on==='1'?{add:b.dataset.id}:{remove:b.dataset.id});show();if(q){$('#sq').value=q;sfilter(q)}scrollTo(0,y)}
  if(a==='safeclear'){if(!confirm('Turn auto-mod on in every channel again?'))return;G.safe=await api(p+'/safe',{clear:true});show()}
  if(a==='untrust'){G.trusted=await api(p+'/trusted',{remove:b.dataset.id});show()}
 }catch(err){if(err.login)loginView();else toast(err.message,'bad')}finally{b.disabled=false}};
/* ---------- v2: effects, toasts, skeleton, help centre ---------- */
const reduced=matchMedia('(prefers-reduced-motion:reduce)').matches;
let hq='',hm=-1,helpData=null,gq='',gm=-1,gameData=null,busyN=0,lastRendered='';
function busy(d){busyN=Math.max(0,busyN+d);const b=$('#bar');if(!b)return;
 if(busyN){b.style.opacity=1;b.style.width='70%'}else{b.style.width='100%';setTimeout(()=>{if(!busyN){b.style.opacity=0;setTimeout(()=>{if(!busyN)b.style.width='0'},350)}},200)}}
function toast(msg,kind){const box=$('#toasts');if(!box)return;const t=document.createElement('div');t.className='toast '+(kind||'');t.textContent=msg;box.appendChild(t);
 setTimeout(()=>{t.classList.add('out');setTimeout(()=>t.remove(),320)},kind==='bad'?5200:2800)}
function stagger(root){if(root)root.querySelectorAll('.cards>.gc,.tiles>div,.ev,.hgrid>.hc').forEach((el,i)=>el.style.setProperty('--i',Math.min(i,14)))}
function countUp(root){if(reduced||!root)return;root.querySelectorAll('.tiles b').forEach(b=>{const s=b.textContent.trim();if(!/^\d+$/.test(s)||+s<2)return;const n=+s,t0=performance.now(),D=Math.min(1100,400+n*3);
 const f=t=>{const k=Math.min(1,(t-t0)/D);b.textContent=Math.round(n*(1-Math.pow(1-k,3)));if(k<1)requestAnimationFrame(f)};b.textContent='0';requestAnimationFrame(f)})}
function post(fresh){const m=$('#main');if(!m)return;m.classList.toggle('noanim',!fresh);stagger(m);if(fresh)countUp(m)}
function skel(){app.innerHTML='<div class="wrap"><div class="sk" style="height:14px;width:140px"></div><div class="sk" style="height:44px;width:min(380px,80%);margin-top:14px"></div><div class="sk" style="height:18px;width:min(520px,90%);margin-top:14px"></div><div class="sk" style="height:180px;margin-top:26px;border-radius:16px"></div><div class="sk" style="height:120px;margin-top:18px;border-radius:16px"></div></div>'}
function typeBoot(){const el=$('#boot');if(!el)return;const L=['> initialising secure channel…','> handshake ok','> awaiting operator'];
 if(reduced){el.textContent=L.join('\n');return}
 let li=0,ci=0;(function step(){if(!$('#boot')||li>=L.length)return;const line=L[li];ci++;el.textContent=L.slice(0,li).join('\n')+(li?'\n':'')+line.slice(0,ci);
  if(ci>=line.length){li++;ci=0;setTimeout(step,260)}else setTimeout(step,28)})()}
function loginView(){app.innerHTML=`<div class="panel login"><div class="ring">${ic('shield')}</div><h1 class="glitch">Command Center</h1><p class="sub">Sign in with the Discord account you moderate with.</p><div class="boot" id="boot"></div><p><a class="btn pri" href="/dashboard/login">Sign in with Discord</a> <a class="btn" href="/">Home &amp; About</a></p></div>`;typeBoot()}
/* ---------- help centre ---------- */
PAGES.help=()=>head('Help Centre','Every command in one place. Search, filter by module, click a card to copy it.')+
 `<div class="tiles" id="htiles"><div>Modules<b>—</b></div><div>Commands<b>—</b></div><div>Slash<b>—</b></div><div>Prefix<b>${esc(G.prefix)}</b></div></div>
 <section class="panel hhero"><label class="search">${ic('search')}<input id="hq" type="text" placeholder="Search… try “mute”, “warn”, “lockdown”" value="${esc(hq)}" autocomplete="off"></label><div class="hmods" id="hmods"></div></section>
 <div class="hgrid" id="hgrid">${'<div class="sk" style="height:96px;border-radius:14px"></div>'.repeat(6)}</div>`;
function helpGrid(animate){const g=$('#hgrid'),mm=$('#hmods');if(!g||!helpData)return;
 const terms=hq.toLowerCase().split(/\s+/).filter(Boolean),pf=G.prefix,hit=(m,r)=>{const h=(r.usage+' '+r.desc+' '+m.title).toLowerCase();return terms.every(x=>h.includes(x))};
 const counts=helpData.map(m=>m.rows.filter(r=>hit(m,r)).length),rows=[];
 helpData.forEach((m,mi)=>{if(hm<0||hm===mi)m.rows.forEach(r=>{if(hit(m,r))rows.push({m,r})})});
 mm.innerHTML=`<button class="hm ${hm<0?'on':''}" data-act="hmod" data-m="-1">All <b>${counts.reduce((a,b)=>a+b,0)}</b></button>`+
  helpData.map((m,mi)=>`<button class="hm ${hm===mi?'on':''}" data-act="hmod" data-m="${mi}">${m.emoji} ${esc(m.title)} <b>${counts[mi]}</b></button>`).join('');
 g.classList.toggle('re',!animate);
 g.innerHTML=rows.length?rows.map(({m,r})=>{const c=r.usage[0]==='/'?r.usage:pf+r.usage;
  return `<button class="hc" data-act="hcopy" data-cmd="${esc(c)}"><span class="ht"><span>${m.emoji} ${esc(m.title)}${m.secure?' 🔐':''}</span><span class="cp">COPY</span></span><code>${esc(c)}</code><span class="hd">${esc(r.desc)}</span></button>`}).join(''):
  '<p class="mut">No commands match. Try fewer words.</p>';
 stagger(g)}
async function loadHelp(){try{if(!helpData)helpData=await api('/api/help');if(page!=='help')return;const d=helpData,t=$('#htiles');
 if(t){const b=t.querySelectorAll('b');b[0].textContent=d.length;b[1].textContent=d.reduce((a,m)=>a+m.rows.length,0);b[2].textContent=d.reduce((a,m)=>a+m.rows.filter(r=>r.usage[0]==='/').length,0);countUp(t)}
 helpGrid(true)}catch(e){if(e.login)loginView();else toast(e.message,'bad')}}
/* ---------- games page ---------- */
PAGES.games=()=>head('Games','Every arcade game. Search, filter by category, click a card to copy the command.')+
 `<div class="tiles" id="gtiles"><div>Categories<b>—</b></div><div>Games<b>—</b></div><div>Play anywhere<b>/play</b></div><div>Prefix<b>${esc(G.prefix)}</b></div></div>
 <section class="panel hhero"><label class="search">${ic('search')}<input id="gq" type="text" placeholder="Search games… try “race”, “quiz”, “duel”" value="${esc(gq)}" autocomplete="off"></label><div class="hmods" id="gmods"></div></section>
 <div class="hgrid" id="ggrid">${'<div class="sk" style="height:96px;border-radius:14px"></div>'.repeat(6)}</div>`;
function gameGrid(animate){const g=$('#ggrid'),mm=$('#gmods');if(!g||!gameData)return;
 const terms=gq.toLowerCase().split(/\s+/).filter(Boolean),pf=G.prefix,hit=(m,r)=>{const h=(r.usage+' '+r.desc+' '+m.title).toLowerCase();return terms.every(x=>h.includes(x))};
 const counts=gameData.map(m=>m.rows.filter(r=>hit(m,r)).length),rows=[];
 gameData.forEach((m,mi)=>{if(gm<0||gm===mi)m.rows.forEach(r=>{if(hit(m,r))rows.push({m,r})})});
 mm.innerHTML=`<button class="hm ${gm<0?'on':''}" data-act="gmod" data-m="-1">All <b>${counts.reduce((a,b)=>a+b,0)}</b></button>`+
  gameData.map((m,mi)=>`<button class="hm ${gm===mi?'on':''}" data-act="gmod" data-m="${mi}">${m.emoji} ${esc(m.title)} <b>${counts[mi]}</b></button>`).join('');
 g.classList.toggle('re',!animate);
 g.innerHTML=rows.length?rows.map(({m,r})=>{const c=pf+r.usage;
  return `<button class="hc" data-act="hcopy" data-cmd="${esc(c)}"><span class="ht"><span>${m.emoji} ${esc(m.title)}</span><span class="cp">COPY</span></span><code>${esc(c)}</code><span class="hd">${esc(r.desc)}</span></button>`}).join(''):
  '<p class="mut">No games match. Try fewer words.</p>';
 stagger(g)}
async function loadGames(){try{if(!gameData)gameData=await api('/api/games');if(page!=='games')return;const d=gameData,t=$('#gtiles');
 if(t){const b=t.querySelectorAll('b');b[0].textContent=d.length;b[1].textContent=d.reduce((a,m)=>a+m.rows.length,0);countUp(t)}
 gameGrid(true)}catch(e){if(e.login)loginView();else toast(e.message,'bad')}}
/* ---------- pointer + canvas effects ---------- */
document.addEventListener('pointermove',e=>{const t=e.target.closest&&e.target.closest('.panel,.gc,.card2,.tiles>div,.hc');if(t){const r=t.getBoundingClientRect();t.style.setProperty('--mx',(e.clientX-r.left)+'px');t.style.setProperty('--my',(e.clientY-r.top)+'px')}},{passive:true});
document.addEventListener('pointerdown',e=>{const b=e.target.closest&&e.target.closest('button,.btn');if(!b||b.disabled||reduced||b.closest('nav')||b.classList.contains('switch'))return;
 const r=b.getBoundingClientRect(),s=Math.max(r.width,r.height)*2,i=document.createElement('span');i.className='rp';
 i.style.cssText=`width:${s}px;height:${s}px;left:${e.clientX-r.left-s/2}px;top:${e.clientY-r.top-s/2}px`;b.appendChild(i);setTimeout(()=>i.remove(),650)});
(function(){const c=$('#fx');if(!c||reduced)return;const x=c.getContext('2d');let W,H,D,pts=[],mx=-1e4,my=-1e4;
 function size(){D=Math.min(devicePixelRatio||1,2);W=c.width=innerWidth*D;H=c.height=innerHeight*D;c.style.width=innerWidth+'px';c.style.height=innerHeight+'px';
  const n=Math.min(64,Math.floor(innerWidth*innerHeight/26000));pts=Array.from({length:n},()=>({x:Math.random()*W,y:Math.random()*H,vx:(Math.random()-.5)*.3*D,vy:(Math.random()-.5)*.3*D}))}
 addEventListener('resize',size);addEventListener('pointermove',e=>{mx=e.clientX*D;my=e.clientY*D},{passive:true});size();
 (function tick(){requestAnimationFrame(tick);if(document.hidden)return;x.clearRect(0,0,W,H);const L=150*D;
  for(let i=0;i<pts.length;i++){const p=pts[i];p.x+=p.vx;p.y+=p.vy;if(p.x<0||p.x>W)p.vx*=-1;if(p.y<0||p.y>H)p.vy*=-1;
   const dm=Math.hypot(p.x-mx,p.y-my);if(dm>.5&&dm<L*1.3){p.x+=(p.x-mx)/dm*.6;p.y+=(p.y-my)/dm*.6}
   x.fillStyle='rgba(255,201,168,.8)';x.beginPath();x.arc(p.x,p.y,1.4*D,0,6.283);x.fill();
   for(let j=i+1;j<pts.length;j++){const q=pts[j],d=Math.hypot(p.x-q.x,p.y-q.y);if(d<L){x.strokeStyle=`rgba(255,107,53,${.22*(1-d/L)})`;x.lineWidth=D*.8;x.beginPath();x.moveTo(p.x,p.y);x.lineTo(q.x,q.y);x.stroke()}}}})()})();
/* ---------- v3: tilt, title decode, page sweep, live HUD ---------- */
(function(){
 const fine=matchMedia('(pointer:fine)').matches;let cur=null;
 function clr(){if(cur){cur.style.removeProperty('--rx');cur.style.removeProperty('--ry');cur=null}}
 if(!reduced&&fine)document.addEventListener('pointermove',e=>{const t=e.target.closest&&e.target.closest('.gc,.hc,.tiles>div');if(t!==cur)clr();if(!t)return;cur=t;
  const r=t.getBoundingClientRect(),x=(e.clientX-r.left)/r.width-.5,y=(e.clientY-r.top)/r.height-.5;
  t.style.setProperty('--ry',(x*7).toFixed(2)+'deg');t.style.setProperty('--rx',(-y*7).toFixed(2)+'deg')},{passive:true});
 document.addEventListener('pointerleave',clr);
 const CH='ABCDEFGHJKLMNPQRSTUVWXYZ0123456789#%&*';
 function decode(el){if(!el||el.children.length)return;const t=el.textContent,N=16;let f=0;
  (function s(){el.textContent=[...t].map((c,i)=>c===' '||i<t.length*f/N?c:CH[Math.random()*CH.length|0]).join('');if(++f<=N)setTimeout(s,30);else el.textContent=t})()}
 function sweep(){const d=document.createElement('div');d.className='sweep';document.body.appendChild(d);setTimeout(()=>d.remove(),1100)}
 if(!reduced){const p=post;post=function(fresh){p(fresh);if(fresh){decode($('#main h2.h1'));sweep()}}}
 function tick(){const t=$('#hudT');if(!t)return;t.textContent=new Date().toLocaleTimeString([],{hour12:false});
  const p=G&&G.health?G.health.ping:null,s=$('#hudP'),m=$('#hudM');
  if(s)s.dataset.n=p==null?0:p<120?4:p<220?3:p<400?2:1;if(m)m.textContent=p==null?'—':p+' ms'}
 const sh=shell;shell=function(){sh();const h=document.querySelector('aside .sh');
  if(h)h.insertAdjacentHTML('afterend','<div class="hud"><span class="dot ok"></span><span id="hudT">--:--:--</span><small id="hudM"></small><span class="sig" id="hudP"><i></i><i></i><i></i><i></i></span></div>');tick()};
 setInterval(tick,1000);
})();
/* ---------- v3.1: phone tilt (gyroscope) ---------- */
(function(){
 if(reduced||!matchMedia('(pointer:coarse)').matches||!('DeviceOrientationEvent' in window))return;
 const R=document.documentElement,D=window.DeviceOrientationEvent;let b0=null,g0=null,tx=0,ty=0,cx=0,cy=0,on=false;
 const clamp=(v,m)=>Math.max(-m,Math.min(m,v));
 function onOri(e){if(e.beta==null||e.gamma==null)return;if(b0===null){b0=e.beta;g0=e.gamma}
  b0+=(e.beta-b0)*.005;g0+=(e.gamma-g0)*.005;tx=clamp((e.beta-b0)*.4,9);ty=clamp((e.gamma-g0)*.4,9)}
 (function loop(){requestAnimationFrame(loop);if(!on||document.hidden)return;cx+=(tx-cx)*.12;cy+=(ty-cy)*.12;
  R.style.setProperty('--rx',(-cx).toFixed(2)+'deg');R.style.setProperty('--ry',cy.toFixed(2)+'deg');
  R.style.setProperty('--ox',(cy*-2).toFixed(1)+'px');R.style.setProperty('--oy',(cx*-2).toFixed(1)+'px')})();
 function start(){if(on)return;on=true;addEventListener('deviceorientation',onOri,true)}
 addEventListener('orientationchange',()=>{b0=null});
 if(typeof D.requestPermission==='function'){
  document.addEventListener('click',()=>{D.requestPermission().then(r=>{if(r==='granted'){start();toast('Tilt effect on','ok')}}).catch(()=>{})},{once:true})
 }else start();
})();
init();
</script></body></html>
"""
