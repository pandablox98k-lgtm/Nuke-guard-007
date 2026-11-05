"""
Anti-Raid + Nuke Guard (one bot, discord.py 2.4+)  -  command prefix: ₹

Nuke Guard (slash commands /antinuke, /whitelist): audit-log based anti-nuke. Mass channel/role
deletes, bans, kicks, webhooks or bot adds -> executor is stripped of dangerous roles and banned.
Backup/restore of server structure. ON by default.


Auto-moderation (OFF by default; turn on with /antiraid enable)
- Invite spam, message flooding, duplicate spam, mass mentions
- Offenders are muted (timeout) and their recent messages cleared
- Join-burst / coordinated-spam raid detection -> automatic lockdown of all channels
  @everyone can talk in (restore with /antiraid unlock)
- Every threat is posted to a designated threat-log channel (₹setlog #channel)

Manual moderation (prefix ₹): mute, unmute, kick, ban, unban, softban, purge, lock, unlock,
slowmode, role add/remove, moverole, trust/untrust, setlog, warn/warnings/delwarn/clearwarns,
quarantine/unquarantine/quarantined/setappeal, userinfo, serverinfo.
"""

import io
import random
import math
import os
import re
import asyncio
import ast
import pprint
import time
import logging
from collections import defaultdict, deque
from datetime import timedelta
from typing import Optional

import discord
from aiohttp import web
from discord import app_commands
from discord.ext import commands

import dashboard

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# ---------------- CONFIG ----------------
PREFIX = "₹"

# Your Discord user ID (env BOT_OWNER_ID): always protected by Nuke Guard, can manage it in every server.
BOT_OWNER_ID = int(os.environ.get("BOT_OWNER_ID", "0") or 0)

# Invite spam
INVITE_LIMIT = 2              # invite messages inside the window before a mute
INVITE_WINDOW = 30            # seconds
ALLOWED_INVITE_CODES = set()  # always-allowed invite codes, e.g. {"myserver"}

# Flooding / spam
FLOOD_LIMIT = 6               # messages inside the window = flooding
FLOOD_WINDOW = 5              # seconds
DUP_LIMIT = 3                 # identical messages inside the window = spam
DUP_WINDOW = 30               # seconds
MENTION_LIMIT = 5             # mentions in ONE message (every <@id> counts, even repeats of the same user)
MENTION_BURST_LIMIT = 8       # total mentions across several messages inside the window = mention spam
MENTION_BURST_WINDOW = 15     # seconds

# Snipe (deleted / edited message cache, memory only)
SNIPE_TTL = 7200              # keep deleted messages for 2 hours
SNIPE_MAX = 100               # per channel

# Punishment
MUTE_MINUTES = 60             # automatic timeout length
CLEAR_HISTORY_SECONDS = 600   # delete everything they sent in the last 10 minutes

# Raid detection
JOIN_LIMIT = 8                # joins inside the window = raid alert
JOIN_WINDOW = 10              # seconds
NEW_ACCOUNT_DAYS = 3          # accounts younger than this are flagged on join

# Coordinated spam raid: this many DIFFERENT users auto-punished inside the window = raid
RAID_PUNISH_LIMIT = 3
RAID_PUNISH_WINDOW = 60       # seconds

# Guild IDs (comma separated, env ANTIRAID_ENABLED_GUILDS) that start with anti-raid ON.
# Useful on hosts with a wiped disk (Render free tier). Anti-raid is OFF everywhere else by default.
ENABLED_GUILDS = {x.strip() for x in os.environ.get("ANTIRAID_ENABLED_GUILDS", "").split(",") if x.strip()}

# Warnings
WARN_MUTE_AT = 3              # auto-mute when a member reaches this many warnings (0 = off)
WARN_MUTE_MINUTES = 60
VERIFY_SECONDS = 60           # time a new member has to finish the verification game
VERIFY_ATTEMPTS = 3           # wrong answers before a lockout
VERIFY_COOLDOWN_MIN = 10      # lockout length after too many wrong answers

QUARANTINE_ROLE_NAME = "Quarantined"
UNVERIFIED_ROLE_NAME = "Unverified"

FALLBACK_LOG_CHANNEL = "mod-log"  # used until ₹setlog is run
CONFIG_FILE = "config.py"         # local fallback when no data centre / storage channel is set
# Private channel (ideally in a separate "database" server) where the bot keeps its settings.
STORAGE_CHANNEL_ID = os.environ.get("STORAGE_CHANNEL_ID", "").strip()
# ----------------------------------------

INVITE_RE = re.compile(
    r"(?:discord(?:app)?\.com/invite|discord\.gg|dsc\.gg|discord\.me)/([A-Za-z0-9-]+)",
    re.IGNORECASE,
)

logging.basicConfig(level=logging.INFO)

intents = discord.Intents.default()
intents.message_content = True
intents.members = True
intents.moderation = True  # audit-log events (Nuke Guard)
START_TIME = time.time()


def get_guild_prefix(guild) -> str:
    """Per-server prefix (set with the prefix command), falling back to PREFIX."""
    if guild is not None:
        p = cfg.get(str(guild.id), {}).get("prefix")
        if p:
            return p
    return PREFIX


def px(obj=None) -> str:
    """Prefix for a Context or Guild (for usage hints in messages)."""
    return get_guild_prefix(getattr(obj, "guild", obj) if obj is not None else None)


# ---------------- sci-fi theme ----------------
SCI_CYAN = discord.Color(0x00E5FF)
SCI_GREEN = discord.Color(0x39FFA0)
SCI_RED = discord.Color(0xFF4D7A)
SCI_AMBER = discord.Color(0xFFC24A)
_SCI_KINDS = (("ok", "▰▰▰ COMPLETE", SCI_GREEN, ("✅", "🟢", "🔓", "✔")),
              ("bad", "▲ ERROR", SCI_RED, ("❌", "🚫", "⛔", "🔴")),
              ("warn", "△ WARNING", SCI_AMBER, ("⚠️", "⚠", "⏳")))


def sf(text: str, title: Optional[str] = None) -> discord.Embed:
    """Turn a plain reply into a sci-fi styled embed (colour and header follow the leading status emoji)."""
    text = str(text).strip()
    head, color = "◈ SYSTEM", SCI_CYAN
    for _, h, c, marks in _SCI_KINDS:
        hit = next((m for m in marks if text.startswith(m)), None)
        if hit:
            head, color, text = h, c, text[len(hit):].lstrip()
            break
    e = discord.Embed(title=title or head, description=text[:4000], color=color)
    name = (bot.user.name if bot.user else "SENTINEL").upper()
    e.set_footer(text=f"{name} // SECURE LINK")
    return e


_orig_ctx_send = commands.Context.send


async def _sci_send(self, content=None, **kw):
    """Plain-text command replies go out as sci-fi embeds. Messages that already carry an embed/file are untouched."""
    if isinstance(content, str) and content.strip() and not any(kw.get(k) for k in ("embed", "embeds", "file", "files", "stickers")):
        kw["embed"] = sf(content)
        content = None
    return await _orig_ctx_send(self, content, **kw)


commands.Context.send = _sci_send


# ---------------- dashboard delegation ----------------
# Only the server owner and the bot owner open the dashboard by default. Everyone else needs a grant from one of
# them, section by section, as "view" (read only) or "manage". Checked live on every request, so revoking is instant.
DASH_SCOPES = {
    "antiraid": "Anti-Raid & Threat Feed",
    "antinuke": "Anti-Nuke",
    "quarantine": "Quarantine",
    "verify": "Verification",
    "members": "Members, Warnings & Watchlist",
    "config": "Settings, Trusted, Channels & Limits",
    "announce": "Announcements & Invites",
}
DASH_RANK = {"view": 1, "manage": 2}
DASH_MAX_DELEGATES = 25


def dash_root(guild: discord.Guild, uid: int) -> bool:
    return bool(uid) and (uid == BOT_OWNER_ID or uid == guild.owner_id)


def dash_level(guild: discord.Guild, uid: int, scope: str) -> int:
    """0 = none, 1 = view, 2 = manage."""
    if dash_root(guild, uid):
        return 2
    m = guild.get_member(uid)
    if not m or m.bot:  # grants only count for humans still in the server
        return 0
    return DASH_RANK.get(gcfg(guild.id)["dash_access"].get(str(uid), {}).get(scope), 0)


class SecurityOnly(commands.CheckFailure):
    """Raised when someone who isn't the server owner / bot owner runs a security command."""


def security_only():
    """Anti-raid, anti-nuke and auto-mod are for the server owner and the bot owner only.
    Admins (even with Administrator) keep the utility and moderation commands."""
    async def pred(ctx):
        if ctx.guild and dash_root(ctx.guild, ctx.author.id):
            return True
        raise SecurityOnly("owner only")
    return commands.check(pred)


def dash_any(guild: discord.Guild, uid: int) -> bool:
    return dash_root(guild, uid) or any(dash_level(guild, uid, sc) for sc in DASH_SCOPES)


def _get_prefix(bot_, message):
    return commands.when_mentioned_or(get_guild_prefix(message.guild))(bot_, message)


bot = commands.Bot(command_prefix=_get_prefix, intents=intents, help_command=None,
                   case_insensitive=True, max_messages=3000)

recent_msgs = defaultdict(deque)   # (guild_id, user_id) -> deque[(ts, message)]
invite_hits = defaultdict(deque)   # (guild_id, user_id) -> deque[ts]
mention_hits = defaultdict(deque)  # (guild_id, user_id) -> deque[(ts, mention_count)]
bot_deleted = set()                # message ids deleted by auto-mod (not sniped)
joins = defaultdict(deque)         # guild_id -> deque[ts]
punished = defaultdict(deque)   # guild_id -> deque[(ts, user_id)]
lockdown_busy = set()           # guild_ids currently being locked down


# ---------------- persistent config ----------------
_SETLIKE = {"trusted", "mod_roles", "safe_channels"}   # lists whose order means nothing: stored sorted


def _tidy(o, key=None):
    """Copy of the data with dict keys sorted (ids numerically, then names A-Z) and set-like lists sorted."""
    if isinstance(o, dict):
        items = [(k, _tidy(v, k)) for k, v in o.items()]
        try:
            items.sort(key=lambda kv: (0, int(kv[0]), "") if str(kv[0]).isdigit() else (1, 0, str(kv[0]).lower()))
        except Exception:
            pass
        return dict(items)
    if isinstance(o, list):
        out = [_tidy(v) for v in o]
        if key in _SETLIKE:
            try:
                out.sort()
            except TypeError:
                pass
        return out
    return o


def to_py(obj) -> str:
    """Serialize plain data (dict/list/str/int/float/bool/None) as a sorted Python literal."""
    return pprint.pformat(_tidy(obj), width=100, sort_dicts=False)


def from_py(raw) -> object:
    """Parse a Python literal. Uses ast.literal_eval, so it can never run code. Raises ValueError if unreadable."""
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    try:
        return ast.literal_eval(text.strip())
    except (ValueError, SyntaxError, MemoryError, RecursionError):
        # Data saved by the previous version was JSON (true/false/null): read it once, rewritten as Python on next save
        import json
        try:
            return json.loads(text)
        except json.JSONDecodeError as e:
            raise ValueError(f"unreadable data: {e}")


def load_config() -> dict:
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            return from_py(f.read())
    except (FileNotFoundError, ValueError):
        pass
    try:  # old config.json from the previous version
        with open("config.json", "r", encoding="utf-8") as f:
            return from_py(f.read())
    except (FileNotFoundError, ValueError):
        return {}


storage_channel = None   # legacy single storage channel (STORAGE_CHANNEL_ID)
storage_msgs = {}        # guild_id -> message id (legacy channel)
saved_cache = {}         # guild_id -> last JSON written (skip unchanged writes)
save_task = None
save_dirty = False
storage_ready = asyncio.Event()

# ---------------- data centre (a server you own: one channel per guild, named after the guild) ----------------
# Set it up once with /set data centre (bot owner only, run inside that server). The bot re-discovers it
# after every restart by a marker in a channel topic, so nothing needs to survive on the host's disk.
DATA_GUILD_ID = os.environ.get("DATA_GUILD_ID", "").strip()   # optional override
DC_MARKER = "[DATACENTRE]"
DC_CATEGORY = "📦 Guild Data"           # older layout: all guild channels lived in categories with this name
DC_CORE = "◤ DATA CENTRE ◢"              # core category: info channel + global data
DC_PREFIX = "🛰️ "                        # one category per server, named after it: "🛰️ Server Name"
DC_VAULT = "💾｜data-vault"               # raw data files (inside the server's category)
DC_OVERVIEW = "📡｜overview"              # live readout card
DC_LEDGER = "🗂️｜ledger"                  # sorted warnings / quarantine / blacklist / threats
DC_VIEW_RE = re.compile(r"\[VIEW:(\w+):(\d+)\]")
DC_GID_RE = re.compile(r"\[GID:(\d+)\]")
CFG_DC_FILE = "antiraid-config.py"

dc_guild_id = None
dc_chan_ids = {}              # guild_id -> channel id in the data centre
dc_msg_ids = {}               # (guild_id, filename) -> message id
dc_locks = defaultdict(asyncio.Lock)
dc_named = set()
dc_cat_ids = {}               # guild_id -> category id (the guild's sector)
dc_view_msgs = {}             # (guild_id, "overview"|"ledger"|"index") -> message id
dc_view_cache = {}            # same key -> what was last written (skip unchanged edits)
dc_sort_dirty = False


def dc_guild():
    return bot.get_guild(dc_guild_id) if dc_guild_id else None


def dc_active() -> bool:
    return dc_guild() is not None


def dc_discover() -> None:
    global dc_guild_id
    if DATA_GUILD_ID.isdigit():
        if bot.get_guild(int(DATA_GUILD_ID)):
            dc_guild_id = int(DATA_GUILD_ID)
            return
        logging.warning("DATA_GUILD_ID is set but the bot is not in that server")
    for g in bot.guilds:
        for c in g.text_channels:
            if c.topic and DC_MARKER in c.topic:
                dc_guild_id = g.id
                return


def dc_slug(name: str, gid: int) -> str:
    s = re.sub(r"[^\w]+", "-", (name or "").lower()).strip("-_")[:80]
    return s or f"guild-{str(gid)[-4:]}"


def dc_find_channel(gid: int):
    dc = dc_guild()
    if not dc:
        return None
    cid = dc_chan_ids.get(gid)
    ch = dc.get_channel(cid) if cid else None
    if isinstance(ch, discord.TextChannel):
        return ch
    tag = f"[GID:{gid}]"
    for c in dc.text_channels:
        if c.topic and tag in c.topic:
            dc_chan_ids[gid] = c.id
            return c
    return None


def _dc_overwrites(dc: discord.Guild) -> dict:
    return {
        dc.default_role: discord.PermissionOverwrite(view_channel=False),
        dc.me: discord.PermissionOverwrite(view_channel=True, send_messages=True, read_message_history=True,
                                           attach_files=True, embed_links=True, manage_messages=True),
    }


def dc_cat_name(name: str, gid: int, dup: bool = False) -> str:
    """Category name for a guild's sector: '🛰️ Guild Name' (with the id tail only if two guilds share a name)."""
    base = re.sub(r"\s+", " ", (name or "").strip()) or f"guild {str(gid)[-4:]}"
    return (f"{DC_PREFIX}{base[:80]} · {str(gid)[-4:]}" if dup else f"{DC_PREFIX}{base}")[:100]


def _dc_name(g, uid) -> str:
    m = g.get_member(int(uid)) if g else None
    return m.display_name if m else str(uid)


async def dc_ensure_core() -> discord.CategoryChannel:
    dc = dc_guild()
    cat = next((c for c in dc.categories if c.name == DC_CORE), None)
    return cat or await dc.create_category(DC_CORE, overwrites=_dc_overwrites(dc), reason="Data centre core")


async def dc_guild_category(gid: int) -> discord.CategoryChannel:
    """The category that holds one guild's sector (named after the guild). Created on first use."""
    global dc_sort_dirty
    dc = dc_guild()
    cat = dc.get_channel(dc_cat_ids.get(gid) or 0)
    if isinstance(cat, discord.CategoryChannel):
        return cat
    vault = dc_find_channel(gid)
    if vault and vault.category and vault.category.name.startswith(DC_PREFIX):
        dc_cat_ids[gid] = vault.category.id
        return vault.category
    g = bot.get_guild(gid)
    base = dc_cat_name(g.name if g else str(gid), gid)
    dup = any(c.name == base for c in dc.categories)
    cat = await dc.create_category(dc_cat_name(g.name if g else str(gid), gid, dup),
                                   overwrites=_dc_overwrites(dc), reason="Data centre: new guild sector")
    dc_cat_ids[gid] = cat.id
    dc_sort_dirty = True
    return cat


async def dc_create_channel(gid: int):
    """Create the raw-data channel: the global one lives in the core category, every guild gets its own sector."""
    dc = dc_guild()
    g = bot.get_guild(gid)
    if gid == 0:
        category, name, label = await dc_ensure_core(), "global-data", "bot-wide (global blacklist)"
    else:
        category, name, label = await dc_guild_category(gid), DC_VAULT, (g.name if g else gid)
    ch = await dc.create_text_channel(
        name, category=category, topic=f"[GID:{gid}] Bot data for {label}"[:1000],
        overwrites=dict(category.overwrites), reason="Data centre: new guild")
    dc_chan_ids[gid] = ch.id
    return ch


async def _dc_find_message(ch, gid: int, filename: str):
    mid = dc_msg_ids.get((gid, filename))
    if mid:
        try:
            return await ch.fetch_message(mid)
        except discord.NotFound:
            dc_msg_ids.pop((gid, filename), None)
    async for m in ch.history(limit=50):
        if m.author.id == bot.user.id and any(a.filename == filename for a in m.attachments):
            dc_msg_ids[(gid, filename)] = m.id
            return m
    return None


async def dc_read(gid: int, filename: str):
    """Return the stored JSON (dict) or None if nothing is stored yet. HTTP/JSON errors propagate on purpose,
    so a failed read can never be mistaken for 'no data' and overwritten with defaults."""
    ch = dc_find_channel(gid)
    if not ch:
        return None
    msg = await _dc_find_message(ch, gid, filename)
    if not msg:
        return None
    att = discord.utils.get(msg.attachments, filename=filename)
    return from_py(await att.read())


async def dc_adopt(gid: int, ch: discord.TextChannel) -> None:
    """Move a channel made by an older layout into its guild's own category and tidy its name."""
    if gid == 0:
        core = await dc_ensure_core()
        if ch.category_id != core.id:
            await ch.edit(category=core, sync_permissions=True)
        return
    cat = await dc_guild_category(gid)
    if ch.category_id != cat.id or ch.name != DC_VAULT:
        await ch.edit(name=DC_VAULT, category=cat, sync_permissions=True)


async def dc_ensure_views(gid: int, cat: discord.CategoryChannel) -> None:
    have = set()
    for c in cat.text_channels:
        m = DC_VIEW_RE.search(c.topic or "")
        if m and int(m.group(2)) == gid:
            have.add(m.group(1))
    for kind, name, what in (("overview", DC_OVERVIEW, "Live readout of this server's protection and registry"),
                             ("ledger", DC_LEDGER, "Sorted ledger: warnings, quarantine, blacklist, threats")):
        if kind not in have:
            await cat.guild.create_text_channel(
                name, category=cat, overwrites=dict(cat.overwrites),
                topic=f"[VIEW:{kind}:{gid}] {what}. Written by the bot, read-only for humans.",
                reason="Data centre: guild sector")


async def dc_sync_layout(gid: int, ch: discord.TextChannel) -> None:
    """Make a guild's sector match the current layout: own category named after the guild, vault, overview, ledger."""
    global dc_sort_dirty
    if gid == 0:
        return await dc_adopt(0, ch)
    g = bot.get_guild(gid)
    if not g:
        return
    await dc_adopt(gid, ch)
    cat = await dc_guild_category(gid)
    if cat.name not in (dc_cat_name(g.name, gid), dc_cat_name(g.name, gid, True)):
        await cat.edit(name=dc_cat_name(g.name, gid))
        dc_sort_dirty = True
    topic = f"[GID:{gid}] Bot data for {g.name}"[:1000]
    ch = dc_find_channel(gid) or ch
    if ch.topic != topic:
        await ch.edit(topic=topic)
    await dc_ensure_views(gid, cat)


async def dc_write(gid: int, filename: str, payload: str) -> bool:
    global dc_sort_dirty
    dc = dc_guild()
    if not dc or gid == dc_guild_id:
        return False
    async with dc_locks[gid]:
        ch = dc_find_channel(gid) or await dc_create_channel(gid)
        if gid not in dc_named:  # once per run: keep the sector's layout and names in step with the guild
            dc_named.add(gid)
            try:
                await dc_sync_layout(gid, ch)
                ch = dc_find_channel(gid) or ch
            except Exception:
                logging.exception("Data centre layout sync failed for guild %s", gid)

        def make_file():
            return discord.File(io.BytesIO(payload.encode("utf-8")), filename=filename)

        msg = await _dc_find_message(ch, gid, filename)
        if msg:
            await msg.edit(content=filename, attachments=[make_file()])
        else:
            msg = await ch.send(content=filename, file=make_file())
            dc_msg_ids[(gid, filename)] = msg.id
            try:
                await msg.pin()
            except discord.HTTPException:
                pass
        return True


# ---- live views: overview card + sorted ledger, one pair per guild sector ----
def dc_overview_embed(gid: int) -> discord.Embed:
    g = bot.get_guild(gid)
    c = gcfg(gid)
    nd = _cache.get(gid) or {}
    name = g.name if g else str(gid)
    e = discord.Embed(title=f"◤ SECTOR // {name.upper()} ◢"[:256], color=SCI_CYAN, timestamp=discord.utils.utcnow())
    e.description = ("```\n> LINK     : ONLINE\n"
                     f"> SECTOR   : {gid}\n> MEMBERS  : {g.member_count if g else '?'}\n"
                     f"> OWNER    : {_dc_name(g, g.owner_id) if g else '?'}\n```")
    nuke = "—" if not nd else ("ON" if nd.get("enabled") else "OFF")
    e.add_field(name="◈ PROTECTION", inline=True, value="\n".join([
        f"▸ Anti-raid ⟶ **{'ARMED' if c['enabled'] else 'OFF'}**",
        f"▸ Nuke Guard ⟶ **{nuke}**",
        f"▸ Lockdown ⟶ **{str(len(c['locked'])) + ' channel(s)' if c['locked'] else 'none'}**",
        f"▸ Verification ⟶ **{'ON' if c['verify'].get('enabled') else 'OFF'}**"]))
    e.add_field(name="◈ REGISTRY", inline=True, value="\n".join([
        f"▸ Warned ⟶ **{sum(1 for w in c['warns'].values() if w)}**",
        f"▸ Quarantined ⟶ **{len(c['quarantined'])}**",
        f"▸ Blacklisted ⟶ **{len(c['blacklist'])}**",
        f"▸ Trusted ⟶ **{len(c['trusted'])}**"]))
    if nd:
        e.add_field(name="◈ NUKE GUARD", inline=True, value="\n".join([
            f"▸ Whitelisted ⟶ **{len(nd.get('whitelist', {}))}**",
            f"▸ Incidents ⟶ **{len(nd.get('incidents', []))}**",
            f"▸ Snapshots ⟶ **{len(nd.get('snapshots', []))}**"]))
    if g and g.icon:
        e.set_thumbnail(url=g.icon.url)
    e.set_footer(text="LIVE READOUT · refreshed on every save")
    return e


def dc_ledger_text(gid: int) -> str:
    g = bot.get_guild(gid)
    c = gcfg(gid)
    nm = lambda u: _dc_name(g, u)
    out = [f"LEDGER // {g.name if g else gid}  [{gid}]", "Sorted automatically, refreshed on every save.", ""]

    def section(title, rows):
        out.append(f"== {title} ({len(rows)}) " + "=" * max(4, 52 - len(title)))
        out.extend(rows or ["  (none)"])
        out.append("")

    warns = sorted(((u, w) for u, w in c["warns"].items() if w), key=lambda t: (-len(t[1]), nm(t[0]).lower()))
    section("WARNINGS · most first",
            [f"  {nm(u)[:24]:<24} {u:<20} x{len(w)}  last: {str(w[-1].get('reason', ''))[:70]}" for u, w in warns])
    section("QUARANTINED · by name",
            [f"  {nm(u)[:24]:<24} {u}" for u in sorted(c["quarantined"], key=lambda u: nm(u).lower())])
    bl = sorted(c["blacklist"].items(), key=lambda kv: kv[1].get("ts", 0))
    section("BLACKLIST · oldest first",
            [f"  {str(e.get('display') or e.get('name') or u)[:24]:<24} {u:<20} {str(e.get('reason', ''))[:70]}"
             for u, e in bl])
    section("TRUSTED · by name",
            [f"  {nm(u)[:24]:<24} {u}" for u in sorted(c["trusted"], key=lambda u: nm(u).lower())])
    section("DASHBOARD DELEGATES · by name",
            [f"  {nm(u)[:24]:<24} {u:<20} " + ", ".join(f"{k}:{v}" for k, v in sorted(s.items()))
             for u, s in sorted(c["dash_access"].items(), key=lambda kv: nm(kv[0]).lower())])
    section("THREAT HISTORY · newest first",
            [f"  {time.strftime('%Y-%m-%d %H:%M', time.gmtime(h.get('t', 0)))} UTC  {str(h.get('title', ''))[:60]}"
             for h in c["history"][:50]])
    return "\n".join(out)


def dc_view_channel(gid: int, kind: str):
    cat = bot.get_channel(dc_cat_ids.get(gid) or 0)
    if not isinstance(cat, discord.CategoryChannel):
        return None
    tag = f"[VIEW:{kind}:{gid}]"
    return next((c for c in cat.text_channels if c.topic and tag in c.topic), None)


async def _dc_put(ch, gid: int, kind: str, *, embed=None, text=None) -> None:
    """Edit the bot's one message in a view channel in place (send + pin it the first time)."""
    key = (gid, kind)
    msg = None
    if key in dc_view_msgs:
        try:
            msg = await ch.fetch_message(dc_view_msgs[key])
        except discord.NotFound:
            dc_view_msgs.pop(key, None)
    if msg is None:
        async for m in ch.history(limit=15):
            # Only real messages: pinning posts a "pinned a message" system message from the bot, which Discord won't let anyone edit (error 50021).
            if m.type is discord.MessageType.default and m.author.id == bot.user.id and (text is not None) == bool(m.attachments):
                msg = m
                break
    kwargs = {}
    if embed is not None:
        kwargs["embed"] = embed
    if text is not None:
        kwargs["content"] = "🗂️ **LEDGER** · sorted · refreshed on every save"
        f = discord.File(io.BytesIO(text.encode("utf-8")), filename="ledger.txt")
        kwargs["attachments" if msg else "file"] = [f] if msg else f
    if msg:
        await msg.edit(**kwargs)
    else:
        msg = await ch.send(**kwargs)
        try:
            await msg.pin()
        except discord.HTTPException:
            pass
    dc_view_msgs[key] = msg.id


async def dc_publish_views(gid: int) -> None:
    """Refresh a guild sector's overview + ledger (skipped when nothing changed)."""
    import json
    if not dc_active() or gid in (0, dc_guild_id) or not bot.get_guild(gid):
        return
    ov, lg = dc_view_channel(gid, "overview"), dc_view_channel(gid, "ledger")
    if ov:
        e = dc_overview_embed(gid)
        sig = json.dumps({k: v for k, v in e.to_dict().items() if k != "timestamp"}, sort_keys=True)
        if dc_view_cache.get((gid, "overview")) != sig:
            await _dc_put(ov, gid, "overview", embed=e)
            dc_view_cache[(gid, "overview")] = sig
    if lg:
        text = dc_ledger_text(gid)
        if dc_view_cache.get((gid, "ledger")) != text:
            await _dc_put(lg, gid, "ledger", text=text)
            dc_view_cache[(gid, "ledger")] = text


async def dc_sort() -> None:
    """Keep the data centre tidy: core category first, then every guild sector A to Z."""
    global dc_sort_dirty
    dc_sort_dirty = False
    dc = dc_guild()
    if not dc:
        return
    want = [c for c in dc.categories if c.name == DC_CORE or c.name.startswith(DC_PREFIX)]
    want.sort(key=lambda c: (c.name != DC_CORE, c.name.lower()))
    if [c for c in dc.categories if c in want] == want and dc.categories[:len(want)] == want:
        return
    for c in reversed(want):
        try:
            await c.move(beginning=True)
            await asyncio.sleep(0.4)
        except discord.HTTPException:
            break


async def dc_publish_index() -> None:
    """The info channel's sector index: every guild, A to Z."""
    dc = dc_guild()
    info = next((c for c in dc.text_channels if c.topic and DC_MARKER in c.topic), None) if dc else None
    if not info:
        return
    rows = sorted((g for g in bot.guilds if g.id != dc_guild_id), key=lambda g: g.name.lower())
    body = "\n".join(f"`{i:02d}` 🛰️ **{g.name}** · {g.member_count} members" for i, g in enumerate(rows, 1)) \
        or "No sectors yet."
    if len(body) > 3800:
        body = body[:3800].rsplit("\n", 1)[0] + "\n…and more"
    e = discord.Embed(title="◤ DATA CENTRE // SECTOR INDEX ◢", description=body, color=SCI_CYAN,
                      timestamp=discord.utils.utcnow())
    e.add_field(name="◈ EVERY SECTOR HAS", inline=False,
                value=f"`{DC_OVERVIEW}` live readout\n`{DC_VAULT}` raw data (do not edit)\n"
                      f"`{DC_LEDGER}` sorted warnings, quarantine, blacklist and threats")
    e.set_footer(text=f"{len(rows)} SECTOR(S) ONLINE")
    await _dc_put(info, 0, "index", embed=e)


async def dc_upgrade_layout() -> None:
    """After a restart: move older-layout channels into their guild's category and refresh the live views."""
    await asyncio.sleep(3)
    for gid in sorted(dc_chan_ids):
        try:
            async with dc_locks[gid]:
                ch = dc_find_channel(gid)
                if ch and gid not in dc_named:
                    dc_named.add(gid)
                    await dc_sync_layout(gid, ch)
            await dc_publish_views(gid)
        except Exception:
            logging.exception("Data centre upgrade failed for guild %s", gid)
        await asyncio.sleep(0.5)
    try:
        await dc_sort()
        await dc_publish_index()
    except Exception:
        logging.exception("Data centre sort/index failed")


async def _legacy_write(gid: str, payload: str) -> None:
    def make_file():
        return discord.File(io.BytesIO(payload.encode("utf-8")), filename=f"{gid}.py")

    mid = storage_msgs.get(gid)
    if mid:
        try:
            await storage_channel.get_partial_message(mid).edit(content=f"guild:{gid}", attachments=[make_file()])
            return
        except discord.NotFound:
            pass  # message was deleted: recreate it
    msg = await storage_channel.send(content=f"guild:{gid}", file=make_file())
    storage_msgs[gid] = msg.id


async def _write_storage():
    """Write each server's settings to the data centre (or the legacy storage channel)."""
    global save_dirty
    while save_dirty:
        await asyncio.sleep(1)  # batch bursts of changes (e.g. during a lockdown)
        save_dirty = False
        for gid, data in list(cfg.items()):
            if not str(gid).isdigit() or (dc_active() and int(gid) == dc_guild_id):
                continue
            payload = to_py(data)
            if saved_cache.get(gid) == payload:
                continue
            try:
                if dc_active():
                    await dc_write(int(gid), CFG_DC_FILE, payload)
                else:
                    await _legacy_write(gid, payload)
                saved_cache[gid] = payload
            except discord.HTTPException:
                logging.exception("Storage save failed for guild %s (will retry on next change)", gid)
                continue
            if dc_active():
                try:
                    await dc_publish_views(int(gid))
                except Exception:
                    logging.exception("Data centre views failed for guild %s", gid)
        if dc_active() and dc_sort_dirty:
            try:
                await dc_sort()
                await dc_publish_index()
            except Exception:
                logging.exception("Data centre sort failed")


def save_config():
    """Persist settings: data centre / storage channel if available, otherwise config.py."""
    global save_task, save_dirty
    if dc_active() or storage_channel:
        save_dirty = True
        if save_task is None or save_task.done():
            save_task = asyncio.get_running_loop().create_task(_write_storage())
    else:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            f.write(to_py(cfg))


async def init_storage():
    """Find the data centre and load saved settings (fails loudly rather than risk overwriting data)."""
    global storage_channel
    dc_discover()
    if STORAGE_CHANNEL_ID:
        storage_channel = await bot.fetch_channel(int(STORAGE_CHANNEL_ID))
    loaded = 0
    if dc_active():
        for ch in dc_guild().text_channels:
            m = DC_GID_RE.search(ch.topic or "")
            if not m:
                continue
            gid = m.group(1)
            dc_chan_ids[int(gid)] = ch.id
            if ch.category and ch.category.name.startswith(DC_PREFIX):
                dc_cat_ids[int(gid)] = ch.category_id
            data = await dc_read(int(gid), CFG_DC_FILE)
            if data is not None:
                cfg[gid] = data
                saved_cache[gid] = to_py(data)
                loaded += 1
        logging.info("Data centre: %s (%s server config(s) loaded)", dc_guild().name, loaded)
    if storage_channel:  # legacy storage: still read (migration), data centre wins on conflicts
        async for m in storage_channel.history(limit=None, oldest_first=True):
            if m.author.id != bot.user.id or not m.content.startswith("guild:") or not m.attachments:
                continue
            gid = m.content[len("guild:"):].strip()
            storage_msgs[gid] = m.id
            if dc_active() and gid in cfg:
                continue
            try:
                data = from_py(await m.attachments[0].read())
            except Exception:
                logging.exception("Could not read storage message %s", m.id)
                continue
            cfg[gid] = data
            if not dc_active():
                saved_cache[gid] = to_py(data)
            loaded += 1
        if dc_active():
            save_config()  # copy anything found only in the legacy channel into the data centre
    if not dc_active() and not storage_channel:
        logging.warning("No data centre set - using local config.py (lost on hosts with a wiped disk). "
                        "Run /set data centre inside your data server.")
    logging.info("Loaded settings for %s server(s)", loaded)
    if dc_active():  # move older-layout channels into their server's category + refresh the live views
        asyncio.get_running_loop().create_task(dc_upgrade_layout())


cfg = load_config()


def gcfg(guild_id: int) -> dict:
    g = cfg.setdefault(str(guild_id), {})
    g.setdefault("log_channel", None)
    g.setdefault("mod_roles", [])   # role ids pinged in the threat feed when a human should check something
    g.setdefault("trusted", [])
    g.setdefault("enabled", str(guild_id) in ENABLED_GUILDS)  # OFF unless env says otherwise
    g.setdefault("locked", {})  # channel_id -> previous @everyone send_messages (None/True)
    g.setdefault("quarantine_role", None)
    g.setdefault("appeal_channel", None)
    g.setdefault("quarantined", {})  # user_id -> [role ids they had before quarantine]
    g.setdefault("warns", {})        # user_id -> [{"by", "reason", "ts"}]
    g.setdefault("blacklist", {})    # user_id -> {name, display, avatar, reason, by, ts, alt_of}
    g.setdefault("prefix", None)     # custom prefix (None = default)
    g.setdefault("exempt_staff", False)  # True = mods with Manage Messages are exempt from auto-mod
    g.setdefault("dash_access", {})    # user_id -> {scope: "view"|"manage"}  (dashboard delegation)
    g.setdefault("safe_channels", [])  # channel/category ids where flood + duplicate spam checks are skipped
    g.setdefault("limits", {})       # per-server overrides of the auto-mod limits below
    g.setdefault("history", [])      # newest-first threat-log entries, kept across restarts
    g.setdefault("verify", {"enabled": False, "role": None, "channel": None})
    for _k in ("member_role", "unverified_role"):
        g["verify"].setdefault(_k, None)
    g["verify"].setdefault("locked", False)
    return g


# key: (label, min, max). Bot-wide defaults are the constants at the top of the file.
LIMIT_META = {
    "MENTION_LIMIT": ("Mentions in one message", 2, 50),
    "MENTION_BURST_LIMIT": ("Mentions across messages", 3, 100),
    "MENTION_BURST_WINDOW": ("Mention window (seconds)", 3, 120),
    "FLOOD_LIMIT": ("Messages that count as flooding", 3, 30),
    "FLOOD_WINDOW": ("Flood window (seconds)", 2, 60),
    "DUP_LIMIT": ("Identical messages = spam", 2, 20),
    "DUP_WINDOW": ("Duplicate window (seconds)", 5, 300),
    "INVITE_LIMIT": ("Invite messages before a threat issue", 1, 20),
    "INVITE_WINDOW": ("Invite window (seconds)", 5, 300),
    "JOIN_LIMIT": ("Joins that count as a raid", 3, 100),
    "JOIN_WINDOW": ("Join window (seconds)", 3, 120),
    "MUTE_MINUTES": ("Mute length for the Mute button and raid response (minutes)", 1, 40320),
    "NEW_ACCOUNT_DAYS": ("Flag accounts younger than (days)", 0, 90),
    "WARN_MUTE_AT": ("Warnings before moderators are pinged to review (0 = off)", 0, 20),
    "VERIFY_SECONDS": ("Verification game time (seconds)", 20, 300),
    "VERIFY_ATTEMPTS": ("Verification attempts before lockout", 1, 10),
    "VERIFY_COOLDOWN_MIN": ("Verification lockout (minutes)", 1, 120),
}


def lim(guild_id: int, key: str) -> int:
    """This server's value for an auto-mod limit, falling back to the bot-wide constant."""
    v = gcfg(guild_id)["limits"].get(key)
    return v if isinstance(v, int) else globals()[key]


def is_enabled(guild: discord.Guild) -> bool:
    return gcfg(guild.id)["enabled"]


# ---------------- helpers ----------------
def is_staff(member: discord.Member) -> bool:
    p = member.guild_permissions
    return p.administrator or p.manage_messages or p.manage_guild


def is_exempt(member: discord.Member) -> bool:
    """Admins, the server owner, the bot owner and trusted members skip auto-mod.
    Other mods are only exempt if `automod exemptstaff on` was set (spam is spam)."""
    if member.guild_permissions.administrator or member.id in (member.guild.owner_id, BOT_OWNER_ID):
        return True
    g = gcfg(member.guild.id)
    if member.id in g["trusted"]:
        return True
    return g["exempt_staff"] and is_staff(member)


def get_log_channel(guild: discord.Guild):
    cid = gcfg(guild.id).get("log_channel")
    ch = guild.get_channel(cid) if cid else None
    if not ch and os.environ.get("LOG_CHANNEL_ID", "").isdigit():
        ch = guild.get_channel(int(os.environ["LOG_CHANNEL_ID"]))
    return ch or discord.utils.get(guild.text_channels, name=FALLBACK_LOG_CHANNEL)


def modping_roles(guild: discord.Guild) -> list:
    """Roles to ping for review: the ones set with `modping add`, else any role literally named mod/moderator(s)."""
    ids = gcfg(guild.id)["mod_roles"]
    roles = [r for r in (guild.get_role(i) for i in ids) if r]
    if not ids:
        roles = [r for r in guild.roles if not r.is_default() and not r.managed
                 and r.name.strip().lower() in ("mod", "mods", "moderator", "moderators")]
    return roles


async def threat(guild, title, description, color=discord.Color.red(), user=None, ping_mods=False,
                 view=None, fallback_channel=None):
    """Post a threat/action log embed to the designated channel. ping_mods=True also pings the moderator roles."""
    dashboard.record(guild.id, title, description)
    clean = lambda x: str(x).replace("*", "").replace("`", "")
    hist = gcfg(guild.id)["history"]
    hist.insert(0, {"t": int(time.time()), "title": clean(title)[:120], "text": clean(description)[:300]})
    del hist[200:]
    save_config()
    ch = get_log_channel(guild) or fallback_channel
    if not ch:
        return None
    embed = discord.Embed(
        title=title, description=description, color=color, timestamp=discord.utils.utcnow()
    )
    embed.set_author(name="◈ THREAT FEED")
    if user:
        embed.set_footer(text=f"User ID: {user.id}")
        embed.set_thumbnail(url=user.display_avatar.url)
    content, allowed = None, discord.AllowedMentions.none()
    if ping_mods:
        roles = modping_roles(guild)
        if roles:
            content = " ".join(r.mention for r in roles) + " 👮 **Moderators, please check this threat.**"
            allowed = discord.AllowedMentions(roles=roles, users=False, everyone=False)
    try:
        return await ch.send(content=content, embed=embed, allowed_mentions=allowed, **({"view": view} if view else {}))
    except discord.HTTPException:
        return None


def prune(dq: deque, max_age: float, key=lambda x: x):
    cutoff = time.time() - max_age
    while dq and key(dq[0]) < cutoff:
        dq.popleft()


async def clear_user(member: discord.Member) -> int:
    dq = recent_msgs[(member.guild.id, member.id)]
    prune(dq, CLEAR_HISTORY_SECONDS, key=lambda x: x[0])
    deleted = 0
    for _, msg in list(dq):
        try:
            bot_deleted.add(msg.id)
            await msg.delete()
            deleted += 1
        except discord.HTTPException:
            pass
    dq.clear()
    return deleted


# ---- moderator review issues (replaces automatic muting) ----
ISSUE_BUTTONS = [
    ("mute", "Mute", "🔇", discord.ButtonStyle.danger),
    ("clear", "Clear msgs", "🧹", discord.ButtonStyle.secondary),
    ("warn", "Warn", "⚠️", discord.ButtonStyle.secondary),
    ("ban", "Ban", "🔨", discord.ButtonStyle.danger),
    ("dismiss", "Dismiss", "✅", discord.ButtonStyle.success),
]
issue_last = {}  # (guild_id, user_id) -> time of the last open issue, so one spammer = one issue per 10 minutes


class ThreatButton(discord.ui.DynamicItem[discord.ui.Button], template=r"thr:(?P<act>[a-z]+):(?P<uid>[0-9]+)"):
    """Buttons on a threat issue. The user id lives in the custom_id, so they keep working after restarts."""
    def __init__(self, act: str, uid: int, label: str, emoji: str, style: discord.ButtonStyle):
        super().__init__(discord.ui.Button(label=label, emoji=emoji, style=style, custom_id=f"thr:{act}:{uid}"))
        self.act, self.uid = act, uid

    @classmethod
    async def from_custom_id(cls, interaction, item, match):
        return cls(match["act"], int(match["uid"]), item.label, item.emoji, item.style)

    async def interaction_check(self, i: discord.Interaction) -> bool:
        u, g = i.user, i.guild
        if not g or not isinstance(u, discord.Member):
            return False
        if is_bot_owner(u) or u.id == g.owner_id:
            return True
        p = u.guild_permissions
        ok = p.ban_members if self.act == "ban" else (p.moderate_members or p.manage_messages or p.administrator)
        if not ok:
            await i.response.send_message("❌ Only moderators can handle threat issues.", ephemeral=True)
        return ok

    async def callback(self, i: discord.Interaction):
        g, actor, gid = i.guild, i.user, i.guild.id
        m = g.get_member(self.uid)
        if self.act in ("mute", "clear") and m is None:
            return await i.response.send_message("That member isn't in the server any more.", ephemeral=True)
        if m is not None and self.act in ("mute", "ban"):
            owners = is_bot_owner(actor) or actor.id == g.owner_id
            if m.id == g.owner_id or (not owners and m.top_role >= actor.top_role):
                return await i.response.send_message("❌ That member's top role is equal to or higher than yours.", ephemeral=True)
            if m.top_role >= g.me.top_role:
                return await i.response.send_message("❌ That member's top role is equal to or higher than mine.", ephemeral=True)
        try:
            if self.act == "mute":
                mins = lim(gid, "MUTE_MINUTES")
                await m.timeout(timedelta(minutes=mins), reason=f"Threat issue handled by {actor}")
                note = f"🔇 Muted for {mins}m"
            elif self.act == "clear":
                note = f"🧹 Cleared {await clear_user(m)} message(s)"
            elif self.act == "warn":
                w = gcfg(gid)["warns"].setdefault(str(self.uid), [])
                w.append({"by": actor.id, "reason": "Threat issue", "ts": int(time.time())})
                save_config()
                note = f"⚠️ Warned (#{len(w)})"
            elif self.act == "ban":
                await g.ban(discord.Object(id=self.uid), reason=f"Threat issue handled by {actor}")
                note = "🔨 Banned"
            else:
                note = "✅ Dismissed"
        except discord.HTTPException as e:
            return await i.response.send_message(f"❌ Discord refused: {e}", ephemeral=True)
        e = i.message.embeds[0] if i.message.embeds else discord.Embed(title="Threat issue")
        e.color = discord.Color.green()
        e.add_field(name="Handled", value=f"{note} by {actor.mention}", inline=False)
        await i.response.edit_message(content=None, embed=e, view=None)
        await threat(g, "🛠️ Moderator action", f"{actor.mention}: {note} — <@{self.uid}>", color=discord.Color.green())


def issue_view(uid: int) -> discord.ui.View:
    v = discord.ui.View(timeout=None)
    for act, label, emoji, style in ISSUE_BUTTONS:
        v.add_item(ThreatButton(act, uid, label, emoji, style))
    return v


async def post_issue(member: discord.Member, title: str, desc: str, channel=None):
    """Ask the moderators to check a member: ping them and attach the action buttons. No automatic punishment."""
    await threat(member.guild, title,
                 desc + "\n\n⏳ **No action taken yet.** Moderators: use the buttons below.",
                 user=member, ping_mods=True, view=issue_view(member.id), fallback_channel=channel)


async def raid_response(guild: discord.Guild, user_ids: set):
    """A REAL raid (several users flagged at once, or a lockdown is on): lock down and auto-mute the raiders."""
    await trigger_raid(guild, f"**{len(user_ids)} users** were flagged within {RAID_PUNISH_WINDOW}s (coordinated spam).")
    muted = 0
    for uid in user_ids:
        m = guild.get_member(uid)
        if not m or is_exempt(m) or m.is_timed_out():
            continue
        try:
            await m.timeout(timedelta(minutes=lim(guild.id, "MUTE_MINUTES")), reason="Anti-raid: coordinated spam")
            muted += 1
        except discord.HTTPException:
            pass
        await clear_user(m)
    if muted:
        await threat(guild, "🚨 Raid response",
                     f"Auto-muted **{muted}** raider(s) for {lim(guild.id, 'MUTE_MINUTES')}m and cleared their recent messages.",
                     color=discord.Color.dark_red(), ping_mods=True)


async def punish(member: discord.Member, reason: str, trigger: str = "", channel=None):
    """Spam/flood/mention/invite offender: raise a review issue for the moderators. Only a real raid acts automatically."""
    guild, now = member.guild, time.time()
    dq = punished[guild.id]
    dq.append((now, member.id))
    prune(dq, RAID_PUNISH_WINDOW, key=lambda x: x[0])
    users = {uid for _, uid in dq}
    if len(users) >= RAID_PUNISH_LIMIT or gcfg(guild.id)["locked"]:
        asyncio.create_task(raid_response(guild, users | {member.id}))
        return
    if member.is_timed_out():
        return  # a moderator already dealt with them
    key = (guild.id, member.id)
    if now - issue_last.get(key, 0) < 600:
        return  # an issue for this member is already open
    issue_last[key] = now
    desc = f"**User:** {member.mention} (`{member}`)\n**Reason:** {reason}"
    if trigger:
        desc += f"\n**Message:** {trigger[:300]}"
    await post_issue(member, f"🛡️ Threat: {reason}", desc, channel)


MENTION_RE = re.compile(r"<@[!&]?\d+>")


def count_mentions(message: discord.Message) -> int:
    """Every mention counts. discord.py's message.mentions de-duplicates, so '@x@x@x@x' would count as 1."""
    return max(len(MENTION_RE.findall(message.content)), len(message.mentions) + len(message.role_mentions))


def is_safe_channel(ch) -> bool:
    """True if the channel (or its parent channel / category, for threads) is a spam safe haven."""
    ids = gcfg(ch.guild.id)["safe_channels"]
    if not ids:
        return False
    check = {ch.id, getattr(ch, "category_id", None)}
    parent = getattr(ch, "parent", None)  # threads
    if parent:
        check |= {parent.id, getattr(parent, "category_id", None)}
    return bool(check & set(ids))


def spam_reason(message: discord.Message, history: deque, now: float, mention_burst: int = 0, safe: bool = False):
    gid = message.guild.id
    if count_mentions(message) >= lim(gid, "MENTION_LIMIT"):
        return "Mass mention"
    if safe:  # safe-haven channel: only mass mentions (and invites, handled earlier) are still enforced
        return None
    if mention_burst >= lim(gid, "MENTION_BURST_LIMIT"):
        return "Mention spam"
    fast = sum(1 for ts, _ in history if ts >= now - lim(gid, "FLOOD_WINDOW"))
    if fast >= lim(gid, "FLOOD_LIMIT"):
        return "Message flooding"
    text = re.sub(r"\s+", "", message.content.lower())
    if text:
        dupes = sum(
            1 for ts, m in history
            if ts >= now - lim(gid, "DUP_WINDOW") and re.sub(r"\s+", "", m.content.lower()) == text
        )
        if dupes >= lim(gid, "DUP_LIMIT"):
            return "Duplicate spam"
    return None


def can_act(ctx: commands.Context, target: discord.Member) -> str | None:
    """Return an error string if the invoker/bot may not act on target, else None."""
    if target == ctx.guild.owner:
        return "You can't do that to the server owner."
    if target == ctx.author:
        return "You can't do that to yourself."
    if ctx.author != ctx.guild.owner and not is_bot_owner(ctx.author) and target.top_role >= ctx.author.top_role:
        return "That member's top role is equal to or higher than yours."
    if target.top_role >= ctx.guild.me.top_role:
        return "That member's top role is equal to or higher than mine."
    return None


# ---------------- web server (for Render web service) ----------------
async def health(request):
    return web.Response(text="Anti-raid bot is running")


async def start_web_server():
    app = web.Application()
    app.router.add_get("/", health)
    app.router.add_get("/health", health)
    dashboard.setup(app, bot, globals())
    runner = web.AppRunner(app)
    await runner.setup()
    port = int(os.environ.get("PORT", 10000))
    await web.TCPSite(runner, "0.0.0.0", port).start()
    logging.info("Health server listening on port %s", port)


async def setup_hook():
    bot.add_view(VerifyPanel())  # keeps the Verify button working after restarts
    bot.add_view(RewardsView())  # keeps the announcement reward buttons working after restarts
    bot.add_dynamic_items(ThreatButton)  # keeps threat-issue buttons working after restarts
    await start_web_server()
    try:
        synced = await bot.tree.sync()
        logging.info("Synced %s slash command(s)", len(synced))
    except discord.HTTPException:
        logging.exception("Slash command sync failed")


bot.setup_hook = setup_hook


# ---------------- lockdown ----------------
async def lockdown_guild(guild: discord.Guild, reason: str) -> int:
    """Deny @everyone from sending in every channel where they currently can. Returns channels locked."""
    if guild.id in lockdown_busy:
        return 0
    lockdown_busy.add(guild.id)
    try:
        g = gcfg(guild.id)
        everyone = guild.default_role
        log_ch = get_log_channel(guild)
        locked = dict(g["locked"])
        for ch in guild.text_channels:
            if (log_ch and ch.id == log_ch.id) or str(ch.id) in locked:
                continue
            if not ch.permissions_for(everyone).send_messages:
                continue  # already read-only / private
            ow = ch.overwrites_for(everyone)
            prev = ow.send_messages
            ow.send_messages = False
            try:
                await ch.set_permissions(everyone, overwrite=ow, reason=f"Anti-raid lockdown: {reason}"[:500])
                locked[str(ch.id)] = prev
            except discord.HTTPException:
                pass
        g["locked"] = locked
        save_config()
        return len(locked)
    finally:
        lockdown_busy.discard(guild.id)


async def lift_lockdown(guild: discord.Guild) -> int:
    """Restore every channel locked by lockdown_guild. Returns channels restored."""
    g = gcfg(guild.id)
    everyone = guild.default_role
    restored = 0
    for cid, prev in list(g["locked"].items()):
        ch = guild.get_channel(int(cid))
        if not ch:
            continue
        ow = ch.overwrites_for(everyone)
        ow.send_messages = prev
        try:
            await ch.set_permissions(
                everyone, overwrite=None if ow.is_empty() else ow, reason="Anti-raid lockdown lifted"
            )
            restored += 1
        except discord.HTTPException:
            pass
    g["locked"] = {}
    save_config()
    return restored


async def trigger_raid(guild: discord.Guild, details: str):
    """Raid detected: alert, then lock down all channels people can talk in."""
    g = gcfg(guild.id)
    if g["locked"] or guild.id in lockdown_busy:
        return
    await threat(guild, "🚨 RAID DETECTED — locking down", details, color=discord.Color.dark_red(), ping_mods=True)
    count = await lockdown_guild(guild, details.replace("*", ""))
    await threat(
        guild,
        "🔒 Server lockdown active",
        f"**{count}** channel(s) locked for @everyone.\nLift it with `/antiraid unlock` "
        f"(or `{px(guild)}antiraid unlock`).",
        color=discord.Color.dark_red(),
    )


# ---------------- auto-moderation ----------------
@bot.event
async def on_ready():
    logging.info("Logged in as %s (%s)", bot.user, bot.user.id)
    if not BOT_OWNER_ID:
        logging.warning("BOT_OWNER_ID not set - only server owners can manage /antinuke and /whitelist")
    if not storage_ready.is_set():
        try:
            await init_storage()
        except Exception:
            logging.exception("Storage init failed - shutting down so saved data is never overwritten")
            await bot.close()
            return
        storage_ready.set()
    for guild in bot.guilds:  # preload Nuke Guard data
        try:
            await _load(guild.id)
        except Exception:
            logging.exception("Could not preload data for %s", guild.id)
    if not getattr(bot, "_bl_scanned", False):
        bot._bl_scanned = True
        asyncio.create_task(_bl_scan_all())


@bot.event
async def on_message(message: discord.Message):
    if message.author.bot or not message.guild:
        return
    if not storage_ready.is_set():
        return
    uid = str(message.author.id)
    if (uid in gcfg(0)["blacklist"] or uid in gcfg(message.guild.id)["blacklist"]) \
            and isinstance(message.author, discord.Member):
        if await bl_handle_member(message.author):
            return
    if message.content.strip() in (f"<@{bot.user.id}>", f"<@!{bot.user.id}>"):
        p = get_guild_prefix(message.guild)
        await message.channel.send(f"My prefix here is `{p}` · `{p}help` for commands.")
        return
    member = message.author
    if (not isinstance(member, discord.Member)
            or not is_enabled(message.guild)
            or is_exempt(member)):
        await bot.process_commands(message)
        return

    key = (message.guild.id, member.id)
    now = time.time()
    safe = is_safe_channel(message.channel)
    history = recent_msgs[key]
    if not safe:  # safe-haven messages never count towards flooding elsewhere
        history.append((now, message))
        prune(history, CLEAR_HISTORY_SECONDS, key=lambda x: x[0])

    # Invite spam
    codes = {c.lower() for c in INVITE_RE.findall(message.content)}
    bad = codes - {c.lower() for c in ALLOWED_INVITE_CODES}
    if bad:
        try:
            bot_deleted.add(message.id)
            await message.delete()
        except discord.HTTPException:
            pass
        hits = invite_hits[key]
        hits.append(now)
        prune(hits, lim(message.guild.id, "INVITE_WINDOW"))
        if len(hits) >= lim(message.guild.id, "INVITE_LIMIT"):
            hits.clear()
            await punish(member, "Invite spam", message.content, message.channel)
        return

    # Mentions across messages (catches "@x@x@x@x" repeated message after message)
    n = count_mentions(message)
    mh = mention_hits[key]
    if n and not safe:
        mh.append((now, n))
    prune(mh, lim(message.guild.id, "MENTION_BURST_WINDOW"), key=lambda x: x[0])
    burst = sum(c for _, c in mh)

    # Flooding / duplicates / mass mentions
    reason = spam_reason(message, history, now, burst, safe)
    if reason:
        mh.clear()
        await punish(member, reason, message.content, message.channel)
        return

    await bot.process_commands(message)


@bot.event
async def on_member_join(member: discord.Member):
    if await bl_handle_member(member, weak_alert=True):  # blacklisted / strong alt: banned on sight
        return
    # Leaving and rejoining does not escape quarantine
    if str(member.id) in gcfg(member.guild.id)["quarantined"]:
        role = await get_quarantine_role(member.guild, create=False)
        if role:
            try:
                await member.add_roles(role, reason="Rejoined while quarantined")
                await threat(member.guild, "🧪 Quarantined member rejoined",
                             f"{member.mention} was re-quarantined on join.",
                             color=discord.Color.orange(), user=member)
            except discord.HTTPException:
                pass
    v = gcfg(member.guild.id)["verify"]
    if v["enabled"] and v.get("unverified_role") and not member.bot:
        ur = member.guild.get_role(v["unverified_role"])
        if ur:
            try:
                await member.add_roles(ur, reason="Needs verification")
            except discord.HTTPException:
                pass
    if not is_enabled(member.guild):
        return
    now = time.time()
    dq = joins[member.guild.id]
    dq.append(now)
    jw = lim(member.guild.id, "JOIN_WINDOW")
    prune(dq, jw)

    if len(dq) >= lim(member.guild.id, "JOIN_LIMIT"):
        asyncio.create_task(trigger_raid(member.guild, f"**{len(dq)} joins in {jw}s.**"))

    age_days = (discord.utils.utcnow() - member.created_at).days
    if age_days < lim(member.guild.id, "NEW_ACCOUNT_DAYS"):
        await threat(
            member.guild,
            "⚠️ New account joined",
            f"{member.mention} (`{member}`) — account is {age_days}d old.",
            color=discord.Color.orange(),
            user=member,
        )


# ---------------- /antiraid (works as slash command AND with the ₹ prefix) ----------------
@bot.hybrid_group(name="antiraid", fallback="status", description="Anti-raid protection controls")
@commands.guild_only()
@security_only()
async def antiraid(ctx):
    g = gcfg(ctx.guild.id)
    state = "🟢 ENABLED" if g["enabled"] else "🔴 DISABLED"
    lock = f"🔒 {len(g['locked'])} channel(s) locked" if g["locked"] else "🔓 No lockdown active"
    log_ch = get_log_channel(ctx.guild)
    await ctx.send(
        f"**Anti-raid:** {state}\n{lock}\n**Log channel:** {log_ch.mention if log_ch else 'not set (use ' + px(ctx) + 'setlog)'}"
    )


@antiraid.command(name="enable", description="Turn anti-raid protection ON")
@commands.guild_only()
@security_only()
async def antiraid_enable(ctx):
    gcfg(ctx.guild.id)["enabled"] = True
    save_config()
    await ctx.send("🟢 Anti-raid **enabled**. Spam protection and raid lockdown are now active.")
    await threat(ctx.guild, "🟢 Anti-raid enabled", f"By {ctx.author.mention}.", color=discord.Color.green())


@antiraid.command(name="disable", description="Turn anti-raid protection OFF (also lifts any lockdown)")
@commands.guild_only()
@security_only()
async def antiraid_disable(ctx):
    await ctx.defer()
    gcfg(ctx.guild.id)["enabled"] = False
    save_config()
    restored = await lift_lockdown(ctx.guild) if gcfg(ctx.guild.id)["locked"] else 0
    extra = f" Lockdown lifted ({restored} channel(s) restored)." if restored else ""
    await ctx.send(f"🔴 Anti-raid **disabled**.{extra}")
    await threat(ctx.guild, "🔴 Anti-raid disabled", f"By {ctx.author.mention}.{extra}", color=discord.Color.orange())


@antiraid.command(name="lockdown", description="Manually lock all channels @everyone can talk in")
@commands.guild_only()
@security_only()
async def antiraid_lockdown(ctx):
    await ctx.defer()
    count = await lockdown_guild(ctx.guild, f"Manual lockdown by {ctx.author}")
    await ctx.send(f"🔒 Lockdown active — {count} channel(s) locked.")
    await threat(ctx.guild, "🔒 Manual lockdown", f"By {ctx.author.mention}. **{count}** channel(s) locked.",
                 color=discord.Color.dark_red())


@antiraid.command(name="unlock", description="Lift the lockdown and restore channel permissions")
@commands.guild_only()
@security_only()
async def antiraid_unlock(ctx):
    await ctx.defer()
    if not gcfg(ctx.guild.id)["locked"]:
        return await ctx.send("🔓 No lockdown is active (or its saved state was lost after a restart — "
                              f"use `{px(ctx)}unlock` in each channel).")
    restored = await lift_lockdown(ctx.guild)
    await ctx.send(f"🔓 Lockdown lifted — {restored} channel(s) restored.")
    await threat(ctx.guild, "🔓 Lockdown lifted", f"By {ctx.author.mention}. **{restored}** channel(s) restored.",
                 color=discord.Color.green())


# ---------------- small helpers: durations + bot owner ----------------
DURATION_RE = re.compile(
    r"^\s*(?:for\s+)?(\d+)(?:\s*(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|days?|d)(?![a-z]))?\s*(.*)$",
    re.IGNORECASE | re.DOTALL,
)
UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_duration(text: str, default_unit: str = "m"):
    """'for 10 seconds spam' -> (10, 'spam'). No leading number -> (None, text)."""
    m = DURATION_RE.match(text or "")
    if not m:
        return None, (text or "").strip()
    unit = (m.group(2) or default_unit)[0].lower()
    return int(m.group(1)) * UNIT_SECONDS[unit], m.group(3).strip()


def fmt_duration(secs: int) -> str:
    parts = []
    for name, n in (("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        if secs >= n:
            parts.append(f"{secs // n}{name}")
            secs %= n
    return " ".join(parts) or "0s"


def is_bot_owner(user) -> bool:
    return bool(BOT_OWNER_ID) and user.id == BOT_OWNER_ID


def owner_perms(**perms):
    """Like commands.has_permissions, but the bot owner always passes (no Discord permissions needed)."""
    base = commands.has_permissions(**perms)

    async def pred(ctx):
        if is_bot_owner(ctx.author):
            return True
        return await base.predicate(ctx)
    return commands.check(pred)


# ---------------- manual moderation commands ----------------
@bot.command(help="Set the threat-log channel.  ₹setlog #channel")
@security_only()
async def setlog(ctx, channel: discord.TextChannel):
    gcfg(ctx.guild.id)["log_channel"] = channel.id
    save_config()
    await ctx.send(f"✅ Threat logs will go to {channel.mention}.")
    await threat(ctx.guild, "📋 Log channel set", f"By {ctx.author.mention}.", color=discord.Color.green())


@bot.group(name="modping", invoke_without_command=True, help="Roles pinged in the threat feed.  ₹modping add|remove @role")
@security_only()
async def modping_cmd(ctx):
    roles = modping_roles(ctx.guild)
    auto = not gcfg(ctx.guild.id)["mod_roles"]
    text = (" ".join(r.mention for r in roles) if roles else "none") + (" (auto-detected by name)" if roles and auto else "")
    await ctx.send(embed=sf(f"Pinged for review: {text}\nUse `{px(ctx)}modping add @role` / `remove @role`.", "Moderator ping"),
                   allowed_mentions=discord.AllowedMentions.none())


@modping_cmd.command(name="add")
@security_only()
async def modping_add(ctx, role: discord.Role):
    ids = gcfg(ctx.guild.id)["mod_roles"]
    if role.is_default():
        return await ctx.send("❌ Pick a real role, not @everyone.")
    if role.id not in ids:
        ids.append(role.id)
        save_config()
    warn = "" if role.mentionable or ctx.guild.me.guild_permissions.mention_everyone else \
        "\n⚠️ That role isn't mentionable. Turn on *Allow anyone to @mention this role* or give me **Mention Everyone**, or the ping won't notify."
    await ctx.send(f"✅ {role.mention} will be pinged when the bot needs a moderator to check a threat.{warn}",
                   allowed_mentions=discord.AllowedMentions.none())


@modping_cmd.command(name="remove")
@security_only()
async def modping_remove(ctx, role: discord.Role):
    ids = gcfg(ctx.guild.id)["mod_roles"]
    if role.id in ids:
        ids.remove(role.id)
        save_config()
    await ctx.send(f"✅ {role.mention} removed from the ping list.", allowed_mentions=discord.AllowedMentions.none())


@bot.command(aliases=["m"], help="Mute a member.  ₹m @user [for] 10s [reason]  (s/m/h/d, default minutes)")
@owner_perms(moderate_members=True)
async def mute(ctx, member: discord.Member, *, args: str = ""):
    if (err := can_act(ctx, member)):
        return await ctx.send(f"❌ {err}")
    secs, reason = parse_duration(args, "m")
    if secs is None:
        secs = lim(ctx.guild.id, "MUTE_MINUTES") * 60
    secs = max(1, min(secs, 28 * 86400))  # Discord max is 28 days
    reason = reason or "No reason"
    await member.timeout(timedelta(seconds=secs), reason=f"{ctx.author}: {reason}")
    dur = fmt_duration(secs)
    await ctx.send(f"🔇 Muted {member.mention} for {dur}.")
    await threat(ctx.guild, "🔇 Mute", f"**User:** {member.mention}\n**By:** {ctx.author.mention}\n"
                 f"**Duration:** {dur}\n**Reason:** {reason}", color=discord.Color.orange(), user=member)


@bot.command(aliases=["um"], help="Unmute a member.  ₹um @user")
@owner_perms(moderate_members=True)
async def unmute(ctx, member: discord.Member):
    await member.timeout(None, reason=f"Unmuted by {ctx.author}")
    await ctx.send(f"🔊 Unmuted {member.mention}.")
    await threat(ctx.guild, "🔊 Unmute", f"**User:** {member.mention}\n**By:** {ctx.author.mention}",
                 color=discord.Color.green(), user=member)


@bot.command(help="Kick a member.  ₹kick @user [reason]")
@owner_perms(kick_members=True)
async def kick(ctx, member: discord.Member, *, reason: str = "No reason"):
    if (err := can_act(ctx, member)):
        return await ctx.send(f"❌ {err}")
    await member.kick(reason=f"{ctx.author}: {reason}")
    await ctx.send(f"👢 Kicked {member}.")
    await threat(ctx.guild, "👢 Kick", f"**User:** {member} (`{member.id}`)\n**By:** {ctx.author.mention}\n"
                 f"**Reason:** {reason}", color=discord.Color.orange())


@bot.command(help="Ban a member.  ₹ban @user [reason]")
@owner_perms(ban_members=True)
async def ban(ctx, member: discord.Member, *, reason: str = "No reason"):
    if (err := can_act(ctx, member)):
        return await ctx.send(f"❌ {err}")
    await member.ban(reason=f"{ctx.author}: {reason}", delete_message_seconds=3600)
    await ctx.send(f"🔨 Banned {member}.")
    await threat(ctx.guild, "🔨 Ban", f"**User:** {member} (`{member.id}`)\n**By:** {ctx.author.mention}\n"
                 f"**Reason:** {reason}", color=discord.Color.red())


@bot.command(help="Unban by user ID.  ₹unban 1234567890")
@owner_perms(ban_members=True)
async def unban(ctx, user_id: int):
    await ctx.guild.unban(discord.Object(id=user_id), reason=f"Unbanned by {ctx.author}")
    await ctx.send(f"✅ Unbanned `{user_id}`.")
    await threat(ctx.guild, "✅ Unban", f"**ID:** `{user_id}`\n**By:** {ctx.author.mention}",
                 color=discord.Color.green())


@bot.command(aliases=["p"], help="Delete the last N messages.  ₹p 10")
@owner_perms(manage_messages=True)
async def purge(ctx, amount: int):
    amount = max(1, min(amount, 200))
    deleted = await ctx.channel.purge(limit=amount + 1)
    await ctx.send(f"🧹 Deleted {len(deleted) - 1} message(s).", delete_after=4)
    await threat(ctx.guild, "🧹 Purge", f"**Channel:** {ctx.channel.mention}\n**By:** {ctx.author.mention}\n"
                 f"**Messages:** {len(deleted) - 1}", color=SCI_CYAN)


@bot.command(help="Lock this channel for @everyone.  ₹lock")
@owner_perms(manage_channels=True)
async def lock(ctx):
    await ctx.channel.set_permissions(ctx.guild.default_role, send_messages=False)
    await ctx.send("🔒 Channel locked.")
    await threat(ctx.guild, "🔒 Channel locked", f"{ctx.channel.mention} by {ctx.author.mention}",
                 color=discord.Color.orange())


@bot.command(help="Unlock this channel.  ₹unlock")
@owner_perms(manage_channels=True)
async def unlock(ctx):
    await ctx.channel.set_permissions(ctx.guild.default_role, send_messages=None)
    await ctx.send("🔓 Channel unlocked.")
    await threat(ctx.guild, "🔓 Channel unlocked", f"{ctx.channel.mention} by {ctx.author.mention}",
                 color=discord.Color.green())


@bot.command(help="Exempt a member from auto-mod.  ₹trust @user")
@security_only()
async def trust(ctx, member: discord.Member):
    t = gcfg(ctx.guild.id)["trusted"]
    if member.id not in t:
        t.append(member.id)
        save_config()
    await ctx.send(f"✅ {member.mention} is now trusted (exempt from auto-mod).")


@bot.command(help="Remove auto-mod exemption.  ₹untrust @user")
@security_only()
async def untrust(ctx, member: discord.Member):
    t = gcfg(ctx.guild.id)["trusted"]
    if member.id in t:
        t.remove(member.id)
        save_config()
    await ctx.send(f"✅ {member.mention} is no longer trusted.")


# ---------------- role management ----------------
def role_error(ctx, role: discord.Role, bypass_author: bool = False) -> str | None:
    if role.is_default() or role.managed:
        return "That role can't be managed manually."
    if not (bypass_author or is_bot_owner(ctx.author)) and ctx.author != ctx.guild.owner and role >= ctx.author.top_role:
        return "That role is equal to or higher than your top role."
    if role >= ctx.guild.me.top_role:
        return "That role is equal to or higher than my top role."
    return None


@bot.group(invoke_without_command=True, help="Give/remove roles.  ₹role add|remove @user @role")
@owner_perms(manage_roles=True)
async def role(ctx):
    await ctx.send(f"Usage: `{px(ctx)}role add @user @role` or `{px(ctx)}role remove @user @role`")


@role.command(name="add")
@owner_perms(manage_roles=True)
async def role_add(ctx, member: discord.Member, role: discord.Role):
    if (err := role_error(ctx, role)):
        return await ctx.send(f"❌ {err}")
    await member.add_roles(role, reason=f"By {ctx.author}")
    await ctx.send(f"✅ Added **{role.name}** to {member.mention}.")
    await threat(ctx.guild, "➕ Role added", f"**Role:** {role.mention}\n**User:** {member.mention}\n"
                 f"**By:** {ctx.author.mention}", color=SCI_CYAN, user=member)


@role.command(name="remove")
@owner_perms(manage_roles=True)
async def role_remove(ctx, member: discord.Member, role: discord.Role):
    if (err := role_error(ctx, role)):
        return await ctx.send(f"❌ {err}")
    await member.remove_roles(role, reason=f"By {ctx.author}")
    await ctx.send(f"✅ Removed **{role.name}** from {member.mention}.")
    await threat(ctx.guild, "➖ Role removed", f"**Role:** {role.mention}\n**User:** {member.mention}\n"
                 f"**By:** {ctx.author.mention}", color=SCI_CYAN, user=member)


async def apply_role_move(ctx, role: discord.Role, new_pos: int, desc: str):
    """Move `role` to `new_pos`. Bot owner / server owner may go above their own top role (never above the bot's)."""
    unrestricted = ctx.author == ctx.guild.owner or is_bot_owner(ctx.author)
    cap = ctx.guild.me.top_role.position - 1
    if not unrestricted:
        cap = min(cap, ctx.author.top_role.position - 1)
    new_pos = max(1, new_pos)
    if new_pos > cap:
        return await ctx.send(f"❌ The highest position I can put it in is {cap} "
                              f"(kept below {'my' if unrestricted else 'your/my'} top role).")
    old = role.position
    await role.edit(position=new_pos, reason=f"Moved by {ctx.author}")
    await ctx.send(f"✅ {desc} (position {old} → {new_pos}).", allowed_mentions=discord.AllowedMentions.none())
    await threat(ctx.guild, "↕️ Role moved", f"**Role:** {role.mention}\n**From:** {old} → **To:** {new_pos}\n"
                 f"**By:** {ctx.author.mention}", color=SCI_CYAN)


@bot.command(help="Move a role to a position.  ₹moverole @role <position>  (1 = lowest)")
@owner_perms(manage_roles=True)
async def moverole(ctx, role: discord.Role, position: int):
    if (err := role_error(ctx, role, bypass_author=is_bot_owner(ctx.author))):
        return await ctx.send(f"❌ {err}")
    await apply_role_move(ctx, role, position, f"Moved **{role.name}**")


@bot.command(help="Move a role above/below another.  ₹move @ceo above @owner")
@owner_perms(manage_roles=True)
async def move(ctx, role: discord.Role, direction: str, target: discord.Role):
    d = direction.lower()
    if d in ("above", "over", "up"):
        above = True
    elif d in ("below", "under", "down"):
        above = False
    else:
        return await ctx.send(f"❌ Use `{px(ctx)}move @role above @role` or `{px(ctx)}move @role below @role`.")
    if role == target:
        return await ctx.send("❌ Pick two different roles.")
    if (err := role_error(ctx, role, bypass_author=is_bot_owner(ctx.author))):
        return await ctx.send(f"❌ {err}")
    # position of the target once `role` is lifted out of the list
    t = target.position - (1 if role.position < target.position else 0)
    new_pos = t + 1 if above else t
    word = "above" if above else "below"
    await apply_role_move(ctx, role, new_pos, f"Moved **{role.name}** {word} **{target.name}**")


# ---------------- quarantine ----------------
async def _quarantine_overwrite(channel, role: discord.Role, appeal_id):
    if appeal_id and channel.id == appeal_id:
        ow = discord.PermissionOverwrite(view_channel=True, send_messages=True, read_message_history=True)
    else:
        ow = discord.PermissionOverwrite(view_channel=False, send_messages=False, add_reactions=False,
                                         connect=False, speak=False, send_messages_in_threads=False,
                                         create_public_threads=False, create_private_threads=False)
    try:
        await channel.set_permissions(role, overwrite=ow, reason="Quarantine setup")
        return True
    except discord.HTTPException:
        return False


async def lock_channels(guild: discord.Guild, role: discord.Role):
    """Lock the quarantine role out of every channel, 15 channels at a time (was one by one)."""
    appeal = gcfg(guild.id)["appeal_channel"]
    sem = asyncio.Semaphore(15)

    async def one(ch):
        async with sem:
            return await _quarantine_overwrite(ch, role, appeal)

    results = await asyncio.gather(*(one(ch) for ch in guild.channels))
    return results.count(True), results.count(False)


async def get_quarantine_role(guild: discord.Guild, create: bool = True, lock: bool = True):
    """Return the quarantine role; create it (and lock it out of every channel) if needed."""
    g = gcfg(guild.id)
    role = guild.get_role(g["quarantine_role"]) if g["quarantine_role"] else None
    if role or not create:
        return role
    role = await guild.create_role(
        name=QUARANTINE_ROLE_NAME, permissions=discord.Permissions.none(),
        color=discord.Color.dark_grey(), reason="Quarantine role setup",
    )
    g["quarantine_role"] = role.id
    save_config()
    if lock:
        await lock_channels(guild, role)
    return role


@bot.event
async def on_guild_channel_create(channel):
    g = gcfg(channel.guild.id)
    role = channel.guild.get_role(g["quarantine_role"]) if g["quarantine_role"] else None
    if role:
        await _quarantine_overwrite(channel, role, g["appeal_channel"])
    v = g["verify"]
    ur = channel.guild.get_role(v["unverified_role"]) if v.get("locked") and v.get("unverified_role") else None
    if ur:
        await _verify_overwrite(channel, ur, v["channel"])


@bot.command(help="Strip roles and isolate a member.  ₹quarantine @user [reason]")
@owner_perms(moderate_members=True, manage_roles=True)
async def quarantine(ctx, member: discord.Member, *, reason: str = "No reason"):
    if (err := can_act(ctx, member)):
        return await ctx.send(f"❌ {err}")
    g = gcfg(ctx.guild.id)
    if str(member.id) in g["quarantined"]:
        return await ctx.send("❌ That member is already quarantined.")
    role = await get_quarantine_role(ctx.guild, create=False)
    lock_task = None
    if not role:  # first use: make the role, then lock channels in parallel with quarantining the member
        role = await get_quarantine_role(ctx.guild, lock=False)
        lock_task = asyncio.create_task(lock_channels(ctx.guild, role))
    me_top = ctx.guild.me.top_role
    removable = [r for r in member.roles
                 if not r.is_default() and not r.managed and r != role and r < me_top]
    g["quarantined"][str(member.id)] = [r.id for r in removable]
    save_config()
    keep = [r for r in member.roles if not r.is_default() and r not in removable and r != role]
    await member.edit(roles=keep + [role], reason=f"Quarantined by {ctx.author}: {reason}")
    await ctx.send(f"🧪 Quarantined {member.mention} ({len(removable)} role(s) stripped).")
    if lock_task:
        await lock_task
    await threat(ctx.guild, "🧪 Quarantine",
                 f"**User:** {member.mention}\n**By:** {ctx.author.mention}\n"
                 f"**Roles stripped:** {len(removable)}\n**Reason:** {reason}",
                 color=discord.Color.orange(), user=member)


@bot.command(help="Release a quarantined member and restore roles.  ₹unquarantine @user")
@owner_perms(moderate_members=True, manage_roles=True)
async def unquarantine(ctx, member: discord.Member):
    g = gcfg(ctx.guild.id)
    saved = g["quarantined"].get(str(member.id))
    if saved is None:
        return await ctx.send("❌ That member isn't quarantined.")
    role = await get_quarantine_role(ctx.guild, create=False)
    me_top = ctx.guild.me.top_role
    restore = []
    for rid in saved:
        r = ctx.guild.get_role(rid)
        if r and not r.managed and r < me_top:
            restore.append(r)
    keep = [r for r in member.roles if not r.is_default() and r != role]
    await member.edit(roles=list({r.id: r for r in keep + restore}.values()),
                      reason=f"Unquarantined by {ctx.author}")
    del g["quarantined"][str(member.id)]
    save_config()
    await ctx.send(f"✅ Released {member.mention} ({len(restore)} role(s) restored).")
    await threat(ctx.guild, "✅ Unquarantine",
                 f"**User:** {member.mention}\n**By:** {ctx.author.mention}\n**Roles restored:** {len(restore)}",
                 color=discord.Color.green(), user=member)


@bot.command(name="quarantined", help="List quarantined members.  ₹quarantined")
@owner_perms(moderate_members=True)
async def quarantined_list(ctx):
    q = gcfg(ctx.guild.id)["quarantined"]
    if not q:
        return await ctx.send("No one is quarantined.")
    await ctx.send("🧪 **Quarantined:**\n" + "\n".join(f"<@{uid}> (`{uid}`)" for uid in q),
                   allowed_mentions=discord.AllowedMentions.none())


@bot.command(help="Channel quarantined members can still use to appeal.  ₹setappeal #channel")
@owner_perms(manage_guild=True)
async def setappeal(ctx, channel: discord.TextChannel):
    g = gcfg(ctx.guild.id)
    g["appeal_channel"] = channel.id
    save_config()
    role = await get_quarantine_role(ctx.guild, create=False)
    if role:
        await _quarantine_overwrite(channel, role, channel.id)
    await ctx.send(f"✅ Quarantined members can use {channel.mention}.")


quarantine_group = app_commands.Group(name="quarantine", description="Quarantine settings", guild_only=True)


@quarantine_group.command(name="setup", description="Pick the quarantine role + appeal channel and lock the role out of everything else")
@app_commands.describe(role="Role quarantined members get (leave empty to use or create 'Quarantined')",
                       appeal_channel="The only channel quarantined members can see and talk in")
async def quarantine_setup(interaction: discord.Interaction, role: Optional[discord.Role] = None,
                           appeal_channel: Optional[discord.TextChannel] = None):
    guild = interaction.guild
    if not (interaction.user.guild_permissions.manage_guild or is_bot_owner(interaction.user)):
        return await reply(interaction, "❌ You need **Manage Server** for that.")
    me = guild.me
    if not (me.guild_permissions.manage_roles and me.guild_permissions.manage_channels):
        return await reply(interaction, "❌ I need **Manage Roles** and **Manage Channels** first.")
    if role and (role.is_default() or role.managed or role >= me.top_role):
        return await reply(interaction, "❌ Pick a normal role that sits **below my top role**.")
    if role and role.permissions.administrator:
        return await reply(interaction, "❌ That role has Administrator, which overrides every channel lock. "
                                        "Pick another role or remove Administrator from it.")
    await interaction.response.defer(ephemeral=True)
    g = gcfg(guild.id)
    old = guild.get_role(g["quarantine_role"]) if g["quarantine_role"] else None
    role = role or await get_quarantine_role(guild, lock=False)  # reuse the saved role or create "Quarantined"
    g["quarantine_role"] = role.id
    g["appeal_channel"] = appeal_channel.id if appeal_channel else None
    save_config()
    ok, failed = await lock_channels(guild, role)
    moved = 0
    if old and old.id != role.id:  # people already quarantined move over to the new role
        for uid in list(g["quarantined"]):
            m = guild.get_member(int(uid))
            if m and old in m.roles:
                try:
                    await m.edit(roles=[r for r in m.roles if r != old and not r.is_default()] + [role],
                                 reason="Quarantine role changed")
                    moved += 1
                except discord.HTTPException:
                    pass
    risky = _dperms(role.permissions)
    lines = [f"✅ **Quarantine is set up.**",
             f"• Role: {role.mention}",
             f"• Appeal channel: {appeal_channel.mention if appeal_channel else 'none (they can see nothing)'}",
             f"• Denied view + send in **{ok}** channel(s)" + (f" · ⚠️ {failed} failed (check my permissions there)" if failed else "")]
    if moved:
        lines.append(f"• Moved {moved} quarantined member(s) to the new role")
    if risky:
        lines.append(f"⚠️ That role also grants **{_fmt_perms(risky)}** — remove those so quarantined members can't use them.")
    await interaction.followup.send("\n".join(lines), ephemeral=True, allowed_mentions=discord.AllowedMentions.none())
    await threat(guild, "🧪 Quarantine set up", f"By {interaction.user.mention}. Role: {role.mention}. "
                 f"Appeal channel: {appeal_channel.mention if appeal_channel else 'none'}.", color=discord.Color.orange())


bot.tree.add_command(quarantine_group)


# ---------------- warnings ----------------
@bot.command(help="Warn a member.  ₹warn @user [reason]")
@owner_perms(moderate_members=True)
async def warn(ctx, member: discord.Member, *, reason: str = "No reason"):
    if (err := can_act(ctx, member)):
        return await ctx.send(f"❌ {err}")
    w = gcfg(ctx.guild.id)["warns"].setdefault(str(member.id), [])
    w.append({"by": ctx.author.id, "reason": reason[:300], "ts": int(time.time())})
    save_config()
    extra = ""
    warn_at = lim(ctx.guild.id, "WARN_MUTE_AT")
    if warn_at and len(w) >= warn_at and not member.is_timed_out():
        extra = f" Reached {len(w)} warnings: moderators were pinged to review."
        await post_issue(member, f"⚠️ {len(w)} warnings",
                         f"**User:** {member.mention} (`{member}`)\n**Reason:** reached {len(w)} warnings (latest: {reason[:150]})",
                         ctx.channel)
    await ctx.send(f"⚠️ Warned {member.mention} — warning #{len(w)}.{extra}")
    await threat(ctx.guild, "⚠️ Warn",
                 f"**User:** {member.mention}\n**By:** {ctx.author.mention}\n"
                 f"**Total:** {len(w)}\n**Reason:** {reason}{extra}",
                 color=discord.Color.orange(), user=member)


@bot.command(help="Show a member's warnings.  ₹warnings @user")
@owner_perms(moderate_members=True)
async def warnings(ctx, member: discord.Member):
    w = gcfg(ctx.guild.id)["warns"].get(str(member.id), [])
    if not w:
        return await ctx.send(f"{member.mention} has no warnings.",
                              allowed_mentions=discord.AllowedMentions.none())
    lines = [f"`{i}.` <t:{x['ts']}:d> by <@{x['by']}> — {x['reason']}" for i, x in enumerate(w, 1)]
    await ctx.send(f"⚠️ **Warnings for {member}:**\n" + "\n".join(lines)[:1900],
                   allowed_mentions=discord.AllowedMentions.none())


@bot.command(help="Delete one warning.  ₹delwarn @user <number>")
@owner_perms(moderate_members=True)
async def delwarn(ctx, member: discord.Member, number: int):
    w = gcfg(ctx.guild.id)["warns"].get(str(member.id), [])
    if not 1 <= number <= len(w):
        return await ctx.send("❌ No warning with that number.")
    w.pop(number - 1)
    save_config()
    await ctx.send(f"✅ Removed warning #{number} from {member.mention}.")


@bot.command(help="Clear all of a member's warnings.  ₹clearwarns @user")
@owner_perms(moderate_members=True)
async def clearwarns(ctx, member: discord.Member):
    gcfg(ctx.guild.id)["warns"].pop(str(member.id), None)
    save_config()
    await ctx.send(f"✅ Cleared warnings for {member.mention}.")


# ---------------- more moderation ----------------
@bot.command(help="Ban then immediately unban to wipe messages.  ₹softban @user [reason]")
@owner_perms(ban_members=True)
async def softban(ctx, member: discord.Member, *, reason: str = "No reason"):
    if (err := can_act(ctx, member)):
        return await ctx.send(f"❌ {err}")
    await member.ban(reason=f"Softban by {ctx.author}: {reason}", delete_message_seconds=86400)
    await ctx.guild.unban(member, reason="Softban")
    await ctx.send(f"🧹 Softbanned {member}.")
    await threat(ctx.guild, "🧹 Softban", f"**User:** {member} (`{member.id}`)\n**By:** {ctx.author.mention}\n"
                 f"**Reason:** {reason}", color=discord.Color.orange())


@bot.command(aliases=["ssm", "sm"], help="Set/see channel slowmode.  ₹ssm 3  (seconds, or 5s/2m; ₹ssm off)")
@owner_perms(manage_channels=True)
async def slowmode(ctx, *, value: str = ""):
    if not value.strip():
        cur = ctx.channel.slowmode_delay
        return await ctx.send(f"🐌 Slowmode is **{'off' if not cur else fmt_duration(cur)}**. "
                              f"Set it with `{px(ctx)}ssm <seconds>`.")
    if value.strip().lower() in ("off", "none", "reset"):
        secs = 0
    else:
        secs, _ = parse_duration(value, "s")
        if secs is None:
            return await ctx.send(f"❌ Usage: `{px(ctx)}ssm 3` (seconds), `{px(ctx)}ssm 2m`, or `{px(ctx)}ssm off`.")
    secs = max(0, min(secs, 21600))  # Discord max is 6h
    await ctx.channel.edit(slowmode_delay=secs, reason=f"By {ctx.author}")
    await ctx.send(f"🐌 Slowmode {'off' if not secs else f'set to {fmt_duration(secs)}'}.")


@bot.command(help="Info about a member.  ₹userinfo [@user]")
async def userinfo(ctx, member: discord.Member = None):
    member = member or ctx.author
    g = gcfg(ctx.guild.id)
    e = discord.Embed(title=str(member), color=member.color)
    e.set_thumbnail(url=member.display_avatar.url)
    e.add_field(name="ID", value=member.id)
    e.add_field(name="Created", value=discord.utils.format_dt(member.created_at, "R"))
    e.add_field(name="Joined", value=discord.utils.format_dt(member.joined_at, "R") if member.joined_at else "?")
    e.add_field(name="Warnings", value=len(g["warns"].get(str(member.id), [])))
    e.add_field(name="Quarantined", value="Yes" if str(member.id) in g["quarantined"] else "No")
    e.add_field(name="Trusted", value="Yes" if member.id in g["trusted"] else "No")
    await ctx.send(embed=e)


@bot.command(help="Server stats.  ₹serverinfo")
async def serverinfo(ctx):
    gd = ctx.guild
    e = discord.Embed(title=gd.name, color=SCI_CYAN)
    e.add_field(name="Members", value=gd.member_count)
    e.add_field(name="Channels", value=len(gd.channels))
    e.add_field(name="Roles", value=len(gd.roles))
    e.add_field(name="Created", value=discord.utils.format_dt(gd.created_at, "R"))
    e.add_field(name="Anti-raid", value="ON" if is_enabled(gd) else "OFF")
    await ctx.send(embed=e)


# ================================================================
#  NUKE GUARD (anti-nuke, audit-log based) — slash commands: /antinuke, /whitelist
# ================================================================
# --------------------------------------------------------------------------
# Protected actions: audit-log action -> (key, label, default count, window s)
# --------------------------------------------------------------------------
A = discord.AuditLogAction
ACTIONS = {
    A.channel_delete: ("channelDelete", "Channel deletion", 3, 5),
    A.channel_create: ("channelCreate", "Channel creation", 5, 5),
    A.channel_update: ("channelUpdate", "Channel update", 5, 10),
    A.role_delete: ("roleDelete", "Role deletion", 3, 5),
    A.role_create: ("roleCreate", "Role creation", 5, 5),
    A.role_update: ("roleUpdate", "Role update", 3, 10),
    A.ban: ("memberBan", "Member ban", 3, 10),
    A.kick: ("memberKick", "Member kick", 3, 10),
    A.webhook_create: ("webhookCreate", "Webhook creation", 3, 10),
    A.webhook_delete: ("webhookDelete", "Webhook deletion", 3, 10),
    A.webhook_update: ("webhookUpdate", "Webhook update", 3, 10),
    A.bot_add: ("botAdd", "Bot addition", 2, 10),
    # Role grants only count when the role is dangerous (see handle_audit_entry); 1 = act on the first one
    A.member_role_update: ("dangerousRoleAssign", "Dangerous role assignment", 1, 300),
}

DANGEROUS = [
    "administrator", "manage_guild", "manage_roles", "manage_channels",
    "ban_members", "kick_members", "manage_webhooks", "moderate_members",
    "manage_messages",
]

# ----------------------- storage (Discord channel) ------------------------
# Each guild's data lives in ONE message (a Python-literal file attachment) inside a
# private channel whose topic contains MARKER. The bot creates the channel
# automatically, or you can pick one with /antinuke setchannel.
MARKER = "[NUKEGUARD-DATA]"
DATA_CHANNEL_NAME = "nukeguard-data"
DATA_FILENAME = "nukeguard-data.py"
LEGACY_DATA_FILENAME = "nukeguard-data.json"  # read-only: files written by the previous version
MAX_INCIDENTS = 100
MAX_SNAPSHOTS = 3

_cache = {}                       # guild_id -> data dict (in-memory copy)
_data_msg = {}                    # guild_id -> id of the data message
_data_chan = {}                   # guild_id -> id of the data channel
_locks = defaultdict(asyncio.Lock)


def _default() -> dict:
    return {
        "enabled": True, "thresholds": {}, "whitelist": {}, "managers": {},
        "incidents": [], "snapshots": [], "next_snapshot_id": 1,
    }


def _find_data_channel(guild: discord.Guild) -> Optional[discord.TextChannel]:
    cid = _data_chan.get(guild.id)
    if cid:
        ch = guild.get_channel(cid)
        if isinstance(ch, discord.TextChannel):
            return ch
    for ch in guild.text_channels:
        if ch.topic and MARKER in ch.topic:
            _data_chan[guild.id] = ch.id
            return ch
    return None


async def _create_data_channel(guild: discord.Guild) -> Optional[discord.TextChannel]:
    overwrites = {
        guild.default_role: discord.PermissionOverwrite(view_channel=False),
        guild.me: discord.PermissionOverwrite(
            view_channel=True, send_messages=True, read_message_history=True,
            attach_files=True, manage_messages=True,
        ),
    }
    if guild.owner:
        overwrites[guild.owner] = discord.PermissionOverwrite(
            view_channel=True, read_message_history=True
        )
    try:
        ch = await guild.create_text_channel(
            DATA_CHANNEL_NAME, overwrites=overwrites,
            topic=f"{MARKER} Private data store for NUKE GUARD. Do not delete or edit.",
            reason="NUKE GUARD data store",
        )
        _data_chan[guild.id] = ch.id
        return ch
    except discord.HTTPException as e:
        print(f"[STORAGE {guild.id}] Could not create data channel: {e}")
        return None


async def _legacy_load(guild_id: int) -> dict:
    if guild_id in _cache:
        return _cache[guild_id]
    data = _default()
    guild = bot.get_guild(guild_id) if bot else None
    ch = _find_data_channel(guild) if guild else None
    if ch:
        try:
            async for msg in ch.history(limit=50):
                if msg.author.id != bot.user.id:
                    continue
                att = (discord.utils.get(msg.attachments, filename=DATA_FILENAME)
                       or discord.utils.get(msg.attachments, filename=LEGACY_DATA_FILENAME))
                if att:
                    data.update(from_py(await att.read()))
                    _data_msg[guild_id] = msg.id
                    break
        except (discord.HTTPException, ValueError) as e:
            print(f"[STORAGE {guild_id}] Load failed: {e}")
    _cache[guild_id] = data
    return data


async def _legacy_save(guild_id: int) -> None:
    guild = bot.get_guild(guild_id) if bot else None
    if not guild:
        return
    payload = to_py(_cache[guild_id]).encode("utf-8")
    make_file = lambda: discord.File(io.BytesIO(payload), filename=DATA_FILENAME)
    note = "NUKE GUARD data store. Do not delete or edit this message."

    ch = _find_data_channel(guild) or await _create_data_channel(guild)
    if ch is None:
        return
    try:
        mid = _data_msg.get(guild_id)
        if mid:
            try:
                msg = await ch.fetch_message(mid)
                await msg.edit(content=note, attachments=[make_file()])
                return
            except discord.NotFound:
                pass
        sent = await ch.send(note, file=make_file())
        _data_msg[guild_id] = sent.id
        try:
            await sent.pin()
        except discord.HTTPException:
            pass
    except discord.HTTPException as e:
        print(f"[STORAGE {guild_id}] Save failed: {e}")


async def _load(guild_id: int) -> dict:
    if guild_id in _cache:
        return _cache[guild_id]
    if dc_active() and guild_id != dc_guild_id:
        saved = await dc_read(guild_id, DATA_FILENAME)  # errors propagate: never default over real data
        if saved is not None:
            data = _default()
            data.update(saved)
            _cache[guild_id] = data
            return data
    return await _legacy_load(guild_id)  # old per-guild channel (migrates into the data centre on next save)


async def _save(guild_id: int) -> None:
    if dc_active():
        if guild_id == dc_guild_id:
            return
        payload = to_py(_cache[guild_id])
        try:
            await dc_write(guild_id, DATA_FILENAME, payload)
        except discord.HTTPException as e:
            print(f"[STORAGE {guild_id}] Data centre save failed: {e}")
        return
    await _legacy_save(guild_id)


async def _mutate(guild_id: int, fn) -> None:
    async with _locks[guild_id]:
        data = await _load(guild_id)
        fn(data)
        await _save(guild_id)


async def init_database() -> None:
    print("[STORAGE] Using Discord channel storage.")


async def get_guild_settings(guild_id: int) -> dict:
    data = await _load(guild_id)
    return {"enabled": data["enabled"], "thresholds": data["thresholds"]}


async def set_guild_enabled(guild_id: int, enabled: bool) -> None:
    await _mutate(guild_id, lambda d: d.__setitem__("enabled", enabled))


async def set_threshold(guild_id: int, action: str, count: int, window: int) -> None:
    await _mutate(
        guild_id,
        lambda d: d["thresholds"].__setitem__(action, {"count": count, "windowSeconds": window}),
    )


async def is_whitelisted(guild_id: int, user_id: int) -> bool:
    entry = (await _load(guild_id))["whitelist"].get(str(user_id))
    if not entry:
        return False
    exp = entry.get("expires_at")
    return exp is None or exp > time.time()


async def is_whitelist_manager(guild_id: int, user_id: int) -> bool:
    return str(user_id) in (await _load(guild_id))["managers"]


async def add_whitelist(guild_id: int, user_id: int, added_by: int) -> None:
    await _mutate(guild_id, lambda d: d["whitelist"].__setitem__(
        str(user_id), {"added_by": str(added_by), "expires_at": None, "created_at": time.time()}
    ))


async def remove_whitelist(guild_id: int, user_id: int) -> None:
    await _mutate(guild_id, lambda d: d["whitelist"].pop(str(user_id), None))


async def list_whitelist(guild_id: int) -> list:
    now = time.time()
    entries = [
        {"user_id": uid, "added_by": e["added_by"], "created_at": e.get("created_at", 0)}
        for uid, e in (await _load(guild_id))["whitelist"].items()
        if e.get("expires_at") is None or e["expires_at"] > now
    ]
    return sorted(entries, key=lambda e: e["created_at"])


async def add_whitelist_manager(guild_id: int, user_id: int, added_by: int) -> None:
    await _mutate(guild_id, lambda d: d["managers"].setdefault(
        str(user_id), {"added_by": str(added_by), "created_at": time.time()}
    ))


async def remove_whitelist_manager(guild_id: int, user_id: int) -> None:
    await _mutate(guild_id, lambda d: d["managers"].pop(str(user_id), None))


async def list_whitelist_managers(guild_id: int) -> list:
    managers = (await _load(guild_id))["managers"]
    return [{"user_id": uid} for uid, _ in sorted(managers.items(), key=lambda kv: kv[1].get("created_at", 0))]


async def save_incident(guild_id, executor_id, action, count, threshold, window, outcome) -> None:
    def add(d):
        d["incidents"].append({
            "executor_id": str(executor_id), "action": action, "event_count": count,
            "threshold": threshold, "window_seconds": window, "outcome": outcome,
            "created_at": discord.utils.utcnow().isoformat(),
        })
        d["incidents"] = d["incidents"][-MAX_INCIDENTS:]
    await _mutate(guild_id, add)


async def save_snapshot(guild_id: int, created_by: int, snapshot: dict) -> str:
    result = {}
    def add(d):
        sid = str(d["next_snapshot_id"])
        d["next_snapshot_id"] += 1
        d["snapshots"].append({"id": sid, "created_by": str(created_by), "snapshot": snapshot})
        d["snapshots"] = d["snapshots"][-MAX_SNAPSHOTS:]
        result["id"] = sid
    await _mutate(guild_id, add)
    return result["id"]


async def get_latest_snapshot(guild_id: int) -> Optional[dict]:
    snaps = (await _load(guild_id))["snapshots"]
    return {"id": snaps[-1]["id"], "snapshot": snaps[-1]["snapshot"]} if snaps else None


# ------------------------------- response ---------------------------------
async def punish_executor(guild: discord.Guild, executor_id: int, ban_user: bool = True) -> dict:
    """Strip dangerous roles and (unless ban_user=False) ban at the same time."""
    errors, roles_removed = [], 0
    if is_protected(guild, executor_id):  # last-line safety: never punish the owners
        return {"rolesRemoved": 0, "banned": False, "errors": ["Skipped: protected user"]}

    async def strip():
        nonlocal roles_removed
        member = guild.get_member(executor_id)
        if member is None:
            try:
                member = await guild.fetch_member(executor_id)
            except discord.NotFound:
                return  # already gone (the ban landed first)
            except discord.HTTPException:
                errors.append("Could not fetch executor as a server member.")
                return
        removable = [
            r for r in member.roles
            if r.id != guild.id and not r.managed
            and r < guild.me.top_role
            and any(getattr(r.permissions, p) for p in DANGEROUS)
        ]
        if removable:
            try:
                await member.remove_roles(*removable, reason="NUKE GUARD: destructive activity threshold exceeded")
                roles_removed = len(removable)
            except discord.NotFound:
                pass
            except discord.HTTPException as e:
                errors.append(f"Role stripping failed: {e}")

    async def ban() -> bool:
        if not ban_user:
            return False
        try:
            await guild.ban(discord.Object(id=executor_id), reason="NUKE GUARD: destructive activity threshold exceeded")
            return True
        except discord.HTTPException as e:
            errors.append(f"Ban failed: {e}")
            return False

    _, banned = await asyncio.gather(strip(), ban())
    return {"rolesRemoved": roles_removed, "banned": banned, "errors": errors}


# ------------------------------- detector ---------------------------------
_events = defaultdict(list)
_triggered = set()


def is_protected(guild: discord.Guild, user_id: int) -> bool:
    return user_id == guild.owner_id or user_id == BOT_OWNER_ID


async def send_security_log(guild: discord.Guild, message: str) -> None:
    print(f"[SECURITY {guild.id}] {message.replace(chr(10), ' | ')}")
    await threat(guild, "🛡️ Nuke Guard", message, color=discord.Color.dark_red(), ping_mods=True)


_bg = set()  # keeps background revert tasks alive


def _dangerous_grants(entry: discord.AuditLogEntry) -> list:
    """Roles added by this member_role_update entry that carry a dangerous permission."""
    out = []
    for r in getattr(entry.after, "roles", None) or []:
        role = entry.guild.get_role(r.id)
        if role and not role.is_default() and any(getattr(role.permissions, p) for p in DANGEROUS):
            out.append(role)
    return out


async def revert_grant(guild: discord.Guild, target_id: int, roles: list) -> dict:
    """Take the dangerous roles straight back off the member who received them (single API call)."""
    if is_protected(guild, target_id):  # server owner / bot owner may receive any role
        return {"reverted": 0, "revertErrors": []}
    fixable = [r for r in roles if not r.managed and r < guild.me.top_role]
    res = {"reverted": 0, "revertErrors": [f"@{r.name} is above my role" for r in roles if r not in fixable]}
    member = guild.get_member(target_id)
    if member is None:
        try:
            member = await guild.fetch_member(target_id)
        except discord.HTTPException:
            return res
    if fixable:
        try:
            await member.remove_roles(*fixable, reason="NUKE GUARD: unauthorised dangerous role grant")
            res["reverted"] = len(fixable)
        except discord.NotFound:
            pass
        except discord.HTTPException as e:
            res["revertErrors"].append(f"Revert failed: {e}")
    return res


async def handle_audit_entry(entry: discord.AuditLogEntry) -> None:
    guild = entry.guild
    spec = ACTIONS.get(entry.action)
    executor_id = entry.user_id
    if not spec or not executor_id or executor_id == guild.me.id:
        return
    if is_protected(guild, executor_id):
        return

    settings = await get_guild_settings(guild.id)
    if not settings["enabled"]:
        return

    key_name, label, default_count, default_window = spec
    custom = settings["thresholds"].get(key_name, {})
    threshold = custom.get("count", default_count)
    window = custom.get("windowSeconds", default_window)

    revert = None
    if entry.action == A.member_role_update:
        bad = _dangerous_grants(entry)
        if not bad or await is_whitelisted(guild.id, executor_id):
            return  # harmless role change, or a whitelisted user doing it
        target_id = getattr(entry.target, "id", None)
        if target_id and not is_protected(guild, target_id):  # undo the grant right now, in parallel with everything below
            revert = asyncio.create_task(revert_grant(guild, target_id, bad))
            _bg.add(revert)
            revert.add_done_callback(_bg.discard)

    now = time.time()
    key = f"{guild.id}:{executor_id}:{key_name}"
    recent = [t for t in _events[key] if now - t <= window]
    recent.append(now)
    _events[key] = recent
    if len(recent) < threshold:
        return

    incident_key = f"{key}:{int(now // window)}"
    if incident_key in _triggered:
        return
    _triggered.add(incident_key)

    if await is_whitelisted(guild.id, executor_id):
        await save_incident(guild.id, executor_id, key_name, len(recent), threshold, window, {
            "status": "whitelisted_activity_alert", "label": label, "auditEntryId": str(entry.id),
        })
        await send_security_log(
            guild,
            f"⚠️ **Whitelisted activity alert**\nExecutor: <@{executor_id}> (`{executor_id}`)\n"
            f"Action: {label}\nEvents: {len(recent)}/{threshold}\nNo automatic punishment was applied.",
        )
        return

    strip_only = entry.action == A.member_role_update  # role grabs: strip, no ban
    result = await punish_executor(guild, executor_id, ban_user=not strip_only)
    if revert:
        result.update(await revert)
        result["errors"] += result.pop("revertErrors", [])
    await save_incident(guild.id, executor_id, key_name, len(recent), threshold, window, {
        "label": label, "auditEntryId": str(entry.id), **result,
    })
    await send_security_log(
        guild,
        f"🚨 **NUKE GUARD INCIDENT**\nExecutor: <@{executor_id}> (`{executor_id}`)\n"
        f"Threat: {label}\nEvents: {len(recent)}/{threshold} in {window}s\n"
        f"Roles stripped: {result['rolesRemoved']}\n"
        + (f"Granted roles reverted: {result['reverted']}\n" if revert else "") +
        f"Ban: {'Skipped (strip only)' if strip_only else 'Success' if result['banned'] else 'Failed'}\n"
        f"Details: {'; '.join(result['errors']) or 'None'}",
    )


# ------------------------------- recovery ---------------------------------
async def create_snapshot(guild: discord.Guild, created_by: int) -> str:
    await guild.fetch_channels()
    roles = [
        {
            "id": str(r.id), "name": r.name, "color": r.colour.value, "hoist": r.hoist,
            "mentionable": r.mentionable, "permissions": str(r.permissions.value),
            "position": r.position,
        }
        for r in guild.roles if r.id != guild.id and not r.managed
    ]
    channels = []
    for c in guild.channels:
        if MARKER in (getattr(c, "topic", None) or ""):
            continue  # never snapshot the private data channel
        channels.append({
            "id": str(c.id), "name": c.name, "type": c.type.value,
            "parentId": str(c.category_id) if c.category_id else None,
            "position": c.position,
            "topic": getattr(c, "topic", None),
            "nsfw": getattr(c, "nsfw", False),
            "rateLimitPerUser": getattr(c, "slowmode_delay", 0),
            "bitrate": getattr(c, "bitrate", None),
            "userLimit": getattr(c, "user_limit", None),
            "permissionOverwrites": [
                {
                    "id": str(target.id),
                    "type": 0 if isinstance(target, discord.Role) else 1,
                    "allow": str(ow.pair()[0].value),
                    "deny": str(ow.pair()[1].value),
                }
                for target, ow in c.overwrites.items()
            ],
        })
    return await save_snapshot(guild.id, created_by, {
        "guildId": str(guild.id),
        "createdAt": discord.utils.utcnow().isoformat(),
        "roles": roles,
        "channels": channels,
    })


async def restore_missing_structure(guild: discord.Guild, snapshot: dict) -> list:
    """Conservative: recreates missing roles, categories, text/voice/announcement channels."""
    report = []
    role_map = {}
    reason = "NUKE GUARD manual recovery"

    for saved in snapshot.get("roles", []):
        existing = discord.utils.get(guild.roles, name=saved["name"])
        if existing:
            role_map[saved["id"]] = existing.id
            continue
        try:
            created = await guild.create_role(
                name=saved["name"], colour=discord.Colour(saved["color"]),
                hoist=saved["hoist"], mentionable=saved["mentionable"],
                permissions=discord.Permissions(int(saved["permissions"])), reason=reason,
            )
            role_map[saved["id"]] = created.id
            report.append(f"Restored role: {saved['name']}")
        except discord.HTTPException as e:
            report.append(f"FAILED role {saved['name']}: {e}")

    cat_type = discord.ChannelType.category.value
    category_map = {}
    for saved in [c for c in snapshot.get("channels", []) if c["type"] == cat_type]:
        existing = discord.utils.get(guild.categories, name=saved["name"])
        if existing:
            category_map[saved["id"]] = existing
            continue
        try:
            category_map[saved["id"]] = await guild.create_category(saved["name"], reason=reason)
            report.append(f"Restored category: {saved['name']}")
        except discord.HTTPException as e:
            report.append(f"FAILED category {saved['name']}: {e}")

    text_t = discord.ChannelType.text.value
    voice_t = discord.ChannelType.voice.value
    news_t = discord.ChannelType.news.value

    for saved in snapshot.get("channels", []):
        ctype = saved["type"]
        if ctype not in (text_t, voice_t, news_t):
            continue
        if any(c.name == saved["name"] and c.type.value == ctype for c in guild.channels):
            continue

        overwrites = {}
        for o in saved.get("permissionOverwrites", []):
            oid = role_map.get(o["id"], int(o["id"]))
            target = guild.get_role(oid) if o["type"] == 0 else guild.get_member(oid)
            if target is None:
                continue
            overwrites[target] = discord.PermissionOverwrite.from_pair(
                discord.Permissions(int(o["allow"])), discord.Permissions(int(o["deny"]))
            )

        category = category_map.get(saved["parentId"]) if saved.get("parentId") else None
        try:
            if ctype == voice_t:
                created = await guild.create_voice_channel(
                    saved["name"], category=category, overwrites=overwrites,
                    user_limit=saved.get("userLimit") or 0, reason=reason,
                )
            else:
                created = await guild.create_text_channel(
                    saved["name"], category=category, overwrites=overwrites,
                    topic=saved.get("topic"), nsfw=saved.get("nsfw", False),
                    slowmode_delay=saved.get("rateLimitPerUser") or 0,
                    news=(ctype == news_t), reason=reason,
                )
            report.append(f"Restored channel: #{created.name}")
        except discord.HTTPException as e:
            report.append(f"FAILED channel {saved['name']}: {e}")
    return report


# -------------------------------- commands --------------------------------
def is_owner(interaction: discord.Interaction) -> bool:
    return interaction.user.id == BOT_OWNER_ID or (
        interaction.guild is not None and interaction.guild.owner_id == interaction.user.id
    )


async def can_manage_whitelist(interaction: discord.Interaction) -> bool:
    if is_owner(interaction):
        return True
    return bool(interaction.guild_id and await is_whitelist_manager(interaction.guild_id, interaction.user.id))


async def reply(interaction: discord.Interaction, text: str) -> None:
    await interaction.response.send_message(text, ephemeral=True)


antinuke = app_commands.Group(
    name="antinuke", description="Configure NUKE GUARD protection", guild_only=True
)
whitelist = app_commands.Group(
    name="whitelist", description="Manage trusted users", guild_only=True
)
manager = app_commands.Group(
    name="manager", description="Manage whitelist managers", parent=whitelist
)

ACTION_CHOICES = [
    app_commands.Choice(name="Channel delete", value="channelDelete"),
    app_commands.Choice(name="Channel create", value="channelCreate"),
    app_commands.Choice(name="Role delete", value="roleDelete"),
    app_commands.Choice(name="Role create", value="roleCreate"),
    app_commands.Choice(name="Member ban", value="memberBan"),
    app_commands.Choice(name="Member kick", value="memberKick"),
    app_commands.Choice(name="Webhook create", value="webhookCreate"),
    app_commands.Choice(name="Dangerous role assign", value="dangerousRoleAssign"),
]

OWNER_ONLY = "Only the Bot Owner or Server Owner can manage Anti-Nuke settings."


@antinuke.command(name="status", description="Show protection status")
async def an_status(interaction: discord.Interaction):
    if not is_owner(interaction):
        return await reply(interaction, OWNER_ONLY)
    s = await get_guild_settings(interaction.guild_id)
    await reply(
        interaction,
        f"**NUKE GUARD STATUS**\nProtection: {'Enabled' if s['enabled'] else 'Disabled'}\n"
        f"Custom thresholds: {len(s['thresholds'])}\nDetection: Audit-log based",
    )


def _dperms(perms) -> list:
    return [p for p in DANGEROUS if getattr(perms, p)]


def _fmt_perms(d: list) -> str:
    return ", ".join(p.replace("_", " ") for p in d)


def _field(lines: list, empty: str, limit: int = 8) -> str:
    if not lines:
        return empty
    out, used = [], 0
    for i, ln in enumerate(lines):
        if i >= limit or used + len(ln) > 900:
            out.append(f"…and {len(lines) - i} more")
            break
        out.append(ln)
        used += len(ln) + 1
    return "\n".join(out)


async def scan_data(guild: discord.Guild) -> dict:
    """Who and what holds dangerous permissions (used by /antinuke scan and the dashboard)."""
    me = guild.me
    out = {"everyone": _dperms(guild.default_role.permissions), "roles": [], "bots": [], "humans": []}
    for r in sorted(guild.roles, key=lambda r: -r.position):
        d = _dperms(r.permissions)
        if not (r.is_default() or r.managed) and d:
            out["roles"].append({"id": str(r.id), "name": r.name, "members": len(r.members), "perms": d})
    for m in guild.members:
        d = _dperms(m.guild_permissions)
        if m == me or not d:
            continue
        wl = await is_whitelisted(guild.id, m.id)
        item = {"id": str(m.id), "name": m.display_name, "perms": d, "whitelisted": wl,
                "outranks": m.top_role >= me.top_role}
        if m.bot:
            out["bots"].append(item)
        elif not (is_protected(guild, m.id) or wl):
            out["humans"].append(item)
    for k in ("bots", "humans"):
        out[k].sort(key=lambda i: ("administrator" not in i["perms"], i["whitelisted"]))
    return out


async def build_scan(guild: discord.Guild) -> discord.Embed:
    d = await scan_data(guild)
    mark = lambda i: "🔴" if "administrator" in i["perms"] else "🟠"
    roles = [f"{mark(r)} <@&{r['id']}> · {r['members']} member(s) · {_fmt_perms(r['perms'])}" for r in d["roles"]]
    bots = [f"{mark(b)} <@{b['id']}> · {_fmt_perms(b['perms'])} · "
            + ("✅ whitelisted" if b["whitelisted"] else "❌ NOT whitelisted")
            + (" · ⚠️ outranks me, I can't strip it" if b["outranks"] else "") for b in d["bots"]]
    humans = [f"{mark(h)} <@{h['id']}> · {_fmt_perms(h['perms'])}" + (" · ⚠️ outranks me" if h["outranks"] else "")
              for h in d["humans"]]
    risky = sum(1 for b in d["bots"] if not b["whitelisted"]) + len(humans) + (1 if d["everyone"] else 0)
    e = discord.Embed(title=f"🛡️ Permission scan · {guild.name}",
                      color=discord.Color.red() if risky else discord.Color.green(),
                      description=f"**{len(roles)}** role(s) with dangerous perms · **{len(bots)}** bot(s) · "
                                  f"**{len(humans)}** unwhitelisted human(s).\n🔴 = Administrator  🟠 = other dangerous perm")
    if d["everyone"]:
        e.add_field(name="🚨 @everyone has dangerous permissions", value=_fmt_perms(d["everyone"]), inline=False)
    e.add_field(name="Roles", value=_field(roles, "None"), inline=False)
    e.add_field(name="Bots", value=_field(bots, "No bots with dangerous perms"), inline=False)
    e.add_field(name="Humans (not owner / not whitelisted)", value=_field(humans, "None"), inline=False)
    return e


@antinuke.command(name="scan", description="Scan roles, members and bots for dangerous permissions")
async def an_scan(interaction: discord.Interaction):
    if not is_owner(interaction):
        return await reply(interaction, OWNER_ONLY)
    await interaction.response.defer(ephemeral=True)
    await interaction.followup.send(embed=await build_scan(interaction.guild), ephemeral=True)


@bot.command(name="scan", aliases=["nukescan", "permscan"], help="Scan for dangerous perms and bots (owner only, sent to DM).")
@commands.guild_only()
async def scan_cmd(ctx):
    if not (is_bot_owner(ctx.author) or ctx.author.id == ctx.guild.owner_id):
        return await ctx.send(OWNER_ONLY)
    async with ctx.typing():
        emb = await build_scan(ctx.guild)
    try:  # DM it: the result maps out your weak spots, so it shouldn't sit in a public channel
        await ctx.author.send(embed=emb)
        await ctx.send("📬 Scan sent to your DMs.")
    except discord.Forbidden:
        await ctx.send("❌ Open your DMs so I can send it (I won't post it in a channel).")


@antinuke.command(name="enable", description="Enable Anti-Nuke")
async def an_enable(interaction: discord.Interaction):
    if not is_owner(interaction):
        return await reply(interaction, OWNER_ONLY)
    await set_guild_enabled(interaction.guild_id, True)
    await reply(interaction, "Anti-Nuke enabled.")


@antinuke.command(name="disable", description="Disable Anti-Nuke")
async def an_disable(interaction: discord.Interaction):
    if not is_owner(interaction):
        return await reply(interaction, OWNER_ONLY)
    await set_guild_enabled(interaction.guild_id, False)
    await reply(interaction, "Anti-Nuke disabled.")


@antinuke.command(name="threshold", description="Set an action threshold")
@app_commands.choices(action=ACTION_CHOICES)
async def an_threshold(
    interaction: discord.Interaction,
    action: app_commands.Choice[str],
    count: app_commands.Range[int, 2, 30],
    window_seconds: app_commands.Range[int, 2, 120],
):
    if not is_owner(interaction):
        return await reply(interaction, OWNER_ONLY)
    await set_threshold(interaction.guild_id, action.value, count, window_seconds)
    await reply(
        interaction,
        f"Updated **{action.value}** threshold to {count} events in {window_seconds} seconds.",
    )


@antinuke.command(name="backup", description="Create a server structure backup")
async def an_backup(interaction: discord.Interaction):
    if not is_owner(interaction):
        return await reply(interaction, OWNER_ONLY)
    await interaction.response.defer(ephemeral=True)
    sid = await create_snapshot(interaction.guild, interaction.user.id)
    await interaction.followup.send(f"Backup created. Snapshot ID: **{sid}**.", ephemeral=True)


@antinuke.command(name="restore-preview", description="Show the latest backup available for manual recovery")
async def an_restore_preview(interaction: discord.Interaction):
    if not is_owner(interaction):
        return await reply(interaction, OWNER_ONLY)
    snap = await get_latest_snapshot(interaction.guild_id)
    if snap:
        await reply(
            interaction,
            f"Latest snapshot: **{snap['id']}**. Created {snap['snapshot']['createdAt']}. "
            "Use `/antinuke restore-approve` to approve structural restoration.",
        )
    else:
        await reply(interaction, "No backup exists yet. Create one with `/antinuke backup`.")


@antinuke.command(name="restore-approve", description="Approve restoration from the latest backup")
async def an_restore_approve(interaction: discord.Interaction):
    if not is_owner(interaction):
        return await reply(interaction, OWNER_ONLY)
    await interaction.response.defer(ephemeral=True)
    snap = await get_latest_snapshot(interaction.guild_id)
    if not snap:
        return await interaction.followup.send("No backup exists. Create one first.", ephemeral=True)
    report = await restore_missing_structure(interaction.guild, snap["snapshot"])
    out = "\n".join(report[:30]) or "No missing supported roles or channels were found."
    await interaction.followup.send(
        f"**Manual recovery finished using snapshot {snap['id']}.**\n{out}", ephemeral=True
    )


def _protected(interaction: discord.Interaction, user: discord.abc.User) -> bool:
    return user.id == interaction.guild.owner_id or user.id == BOT_OWNER_ID


@whitelist.command(name="add", description="Whitelist a user")
async def wl_add(interaction: discord.Interaction, user: discord.User):
    if not await can_manage_whitelist(interaction):
        return await reply(interaction, "You are not authorized to manage the whitelist.")
    if _protected(interaction, user):
        return await reply(interaction, "Protected owners are built-in and cannot be changed here.")
    if user.id == interaction.user.id:
        return await reply(interaction, "You cannot whitelist yourself.")
    await add_whitelist(interaction.guild_id, user.id, interaction.user.id)
    await reply(interaction, f"Whitelisted {user.mention}. Their activity will still be monitored and logged.")


@whitelist.command(name="remove", description="Remove a user's whitelist")
async def wl_remove(interaction: discord.Interaction, user: discord.User):
    if not await can_manage_whitelist(interaction):
        return await reply(interaction, "You are not authorized to manage the whitelist.")
    if _protected(interaction, user):
        return await reply(interaction, "Protected owners are built-in and cannot be changed here.")
    await remove_whitelist(interaction.guild_id, user.id)
    await reply(interaction, f"Removed {user.mention} from the whitelist.")


@whitelist.command(name="check", description="Check a user's whitelist status")
async def wl_check(interaction: discord.Interaction, user: discord.User):
    if not await can_manage_whitelist(interaction):
        return await reply(interaction, "You are not authorized to manage the whitelist.")
    ok = await is_whitelisted(interaction.guild_id, user.id)
    await reply(interaction, f"{user.mention}: {'Whitelisted (monitored)' if ok else 'Not whitelisted'}.")


@whitelist.command(name="list", description="List whitelisted users")
async def wl_list(interaction: discord.Interaction):
    if not await can_manage_whitelist(interaction):
        return await reply(interaction, "You are not authorized to manage the whitelist.")
    rows = await list_whitelist(interaction.guild_id)
    await reply(
        interaction,
        "\n".join(f"<@{r['user_id']}> — added by <@{r['added_by']}>" for r in rows)
        or "Whitelist is empty.",
    )


MGR_OWNER_ONLY = "Only the Bot Owner or Server Owner can appoint whitelist managers."


@manager.command(name="add", description="Add a whitelist manager")
async def mgr_add(interaction: discord.Interaction, user: discord.User):
    if not is_owner(interaction):
        return await reply(interaction, MGR_OWNER_ONLY)
    if _protected(interaction, user):
        return await reply(interaction, "Protected owners cannot be modified as whitelist managers.")
    await add_whitelist_manager(interaction.guild_id, user.id, interaction.user.id)
    await reply(interaction, f"Added {user.mention} as a whitelist manager.")


@manager.command(name="remove", description="Remove a whitelist manager")
async def mgr_remove(interaction: discord.Interaction, user: discord.User):
    if not is_owner(interaction):
        return await reply(interaction, MGR_OWNER_ONLY)
    if _protected(interaction, user):
        return await reply(interaction, "Protected owners cannot be modified as whitelist managers.")
    await remove_whitelist_manager(interaction.guild_id, user.id)
    await reply(interaction, f"Removed {user.mention} as a whitelist manager.")


@manager.command(name="list", description="List whitelist managers")
async def mgr_list(interaction: discord.Interaction):
    if not is_owner(interaction):
        return await reply(interaction, MGR_OWNER_ONLY)
    rows = await list_whitelist_managers(interaction.guild_id)
    await reply(
        interaction,
        "\n".join(f"<@{r['user_id']}> — `{r['user_id']}`" for r in rows) or "No whitelist managers.",
    )


bot.tree.add_command(antinuke)
bot.tree.add_command(whitelist)


@bot.event
async def on_audit_log_entry_create(entry: discord.AuditLogEntry):
    try:
        await handle_audit_entry(entry)
    except Exception:  # keep the listener alive
        logging.exception("Nuke Guard audit handler error")


# ================================================================
#  PREFIX · HELP · SNIPE · UTILITY · AUTOMOD SETTINGS · DATA CENTRE
# ================================================================
import platform
import sys
from datetime import datetime, timezone


# ---------------- prefix ----------------
@bot.hybrid_command(name="prefix", description="Show or change this server's command prefix")
@commands.guild_only()
async def prefix_cmd(ctx, new: Optional[str] = None):
    """Show or change the prefix.  ₹prefix  ·  ₹prefix !  ·  ₹prefix reset"""
    cur = get_guild_prefix(ctx.guild)
    if new is None:
        return await ctx.send(f"Prefix here: `{cur}` (you can also @mention me). Change it with `{cur}prefix <new>`.")
    if not (ctx.author.guild_permissions.manage_guild or is_bot_owner(ctx.author)):
        return await ctx.send("❌ You need **Manage Server** to change the prefix.")
    new = new.strip()
    if new.lower() in ("reset", "default"):
        new = PREFIX
    if not 1 <= len(new) <= 5 or any(c.isspace() for c in new) or "`" in new or new.startswith("<"):
        return await ctx.send("❌ Prefix must be 1–5 characters, no spaces or backticks.")
    gcfg(ctx.guild.id)["prefix"] = None if new == PREFIX else new
    save_config()
    await ctx.send(f"✅ Prefix is now `{new}` — try `{new}help`.")


# ---------------- help (menu with dropdown + Prev/Home/Next) ----------------
def help_pages(p: str):
    return [
        ("🏠", "Home", [
            ("help [command|words]", "this menu · search, e.g. help mute someone"),
            ("ping", "bot latency"),
            ("prefix [new|reset]", "show / change the prefix"),
            ("botinfo", "bot stats"),
            ("whatsnew", "every update, oldest to newest"),
            ("dashboard", "link to the web dashboard"),
        ]),
        ("📋", "General", [
            ("userinfo [@user]", "member info"),
            ("serverinfo", "server stats"),
            ("avatar [@user]", "show an avatar"),
            ("roleinfo @role", "role info"),
            ("channelinfo [#channel]", "channel info"),
            ("membercount", "member count"),
        ]),
        ("🛡️", "Moderation", [
            ("m @user [for] 10s [reason]", "mute · s/m/h/d, default min"),
            ("um @user", "unmute"),
            ("kick @user [reason]", "kick"),
            ("ban @user [reason]", "ban"),
            ("unban <id>", "unban"),
            ("softban @user [reason]", "ban + unban, wipes messages"),
            ("p 10", "purge 10 messages"),
            ("ssm 3", "slowmode 3s · ssm off"),
            ("lock / unlock", "lock this channel"),
            ("nick @user [name]", "change / reset a nickname"),
        ]),
        ("⚠️", "Warnings", [
            ("warn @user [reason]", f"warn · moderators pinged at {WARN_MUTE_AT} warnings"),
            ("warnings @user", "list warnings"),
            ("delwarn @user <n>", "remove one"),
            ("clearwarns @user", "remove all"),
        ]),
        ("🧪", "Quarantine", [
            ("quarantine @user [reason]", "strip roles + isolate"),
            ("unquarantine @user", "release + restore roles"),
            ("quarantined", "list quarantined"),
            ("/quarantine setup [role] [appeal_channel]", "pick the role + appeal channel, lock the role out of everything else"),
            ("setappeal #channel", "channel they can still use"),
        ]),
        ("🎭", "Roles", [
            ("role add|remove @user @role", "give / take a role"),
            ("move @role above|below @role", "reorder roles"),
            ("moverole @role <pos>", "move to a position"),
        ]),
        ("🕵️", "Snipe", [
            ("s [n|all]", "snipe deleted messages (last 2 hours)"),
            ("es [n]", "snipe edited messages"),
            ("cs", "clear this channel's snipe cache"),
        ]),
        ("🚨", "Anti-Raid", [
            ("/antiraid status", "status"),
            ("/antiraid enable|disable", "protection on / off"),
            ("/antiraid lockdown|unlock", "lock / unlock all channels"),
            ("setlog #channel", "set the threat-log channel"),
            ("modping [add|remove @role]", "roles pinged in the threat feed to check a threat"),
            ("history [count]", "recent threats (saved across restarts)"),
        ]),
        ("🤖", "Auto-Mod", [
            ("automod", "show every auto-mod limit and what's active"),
            ("automod safe", "list spam safe-haven channels (bot cmds, gambling)"),
            ("automod safe add #channel|category", "make it a safe haven: flood/duplicate checks skipped"),
            ("automod safe remove #channel|category", "turn auto-mod back on there"),
            ("automod exemptstaff on|off", "exempt mods (Manage Messages) from auto-mod"),
            ("trust|untrust @user", "exempt one member from auto-mod"),
            ("automod set <limit> <value>", "tune flood, duplicate, mention, invite, join limits"),
            ("automod reset [limit]", "reset one limit, or all, to default"),
            ("dashboard", "Channel Protection page: toggle auto-mod per channel"),
        ]),
        ("🔒", "Security Anti-Nuke", [
            ("/antinuke status|enable|disable", "anti-nuke"),
            ("/antinuke threshold", "tune limits"),
            ("/antinuke backup|restore-preview|restore-approve", "server backup"),
            ("/whitelist add|remove|check|list", "trusted users"),
            ("/whitelist manager add|remove|list", "whitelist managers"),
        ]),
        ("✅", "Verification", [
            ("/verify setup #channel @verified [@member]", "post the Verify button + pick the roles"),
            ("/verify lock|unlock", "hide channels from Unverified (new joins)"),
            ("/verify sync", "fix Unverified roles: remove from verified, give to unverified"),
            ("/verify status|panel|enable|disable", "manage verification"),
            ("automod set verify_seconds|verify_attempts|verify_cooldown_min", "tune the game"),
        ]),
        ("🚫", "Blacklist", [
            ("blacklist", "list this server's blacklist"),
            ("blacklist add @user|id [reason]", "ban now + on sight, alts too"),
            ("blacklist remove @user|id", "remove (Manage Server)"),
            ("blacklist check @user|id", "blacklisted / alt match?"),
            ("blacklist scan", "ban listed members + alts, list suspects"),
        ]),
        ("🎮", "Games", [
            ("games", "browse all 100 games with buttons"),
            ("play <game> [@user]", "launch any game (slash autocomplete)"),
            ("carrace", "🏎 Turbo Rush multiplayer car race"),
            ("capitals · flags · space · science…", "25 quiz games (solo)"),
            ("reverse · sumrace · flagrace…", "16 type races (first to type it wins)"),
            ("dice · wheel · scratch · roulette…", "10 luck games"),
            ("highlow · whack · treasure · doors…", "10 skill games"),
            ("dicewar · tugwar · rpsduel · mathduel @user", "duels (invite + accept)"),
            ("thisorthat · bombpass · wordchain…", "group games for the whole channel"),
        ]),
        ("📡", "Announcements", [
            ("announce", "open the broadcast control panel (Manage Server)"),
            ("announce channel #channel", "where broadcasts are posted"),
            ("announce role @role", "role used by the role ping option"),
            ("announce launch", "post the Nuke Guard 007 launch with reward buttons"),
        ]),
        ("📨", "Invites", [
            ("invites [@user]", "invite stats: real, joins, left, fake + reward progress"),
            ("invitetop", "top 10 inviters"),
            ("inviter [@user]", "who invited this member"),
            ("invitetrack [on|off]", "switch tracking on/off (Manage Server)"),
            ("invitebonus @user <n>", "add or remove invites by hand (Manage Server)"),
        ]),
        ("📊", "Messages", [
            ("messages [daily|weekly|monthly|all] [#channel] [@user]", "message counts per channel / member"),
            ("msgtrack [on|off]", "switch message tracking on/off (Manage Server)"),
        ]),
        ("👑", "Owner", [
            ("/set data centre", "bot owner: make this server the data centre"),
            ("gblacklist [add|remove] @user|id", "bot owner: global ban on sight"),
            ("dashaccess [grant|revoke] @user section:level", "server/bot owner: delegate dashboard sections"),
        ]),
    ]


SECURE_MODULES = {"Anti-Raid", "Auto-Mod", "Security Anti-Nuke"}
HELP_COLORS = [0x00E5FF, 0x38BDF8, 0xFF4D7A, 0xFFC24A, 0xB44CFF, 0x39FFA0, 0xFF8A3D,
               0x2DD4BF, 0x818CF8, 0xF472B6, 0x4ADE80, 0xFB7185, 0xFACC15, 0x22D3EE]


def _help_line(p: str, usage: str, desc: str) -> str:
    cmd = usage if usage.startswith("/") else f"{p}{usage}"
    return f"▸ `{cmd}` ⟶ {desc}"


def _hbar(n: int, total: int, width: int = 14) -> str:
    k = max(1, round(width * (n + 1) / total)) if total else width
    return "▰" * k + "▱" * (width - k)


def help_boot_embed(step: int) -> discord.Embed:
    """Three quick frames shown while the Help Centre 'boots'."""
    pct = (25, 60, 100)[min(step, 2)]
    msgs = ("linking command database", "indexing modules", "interface ready")
    return discord.Embed(
        title="◤ HELP CENTRE ◢", color=discord.Color(HELP_COLORS[step % len(HELP_COLORS)]),
        description=f"```\n> BOOTING…\n> {msgs[min(step, 2)]}\n> {'▰' * (pct // 10)}{'▱' * (10 - pct // 10)} {pct}%\n```")


def help_embed(idx: int, p: str) -> discord.Embed:
    pages = help_pages(p)
    emoji, title, rows = pages[idx]
    name = (bot.user.name if bot.user else "Help").upper()
    total = sum(len(r) for _, _, r in pages)
    color = discord.Color(HELP_COLORS[idx % len(HELP_COLORS)])
    if idx == 0:
        e = discord.Embed(
            title=f"◤ {name} // HELP ◢", color=color,
            description=f"Prefix `{p}` · slash too · **{len(pages) - 1}** modules · **{total}** commands\n"
                        f"Tap a module below, or press **SEARCH**.\n`{p}help mute someone` also works.")
        if bot.user:
            e.set_thumbnail(url=bot.user.display_avatar.url)
    else:
        lock = "🔐 **Server owner & bot owner only**\n\n" if title in SECURE_MODULES else ""
        e = discord.Embed(title=f"{emoji} MODULE {idx:02d} // {title.upper()}",
                          description=lock + "\n".join(_help_line(p, u, d) for u, d in rows), color=color)
    e.set_footer(text=f"{_hbar(idx, len(pages))}  {idx:02d}/{len(pages) - 1:02d} · {len(rows)} COMMANDS")
    return e


HELP_STOP = {"how", "do", "i", "to", "a", "an", "the", "someone", "me", "can", "you", "my", "is", "of", "on"}


def help_search_lines(p: str, query: str) -> list:
    q = query.strip()
    if q.lower().startswith(p.lower()):
        q = q[len(p):]
    terms = [t for t in re.findall(r"\w+", q.lower()) if t not in HELP_STOP]
    scored = []
    for emoji, title, rows in help_pages(p):
        for usage, desc in rows:
            hay = f"{usage} {desc} {title}".lower()
            score = sum(1 for t in terms if t in hay or (len(t) > 3 and t[:4] in hay))
            if score:
                scored.append((score, _help_line(p, usage, desc)))
    scored.sort(key=lambda x: -x[0])
    return [line for _, line in scored[:8]]


def help_search_embed(p: str, query: str) -> discord.Embed:
    lines = help_search_lines(p, query)
    if not lines:
        return discord.Embed(title=f"◈ NO SIGNAL // “{query[:60]}”", color=SCI_AMBER,
                             description=f"Nothing matched. Try other words, or press **HOME** to browse every module.")
    return discord.Embed(title=f"◈ SCAN RESULTS // “{query[:60]}”", description="\n".join(lines), color=SCI_GREEN)


class HelpSearchModal(discord.ui.Modal, title="⟡ SCAN THE COMMAND DATABASE"):
    query = discord.ui.TextInput(label="What do you want to do?", placeholder="mute someone, lock a channel, warn…",
                                 max_length=60)

    def __init__(self, view: "HelpView"):
        super().__init__()
        self.hv = view

    async def on_submit(self, interaction: discord.Interaction):
        await interaction.response.edit_message(embed=help_search_embed(self.hv.prefix, str(self.query)), view=self.hv)


HELP_SHORT = {"Security Anti-Nuke": "Anti-Nuke", "Verification": "Verify", "Announcements": "Announce"}


class HelpView(discord.ui.View):
    """Module buttons (4 per row) + HOME / SEARCH / CLOSE. One message, edited in place, so the channel never floods."""
    def __init__(self, author_id: int, prefix: str, dash_url: Optional[str] = None):
        super().__init__(timeout=240)
        self.author_id, self.prefix, self.idx, self.message = author_id, prefix, 0, None
        self.mods = {}
        for k, (emoji, title, _rows) in enumerate(help_pages(prefix)):
            if k == 0:
                continue
            b = discord.ui.Button(label=HELP_SHORT.get(title, title)[:80], emoji=emoji,
                                  style=discord.ButtonStyle.secondary, row=(k - 1) // 4)
            b.callback = self._mk(k)
            self.mods[k] = b
            self.add_item(b)
        self.add_item(self._nav("HOME", "🏠", discord.ButtonStyle.primary, self._home))
        self.add_item(self._nav("SEARCH", "🔍", discord.ButtonStyle.success, self._search))
        self.add_item(self._nav("CLOSE", "✖️", discord.ButtonStyle.danger, self._close))
        if dash_url:
            self.add_item(discord.ui.Button(label="DASHBOARD", emoji="🛰️", url=dash_url, row=4))

    def _nav(self, label, emoji, style, cb):
        b = discord.ui.Button(label=label, emoji=emoji, style=style, row=4)
        b.callback = cb
        return b

    def _mk(self, k):
        async def cb(i: discord.Interaction):
            await self._go(i, k)
        return cb

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id != self.author_id:
            await interaction.response.send_message("That menu isn't yours. Run the help command yourself.", ephemeral=True)
            return False
        return True

    async def _go(self, interaction: discord.Interaction, idx: int):
        self.idx = idx
        for k, b in self.mods.items():
            b.style = discord.ButtonStyle.primary if k == idx else discord.ButtonStyle.secondary
        await interaction.response.edit_message(embed=help_embed(idx, self.prefix), view=self)

    async def _home(self, interaction: discord.Interaction):
        await self._go(interaction, 0)

    async def _search(self, interaction: discord.Interaction):
        await interaction.response.send_modal(HelpSearchModal(self))

    async def _close(self, interaction: discord.Interaction):
        self.stop()
        await interaction.response.defer()
        try:
            await interaction.delete_original_response()
        except discord.HTTPException:
            try:
                await interaction.message.delete()
            except discord.HTTPException:
                pass

    async def on_timeout(self):
        for item in self.children:
            if not isinstance(item, discord.ui.Button) or item.url is None:
                item.disabled = True
        if self.message:
            try:
                await self.message.edit(view=self)
            except discord.HTTPException:
                pass


@bot.hybrid_command(name="help", description="Open the Help Centre, or search (help mute someone)")
async def help_cmd(ctx, *, query: Optional[str] = None):
    p = px(ctx)
    if query:
        q = query.strip()
        if q.lower().startswith(p.lower()):
            q = q[len(p):]
        q = q.strip().lower()
        cmd = bot.get_command(q) if len(q.split()) <= 3 else None
        if cmd and not cmd.hidden and (cmd.qualified_name == q or q in cmd.aliases):
            text = (cmd.help or cmd.description or "No description.").replace("₹", p)
            e = discord.Embed(title=f"◈ COMMAND // {p}{cmd.qualified_name} {cmd.signature}".strip(), description=text,
                              color=SCI_CYAN)
            if cmd.aliases:
                e.add_field(name="Aliases", value=" ".join(f"`{p}{a}`" for a in cmd.aliases))
            return await ctx.send(embed=e)
        return await ctx.send(embed=help_search_embed(p, query))
    dash_url = None
    if ctx.guild and dashboard.BASE and dashboard.SECRET and dashboard.CLIENT_SECRET:
        dash_url = f"{dashboard.BASE}/dashboard#{ctx.guild.id}/help"
    view = HelpView(ctx.author.id, p, dash_url)
    view.message = await ctx.send(embed=help_embed(0, p), view=view)


# ---------------- /whatsnew (changelog, oldest -> newest) ----------------
# Add a new ("Title", [bullets]) at the END of this list whenever you ship an update.
CHANGELOG = [
    ("Anti-raid core", [
        "Invite spammers are timed out and their recent messages cleared.",
        "Manual moderation commands with the ₹ prefix.",
        "Every threat is posted to the log channel you pick with `setlog`.",
    ]),
    ("Spam, floods and raids", [
        "Flooding, duplicate spam and mass-mention detection.",
        "Join bursts and coordinated spam trigger an automatic lockdown of every channel @everyone can talk in.",
        "`/antiraid enable|disable|lockdown|unlock`. Anti-raid is OFF by default.",
        "`trust` / `untrust` to exempt members from auto-mod.",
    ]),
    ("Roles and storage", [
        "`role add|remove`, `moverole` and `move` to manage and reorder roles.",
        "All settings are stored in a Discord server (no database needed).",
    ]),
    ("NUKE GUARD merged in", [
        "Audit-log anti-nuke: mass channel/role deletes, bans, kicks, webhooks and bot adds.",
        "`/whitelist` with managers, plus backup and restore of the server structure.",
    ]),
    ("Moderation toolkit", [
        "Warnings with auto-mute, quarantine with an appeal channel, softban and slowmode.",
        "Per-server prefix, a searchable help menu, snipe / editsnipe and info commands.",
    ]),
    ("Blacklists and data centre", [
        "Server and global blacklists with alt detection and `blacklist scan`.",
        "`/set data centre` keeps every server's data in one private server.",
        "`automod exemptstaff` lets you decide whether mods are exempt from auto-mod.",
    ]),
    ("Web dashboard", [
        "Sign in with Discord at `/dashboard` on the bot's web address.",
        "Toggle anti-raid, lock or unlock the server, watch the live threat feed.",
        "Edit the log channel, prefix, staff exemption and trusted members.",
        "`dashboard` posts the link, opened on the server you ran it in.",
    ]),
    ("Role-grab protection and scan", [
        "Dangerous roles given by non-whitelisted users are taken back instantly.",
        "The person who handed them out loses their dangerous roles (no ban).",
        "Faster anti-nuke response: roles are stripped and bans sent at the same time.",
        "`/antinuke scan` or `scan` audits dangerous permissions, roles and bots.",
        "The dashboard gets a Nuke Guard card: toggle, permission scan and recent incidents.",
    ]),
    ("What's new", [
        "`/whatsnew` shows every update from the first to the newest.",
    ]),
    ("Quarantine setup", [
        "`/quarantine setup` lets staff choose the quarantine role and the appeal channel.",
        "The role is denied viewing and messaging in every channel except the appeal channel.",
        "Quarantining is now much faster: the lockdown of channels is done once, up front.",
    ]),
    ("Per-server limits and history", [
        "`automod set <limit> <value>` and `automod reset` change detection limits for one server only.",
        "`history [count]` shows recent threats; the log is now saved across restarts.",
        "The dashboard can edit limits and warn, mute, quarantine or release members.",
    ]),
    ("Verification game", [
        "`verify setup #channel @role` posts a Verify button; members pass a random mini-game to get the role.",
        "Games: odd emoji out, quick maths, tap emojis in order. Time, attempts and lockout are tunable with `automod set`.",
        "New joins get an `Unverified` role; `verify lock` hides every channel except the verify channel from it.",
        "Passing removes Unverified and gives the Verified role plus an optional Member role.",
        "The dashboard has a Verification page to switch it on, pick the roles and channel, and lock or unlock.",
    ]),
    ("Verify sync", [
        "`/verify sync` scans the server: removes Unverified from members who already have the Verified role and gives it to everyone without it.",
        "Shows a preview with counts and asks for confirmation before changing anything.",
        "Skips bots, the owner and members above my top role. The dashboard has a matching button.",
    ]),
    ("Spam safe havens", [
        "`automod safe add|remove #channel` makes a channel or whole category a spam safe haven (bot commands, gambling).",
        "Flood, duplicate and mention-burst checks are skipped there. Invite links and mass mentions are still blocked.",
        "The dashboard's Channel Protection page has an auto-mod switch for every channel and category, plus a filter.",
    ]),
    ("Sci-fi makeover", [
        "The dashboard has a new futuristic HUD look: animated grid, neon glow, glass panels.",
        "Command replies are now sci-fi embeds, colour-coded for success, error and warning.",
        "The help centre is a Command Matrix with numbered modules and a new Auto-Mod module.",
    ]),
    ("Delegated dashboard access", [
        "The dashboard now opens only for the server owner and the bot owner. Everyone else needs delegation.",
        "Delegate per section, as View only or Manage: Anti-Raid, Anti-Nuke, Quarantine, Verification, Members, Settings.",
        "`dashaccess grant @user antiraid:view quarantine:manage` or the Dashboard Access page (owners only).",
        "Access is re-checked on every request, so revoking is instant, and every change is logged.",
    ]),
    ("Owner-only security", [
        "Anti-raid, anti-nuke and auto-mod commands (including `trust`, `setlog` and `history`) are for the server owner and bot owner only.",
        "Server admins keep the utility and moderation commands. Whitelist managers appointed by an owner still work.",
    ]),
    ("Moderator review", [
        "Spam, flooding, mass mentions and invite spam no longer mute automatically. The bot posts a threat issue, pings your moderators and shows buttons: Mute, Clear msgs, Warn, Ban, Dismiss.",
        "Real raids (3+ people flagged within 60s, or a lockdown already on) still lock down and auto-mute the raiders.",
        "Reaching the warning limit now asks moderators to review instead of muting. `modping add @role` picks who gets pinged.",
    ]),
    ("Game Arcade", [
        "20 new games: tictactoe, connect4, quickdraw, rps, blackjack, lightsout, mines, memory, simon, trivia, wyr, slots, flip, eightball, guess, hangman, wordle, scramble, mathrace, typerace.",
        "`games` lists them all. 2-player games use an invite with Accept/Decline.",
    ]),
    ("Blackout Duel + owner fixes", [
        "New game: `blackout @user` (alias `bo`), a two-player duel on a hidden 4x4 grid of bombs, charges, thieves, shields and scanners.",
        "The bot owner and server owner can now receive any role without Nuke Guard reverting it.",
        "The bot owner passes every command permission check and the role hierarchy checks.",
    ]),
    ("Announcements", [
        "New `announce` control panel: pick Update, Alert, Event or Maintenance, set the ping, write it in a form, preview, then Transmit.",
        "Broadcasts use the sci-fi style with an auto-numbered ID. `announce launch` posts the Nuke Guard 007 launch with 5/25 invite reward buttons.",
        "New Announcements page in the dashboard with a live preview, channel and ping role settings and send history. It can be delegated like any other section.",
    ]),
    ("Invite Tracking", [
        "The bot now tracks which invite each member used: `invites [@user]`, `invitetop`, `inviter @user`. Real invites = joins minus leavers minus fake (accounts under 7 days old).",
        "Rejoining never double counts. Staff can fix numbers with `invitebonus @user <n>` and switch tracking with `invitetrack on|off`. Needs the Manage Server permission.",
        "Reaching 5 or 25 invites posts a Reward Unlocked message automatically. The My Invites button now uses these counts. New Invites page in the dashboard.",
    ]),
    ("Message Tracker", [
        "Every channel is counted separately, per member, per day: `messages [daily|weekly|monthly|all] [#channel] [@user]` (aliases `msgs`, `msgcount`).",
        "Filters work in any order and combine: a channel, a member, or both. Counts are saved with your server data. `msgtrack on|off` switches it.",
    ]),
]


def whatsnew_embed(i: int) -> discord.Embed:
    title, items = CHANGELOG[i]
    last = i == len(CHANGELOG) - 1
    e = discord.Embed(title=f"◈ UPDATE LOG {i + 1:02d}/{len(CHANGELOG):02d} // {title.upper()}",
                      description="\n".join(f"▸ {x}" for x in items),
                      color=discord.Color.gold() if last else SCI_CYAN)
    e.set_footer(text="LATEST BUILD" if last else "ARCHIVE · oldest to newest · use Next or Latest")
    return e


class WhatsNewView(discord.ui.View):
    def __init__(self, author_id: int):
        super().__init__(timeout=180)
        self.author_id, self.idx, self.message = author_id, 0, None

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id != self.author_id:
            await interaction.response.send_message("That menu isn't yours — run the command yourself.", ephemeral=True)
            return False
        return True

    async def _go(self, interaction: discord.Interaction, idx: int):
        self.idx = max(0, min(idx, len(CHANGELOG) - 1))
        await interaction.response.edit_message(embed=whatsnew_embed(self.idx), view=self)

    @discord.ui.button(label="PREV", emoji="◀️", style=discord.ButtonStyle.secondary)
    async def prev_btn(self, interaction: discord.Interaction, button: discord.ui.Button):
        await self._go(interaction, self.idx - 1)

    @discord.ui.button(label="NEXT", emoji="▶️", style=discord.ButtonStyle.secondary)
    async def next_btn(self, interaction: discord.Interaction, button: discord.ui.Button):
        await self._go(interaction, self.idx + 1)

    @discord.ui.button(label="LATEST", emoji="⏭️", style=discord.ButtonStyle.primary)
    async def latest_btn(self, interaction: discord.Interaction, button: discord.ui.Button):
        await self._go(interaction, len(CHANGELOG) - 1)

    async def on_timeout(self):
        for item in self.children:
            item.disabled = True
        if self.message:
            try:
                await self.message.edit(view=self)
            except discord.HTTPException:
                pass


@bot.hybrid_command(name="whatsnew", aliases=["changelog", "updates"], description="Every update, from the first to the newest")
async def whatsnew(ctx):
    """Browse every update, oldest to newest.  ₹whatsnew"""
    view = WhatsNewView(ctx.author.id)
    view.message = await ctx.send(embed=whatsnew_embed(0), view=view)


@bot.hybrid_command(name="dashboard", aliases=["panel"], description="Get the link to the web dashboard")
@commands.guild_only()
async def dashboard_cmd(ctx):
    """Link to the web dashboard (server owner, bot owner or delegates).  ₹dashboard"""
    if not dash_any(ctx.guild, ctx.author.id):
        return await ctx.send("❌ Dashboard access is delegated. Ask the **server owner** to run "
                              f"`{px(ctx)}dashaccess grant @you <section>`.", ephemeral=True)
    if not (dashboard.BASE and dashboard.SECRET and dashboard.CLIENT_SECRET):
        return await ctx.send("❌ The dashboard isn't set up yet. Add `DASHBOARD_URL`, `DASHBOARD_SECRET` and "
                              "`DISCORD_CLIENT_SECRET` to the host's environment variables.", ephemeral=True)
    url = f"{dashboard.BASE}/dashboard#{ctx.guild.id}"
    view = discord.ui.View()
    view.add_item(discord.ui.Button(label="Open dashboard", url=url, emoji="🖥️"))
    await ctx.send(f"🖥️ **Dashboard:** {url}\nSign in with Discord. You'll only see the sections that were delegated to you.",
                   view=view, ephemeral=True)


def _dash_fmt(scopes: dict) -> str:
    return ", ".join(f"{DASH_SCOPES[k]} ({v})" for k, v in scopes.items() if k in DASH_SCOPES) or "nothing"


@bot.group(name="dashaccess", invoke_without_command=True,
           help="Delegate dashboard sections (server/bot owner only).  ₹dashaccess grant @user antiraid:view quarantine:manage")
@commands.guild_only()
async def dashaccess_cmd(ctx):
    if not dash_root(ctx.guild, ctx.author.id):
        return await ctx.send("❌ Only the **server owner** or the **bot owner** can manage dashboard access.")
    store = gcfg(ctx.guild.id)["dash_access"]
    lines = [f"<@{u}> — {_dash_fmt(sc)}" for u, sc in store.items()] or ["No one is delegated yet."]
    await ctx.send("🔑 **Dashboard access**\n" + "\n".join(lines) +
                   f"\n\nSections: `{'`, `'.join(DASH_SCOPES)}` · levels: `view` (read only) or `manage`.\n"
                   f"`{px(ctx)}dashaccess grant @user antiraid:view quarantine:manage` · `{px(ctx)}dashaccess revoke @user`",
                   allowed_mentions=discord.AllowedMentions.none())


@dashaccess_cmd.command(name="grant", help="Give someone dashboard sections.  ₹dashaccess grant @user antiraid:view antinuke:manage")
@commands.guild_only()
async def dashaccess_grant(ctx, member: discord.Member, *scopes: str):
    if not dash_root(ctx.guild, ctx.author.id):
        return await ctx.send("❌ Only the **server owner** or the **bot owner** can manage dashboard access.")
    if member.bot:
        return await ctx.send("❌ Bots can't have dashboard access.")
    if dash_root(ctx.guild, member.id):
        return await ctx.send("❌ They already have full access.")
    new = {}
    for tok in scopes:
        name, _, lvl = tok.lower().partition(":")
        lvl = lvl or "view"
        if lvl not in DASH_RANK or (name != "all" and name not in DASH_SCOPES):
            return await ctx.send(f"❌ `{tok[:40]}` isn't valid. Use `section:view` or `section:manage` with: "
                                  f"`{'`, `'.join(DASH_SCOPES)}`, `all`.")
        for k in (DASH_SCOPES if name == "all" else [name]):
            new[k] = lvl
    if not new:
        return await ctx.send(f"❌ Name at least one section, e.g. `{px(ctx)}dashaccess grant {member.mention} antiraid:view`.")
    store = gcfg(ctx.guild.id)["dash_access"]
    if str(member.id) not in store and len(store) >= DASH_MAX_DELEGATES:
        return await ctx.send(f"❌ Limit of {DASH_MAX_DELEGATES} delegates reached.")
    store.setdefault(str(member.id), {}).update(new)
    save_config()
    await ctx.send(f"✅ {member.mention} can now use the dashboard: {_dash_fmt(store[str(member.id)])}.",
                   allowed_mentions=discord.AllowedMentions.none())
    await threat(ctx.guild, "🔑 Dashboard access granted", f"{member.mention} by {ctx.author.mention}: {_dash_fmt(new)}.",
                 color=discord.Color.orange(), user=member)


@dashaccess_cmd.command(name="revoke", help="Remove all of someone's dashboard access.  ₹dashaccess revoke @user")
@commands.guild_only()
async def dashaccess_revoke(ctx, member: discord.Member):
    if not dash_root(ctx.guild, ctx.author.id):
        return await ctx.send("❌ Only the **server owner** or the **bot owner** can manage dashboard access.")
    if gcfg(ctx.guild.id)["dash_access"].pop(str(member.id), None) is None:
        return await ctx.send("They don't have delegated access.")
    save_config()
    await ctx.send(f"✅ {member.mention} no longer has dashboard access.", allowed_mentions=discord.AllowedMentions.none())
    await threat(ctx.guild, "🔑 Dashboard access revoked", f"{member.mention} by {ctx.author.mention}.",
                 color=discord.Color.orange(), user=member)


# ---------------- snipe (deleted / edited messages, memory only) ----------------
sniped = defaultdict(lambda: deque(maxlen=SNIPE_MAX))       # channel_id -> deque[dict]
edit_sniped = defaultdict(lambda: deque(maxlen=SNIPE_MAX))  # channel_id -> deque[dict]


def _fresh(dq: deque) -> list:
    cutoff = time.time() - SNIPE_TTL
    while dq and dq[0]["ts"] < cutoff:
        dq.popleft()
    return list(reversed(dq))  # newest first


@bot.event
async def on_message_delete(message: discord.Message):
    if message.id in bot_deleted:
        bot_deleted.discard(message.id)
        return
    if message.author.bot or not message.guild:
        return
    if not message.content and not message.attachments:
        return
    sniped[message.channel.id].append({
        "ts": time.time(), "author": str(message.author), "author_id": message.author.id,
        "avatar": message.author.display_avatar.url, "content": message.content,
        "files": [a.url for a in message.attachments],
    })


@bot.event
async def on_message_edit(before: discord.Message, after: discord.Message):
    if before.author.bot or not before.guild or before.content == after.content:
        return
    edit_sniped[before.channel.id].append({
        "ts": time.time(), "author": str(before.author), "author_id": before.author.id,
        "avatar": before.author.display_avatar.url, "content": before.content,
        "after": after.content, "link": after.jump_url, "files": [],
    })


def _snipe_embed(item: dict, pos: int, total: int, label: str) -> discord.Embed:
    e = discord.Embed(description=(item["content"] or "*no text*")[:4000], color=discord.Color.dark_grey(),
                      timestamp=datetime.fromtimestamp(item["ts"], timezone.utc))
    e.set_author(name=item["author"], icon_url=item["avatar"])
    if item.get("after") is not None:
        e.add_field(name="Edited to", value=(item["after"] or "*empty*")[:1000], inline=False)
    if item["files"]:
        e.add_field(name="Attachments", value="\n".join(item["files"])[:1000], inline=False)
    e.set_footer(text=f"{label} {pos}/{total}")
    return e


@bot.hybrid_command(name="snipe", aliases=["s"], description="Show recently deleted messages (last 2 hours)")
@commands.guild_only()
@owner_perms(manage_messages=True)
async def snipe(ctx, which: str = "1"):
    """Snipe deleted messages from the last 2 hours in this channel.  ₹s  ·  ₹s 3  ·  ₹s all"""
    items = _fresh(sniped[ctx.channel.id])
    if not items:
        return await ctx.send("Nothing deleted here in the last 2 hours.")
    none = discord.AllowedMentions.none()
    if which.lower() in ("all", "list", "l"):
        lines = [f"`{i}.` <t:{int(it['ts'])}:R> **{discord.utils.escape_markdown(it['author'])}** — "
                 f"{discord.utils.escape_markdown((it['content'] or '*attachment*')[:90])}"
                 for i, it in enumerate(items[:10], 1)]
        return await ctx.send(embed=discord.Embed(
            title=f"🕵️ Deleted in the last 2h ({len(items)})", description="\n".join(lines),
            color=discord.Color.dark_grey()), allowed_mentions=none)
    if not which.isdigit() or not 1 <= int(which) <= len(items):
        return await ctx.send(f"❌ Pick a number from 1 to {len(items)}, or use `{px(ctx)}s all`.")
    n = int(which)
    await ctx.send(embed=_snipe_embed(items[n - 1], n, len(items), "Deleted"), allowed_mentions=none)


@bot.hybrid_command(name="editsnipe", aliases=["es"], description="Show recently edited messages (last 2 hours)")
@commands.guild_only()
@owner_perms(manage_messages=True)
async def editsnipe(ctx, n: int = 1):
    """Show the original text of recently edited messages.  ₹es  ·  ₹es 2"""
    items = _fresh(edit_sniped[ctx.channel.id])
    if not items:
        return await ctx.send("Nothing edited here in the last 2 hours.")
    if not 1 <= n <= len(items):
        return await ctx.send(f"❌ Pick a number from 1 to {len(items)}.")
    await ctx.send(embed=_snipe_embed(items[n - 1], n, len(items), "Edited"),
                   allowed_mentions=discord.AllowedMentions.none())


@bot.hybrid_command(name="clearsnipe", aliases=["cs"], description="Clear this channel's snipe cache")
@commands.guild_only()
@owner_perms(manage_messages=True)
async def clearsnipe(ctx):
    """Clear the snipe cache of this channel.  ₹cs"""
    sniped.pop(ctx.channel.id, None)
    edit_sniped.pop(ctx.channel.id, None)
    await ctx.send("🧹 Snipe cache cleared for this channel.")


# ---------------- utility ----------------
@bot.hybrid_command(name="ping", description="Bot latency")
async def ping(ctx):
    """Bot latency.  ₹ping"""
    await ctx.send(f"🏓 {round(bot.latency * 1000)} ms")


@bot.hybrid_command(name="botinfo", aliases=["stats"], description="Bot stats")
async def botinfo(ctx):
    """Bot stats.  ₹botinfo"""
    up = fmt_duration(int(time.time() - START_TIME))
    e = discord.Embed(title=str(bot.user), color=SCI_CYAN)
    e.set_thumbnail(url=bot.user.display_avatar.url)
    e.add_field(name="Servers", value=len(bot.guilds))
    e.add_field(name="Users", value=sum(g.member_count or 0 for g in bot.guilds))
    e.add_field(name="Uptime", value=up)
    e.add_field(name="Latency", value=f"{round(bot.latency * 1000)} ms")
    e.add_field(name="Prefix", value=f"`{px(ctx)}`")
    e.add_field(name="Runtime", value=f"Python {platform.python_version()} · discord.py {discord.__version__}")
    await ctx.send(embed=e)


@bot.hybrid_command(name="avatar", aliases=["av"], description="Show a member's avatar")
@commands.guild_only()
async def avatar(ctx, member: Optional[discord.Member] = None):
    """Show an avatar.  ₹avatar [@user]"""
    member = member or ctx.author
    e = discord.Embed(title=f"{member}", color=member.color)
    e.set_image(url=member.display_avatar.url)
    await ctx.send(embed=e)


@bot.hybrid_command(name="membercount", aliases=["mc"], description="Member count")
@commands.guild_only()
async def membercount(ctx):
    """Member count.  ₹membercount"""
    await ctx.send(f"👥 **{ctx.guild.member_count}** members in {ctx.guild.name}.")


@bot.hybrid_command(name="roleinfo", description="Info about a role")
@commands.guild_only()
async def roleinfo(ctx, role: discord.Role):
    """Role info.  ₹roleinfo @role"""
    e = discord.Embed(title=role.name, color=role.color)
    e.add_field(name="ID", value=role.id)
    e.add_field(name="Members", value=len(role.members))
    e.add_field(name="Position", value=role.position)
    e.add_field(name="Color", value=str(role.color))
    e.add_field(name="Hoisted", value="Yes" if role.hoist else "No")
    e.add_field(name="Mentionable", value="Yes" if role.mentionable else "No")
    e.add_field(name="Created", value=discord.utils.format_dt(role.created_at, "R"))
    await ctx.send(embed=e)


@bot.hybrid_command(name="channelinfo", description="Info about a channel")
@commands.guild_only()
async def channelinfo(ctx, channel: Optional[discord.TextChannel] = None):
    """Channel info.  ₹channelinfo [#channel]"""
    ch = channel or ctx.channel
    e = discord.Embed(title=f"#{ch.name}", description=ch.topic or "", color=SCI_CYAN)
    e.add_field(name="ID", value=ch.id)
    e.add_field(name="Category", value=ch.category.name if ch.category else "None")
    e.add_field(name="Slowmode", value="off" if not ch.slowmode_delay else fmt_duration(ch.slowmode_delay))
    e.add_field(name="NSFW", value="Yes" if ch.nsfw else "No")
    e.add_field(name="Created", value=discord.utils.format_dt(ch.created_at, "R"))
    await ctx.send(embed=e)


@bot.command(help="Change or reset a nickname.  ₹nick @user [new name]")
@commands.guild_only()
@owner_perms(manage_nicknames=True)
async def nick(ctx, member: discord.Member, *, nickname: str = ""):
    if member != ctx.author and (err := can_act(ctx, member)):
        return await ctx.send(f"❌ {err}")
    await member.edit(nick=nickname[:32] or None, reason=f"By {ctx.author}")
    await ctx.send(f"✅ Nickname {'reset' if not nickname else 'changed'} for {member.mention}.",
                   allowed_mentions=discord.AllowedMentions.none())


# ---------------- verification game ----------------
# A "Verify" button in a channel starts a short private game (random each time). Passing gives the Verified role.
# Wrong answers / running out of time count as attempts; too many = a lockout. Limits are tunable per server.
VERIFY_ODD_PAIRS = [("🍎", "🍅"), ("🐶", "🐺"), ("🌕", "🌝"), ("🚗", "🚕"), ("⭐", "🌟"), ("🐱", "🐯"), ("🍋", "🍌"), ("🔵", "🟣")]
VERIFY_ORDER_POOL = ["🍕", "🚀", "🐱", "🎸", "🌵", "⚽", "🍩", "🔥", "🎲", "🌈", "🐙", "⏰"]
verify_fails: dict = {}  # (guild_id, user_id) -> {"n": wrong answers so far, "until": lockout end timestamp}


async def verify_post_panel(channel: discord.TextChannel):
    e = discord.Embed(title="✅ Verify you're human",
                      description="Press **Verify** and finish a quick game to unlock the server.\n"
                                  "You get a few tries, so take your time.",
                      color=discord.Color.green())
    return await channel.send(embed=e, view=VerifyPanel())


async def verify_ensure_unverified(guild: discord.Guild) -> discord.Role:
    """The role new joins get until they pass verification (created on first use)."""
    v = gcfg(guild.id)["verify"]
    role = guild.get_role(v["unverified_role"]) if v.get("unverified_role") else None
    if role:
        return role
    role = await guild.create_role(name=UNVERIFIED_ROLE_NAME, permissions=discord.Permissions.none(),
                                   color=discord.Color.dark_grey(), reason="Verification setup")
    v["unverified_role"] = role.id
    save_config()
    return role


async def _verify_overwrite(channel, role: discord.Role, verify_channel_id) -> bool:
    if verify_channel_id and channel.id == verify_channel_id:  # the only place Unverified can see: read-only
        ow = discord.PermissionOverwrite(view_channel=True, read_message_history=True, send_messages=False,
                                         add_reactions=False, send_messages_in_threads=False,
                                         create_public_threads=False, create_private_threads=False)
    else:
        ow = discord.PermissionOverwrite(view_channel=False)
    try:
        await channel.set_permissions(role, overwrite=ow, reason="Verification lock")
        return True
    except discord.HTTPException:
        return False


async def verify_lock(guild: discord.Guild):
    """Hide every channel except the verify channel from the Unverified role. Returns (done, failed)."""
    role = await verify_ensure_unverified(guild)
    v = gcfg(guild.id)["verify"]
    sem = asyncio.Semaphore(15)

    async def one(ch):
        async with sem:
            return await _verify_overwrite(ch, role, v["channel"])

    res = await asyncio.gather(*(one(c) for c in guild.channels))
    v["locked"] = True
    save_config()
    return res.count(True), res.count(False)


async def verify_unlock(guild: discord.Guild):
    """Remove the Unverified role's channel overwrites again. Returns (done, failed)."""
    v = gcfg(guild.id)["verify"]
    role = guild.get_role(v["unverified_role"]) if v.get("unverified_role") else None
    v["locked"] = False
    save_config()
    if not role:
        return 0, 0
    sem = asyncio.Semaphore(15)

    async def one(ch):
        async with sem:
            try:
                await ch.set_permissions(role, overwrite=None, reason="Verification unlock")
                return True
            except discord.HTTPException:
                return False

    res = await asyncio.gather(*(one(c) for c in guild.channels))
    return res.count(True), res.count(False)


verify_sync_running: set = set()  # guild ids with a sync in progress


async def verify_sync(guild: discord.Guild, apply: bool = False, progress=None) -> dict:
    """Fix Unverified roles for everyone already in the server.
    - has the Verified role  -> the Unverified role is removed
    - lacks the Verified role -> the Unverified role is given
    Bots, the owner and members above my top role are skipped. With apply=False nothing is changed (preview)."""
    v = gcfg(guild.id)["verify"]
    vr = guild.get_role(v["role"]) if v.get("role") else None
    if not vr:
        return {"error": "Set the Verified role first (`verify setup`)."}
    ur = await verify_ensure_unverified(guild)
    if ur >= guild.me.top_role:
        return {"error": f"Move my top role above **{ur.name}** first."}
    if not guild.chunked:
        await guild.chunk()
    res = {"remove": [], "add": [], "skipped": 0, "ok": 0, "failed": 0, "role": ur}
    for m in guild.members:
        if m.bot:
            continue
        has_v, has_u = vr in m.roles, ur in m.roles
        if has_v and has_u:
            todo = "remove"
        elif not has_v and not has_u:
            todo = "add"
        else:
            continue
        if m.id == guild.owner_id or m.top_role >= guild.me.top_role:
            res["skipped"] += 1
            continue
        res[todo].append(m)
    if not apply:
        return res
    total = len(res["remove"]) + len(res["add"])
    done = 0
    for todo in ("remove", "add"):
        for m in res[todo]:
            try:
                if todo == "remove":
                    await m.remove_roles(ur, reason="Verify sync: already verified")
                else:
                    await m.add_roles(ur, reason="Verify sync: not verified")
                res["ok"] += 1
            except discord.HTTPException:
                res["failed"] += 1
            done += 1
            if progress and done % 25 == 0:
                await progress(done, total)
    return res


class VerifySyncConfirm(discord.ui.View):
    def __init__(self, ctx, n_remove: int, n_add: int):
        super().__init__(timeout=90)
        self.ctx, self.n_remove, self.n_add = ctx, n_remove, n_add

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id != self.ctx.author.id:
            await interaction.response.send_message("That prompt isn't yours.", ephemeral=True)
            return False
        return True

    @discord.ui.button(label="Run sync", emoji="🔄", style=discord.ButtonStyle.danger)
    async def go(self, interaction: discord.Interaction, button: discord.ui.Button):
        self.stop()
        guild = self.ctx.guild
        if guild.id in verify_sync_running:
            return await interaction.response.edit_message(content=None, embed=sf("⏳ A sync is already running."), view=None)
        verify_sync_running.add(guild.id)
        await interaction.response.edit_message(content=None, embed=sf("🔄 Syncing roles…"), view=None)

        async def progress(d, t):
            try:
                await interaction.edit_original_response(content=None, embed=sf(f"🔄 Syncing roles… {d}/{t}"))
            except discord.HTTPException:
                pass
        try:
            r = await verify_sync(guild, apply=True, progress=progress)
        finally:
            verify_sync_running.discard(guild.id)
        if r.get("error"):
            return await interaction.edit_original_response(content=None, embed=sf(f"❌ {r['error']}"))
        txt = (f"✅ **Sync done.** Removed Unverified from **{len(r['remove'])}** verified member(s), "
               f"gave it to **{len(r['add'])}** unverified member(s). ({r['ok']} ok)")
        if r["failed"]:
            txt += f"\n⚠️ {r['failed']} failed (check my role position / Manage Roles)."
        await interaction.edit_original_response(content=None, embed=sf(txt))
        await threat(guild, "🔄 Verify sync", f"By {self.ctx.author.mention}. -{len(r['remove'])} / +{len(r['add'])} Unverified.",
                     color=discord.Color.orange())

    @discord.ui.button(label="Cancel", style=discord.ButtonStyle.secondary)
    async def no(self, interaction: discord.Interaction, button: discord.ui.Button):
        self.stop()
        await interaction.response.edit_message(content=None, embed=sf("Cancelled. Nothing was changed."), view=None)


async def verify_pass(member: discord.Member, kind: str) -> str:
    gid = member.guild.id
    verify_fails.pop((gid, member.id), None)
    v = gcfg(gid)["verify"]
    role = member.guild.get_role(v["role"]) if v["role"] else None
    if not role:
        return "❌ Verification isn't set up properly. Please tell a moderator."
    grant = [role]
    mr = member.guild.get_role(v["member_role"]) if v.get("member_role") else None
    if mr:
        grant.append(mr)
    try:
        await member.add_roles(*grant, reason="Passed verification")
        ur = member.guild.get_role(v["unverified_role"]) if v.get("unverified_role") else None
        if ur and ur in member.roles:
            await member.remove_roles(ur, reason="Passed verification")
    except discord.HTTPException:
        await threat(member.guild, "⚠️ Verification role failed",
                     f"{member.mention} passed but I couldn't update their roles (check my role position).",
                     color=discord.Color.orange(), user=member)
        return "⚠️ You passed, but I couldn't update your roles. Staff have been told."
    await threat(member.guild, "✅ Verified", f"{member.mention} passed the **{kind}** game.",
                 color=discord.Color.green(), user=member)
    return "✅ You're verified. Welcome!"


async def verify_fail(member: discord.Member, kind: str, timed_out: bool = False) -> str:
    gid = member.guild.id
    st = verify_fails.setdefault((gid, member.id), {"n": 0, "until": 0})
    st["n"] += 1
    left = lim(gid, "VERIFY_ATTEMPTS") - st["n"]
    why = "⏰ Time's up." if timed_out else "❌ Wrong."
    if left <= 0:
        mins = lim(gid, "VERIFY_COOLDOWN_MIN")
        st["n"], st["until"] = 0, time.time() + mins * 60
        await threat(member.guild, "🚫 Failed verification",
                     f"{member.mention} used all {lim(gid, 'VERIFY_ATTEMPTS')} attempts (**{kind}**). "
                     f"Locked out for {mins} min.", color=discord.Color.orange(), user=member)
        return f"{why} No attempts left. Try again in {mins} minute(s)."
    return f"{why} {left} attempt(s) left. Press **Verify** to try again."


class GameButton(discord.ui.Button):
    def __init__(self, value, label=None, emoji=None, row=0):
        super().__init__(style=discord.ButtonStyle.secondary, label=label, emoji=emoji, row=row)
        self.value = value

    async def callback(self, interaction: discord.Interaction):
        await self.view.on_pick(interaction, self)


class VerifyGame(discord.ui.View):
    def __init__(self, member: discord.Member, interaction: discord.Interaction):
        super().__init__(timeout=lim(member.guild.id, "VERIFY_SECONDS"))
        self.member, self.interaction, self.done = member, interaction, False
        self.kind = random.choice(["odd", "math", "order"])
        if self.kind == "odd":
            major, odd = random.sample(random.choice(VERIFY_ODD_PAIRS), 2)
            cells = [major] * 8 + [odd]
            random.shuffle(cells)
            self.answer = odd
            self.prompt = "🧩 **Odd one out:** tap the emoji that's different."
            for i, c in enumerate(cells):
                self.add_item(GameButton(c, emoji=c, row=i // 3))
        elif self.kind == "math":
            a, b = random.randint(4, 15), random.randint(2, 9)
            op = random.choice(["+", "-", "×"])
            self.answer = a + b if op == "+" else a - b if op == "-" else a * b
            self.prompt = f"🧮 **Quick maths:** what is **{a} {op} {b}**?"
            opts = {self.answer}
            while len(opts) < 4:
                opts.add(self.answer + random.choice([-1, 1]) * random.randint(1, 6))
            opts = list(opts)
            random.shuffle(opts)
            for o in opts:
                self.add_item(GameButton(o, label=str(o), row=0))
        else:
            self.seq = random.sample(VERIFY_ORDER_POOL, 3)
            self.step = 0
            rest = random.sample([e for e in VERIFY_ORDER_POOL if e not in self.seq], 3)
            cells = self.seq + rest
            random.shuffle(cells)
            self.prompt = f"👆 **Tap these in order:** {'  →  '.join(self.seq)}"
            for i, c in enumerate(cells):
                self.add_item(GameButton(c, emoji=c, row=i // 3))
        gid = member.guild.id
        left = lim(gid, "VERIFY_ATTEMPTS") - verify_fails.get((gid, member.id), {}).get("n", 0)
        self.prompt += f"\n⏱️ {lim(gid, 'VERIFY_SECONDS')}s · attempts left: {left}"

    async def on_pick(self, interaction: discord.Interaction, button: GameButton):
        if self.done:
            return
        if self.kind == "order":
            if button.value == self.seq[self.step]:
                self.step += 1
                button.disabled, button.style = True, discord.ButtonStyle.success
                if self.step < len(self.seq):
                    return await interaction.response.edit_message(view=self)
                return await self.finish(interaction, True)
            return await self.finish(interaction, False)
        await self.finish(interaction, button.value == self.answer)

    async def finish(self, interaction: discord.Interaction, ok: bool):
        self.done = True
        self.stop()
        msg = await (verify_pass(self.member, self.kind) if ok else verify_fail(self.member, self.kind))
        await interaction.response.edit_message(content=msg, view=None)

    async def on_timeout(self):
        if self.done:
            return
        self.done = True
        msg = await verify_fail(self.member, self.kind, timed_out=True)
        try:
            await self.interaction.edit_original_response(content=msg, view=None)
        except discord.HTTPException:
            pass


class VerifyPanel(discord.ui.View):
    def __init__(self):
        super().__init__(timeout=None)

    @discord.ui.button(label="Verify", emoji="✅", style=discord.ButtonStyle.success, custom_id="verify:start")
    async def start(self, interaction: discord.Interaction, button: discord.ui.Button):
        guild, member = interaction.guild, interaction.user
        v = gcfg(guild.id)["verify"]
        role = guild.get_role(v["role"]) if v["role"] else None
        if not v["enabled"] or not role:
            return await interaction.response.send_message("Verification is switched off right now.", ephemeral=True)
        if role in member.roles:
            return await interaction.response.send_message("✅ You're already verified.", ephemeral=True)
        st = verify_fails.get((guild.id, member.id))
        if st and st["until"] > time.time():
            mins = math.ceil((st["until"] - time.time()) / 60)
            return await interaction.response.send_message(f"⏳ Too many wrong answers. Try again in {mins} minute(s).",
                                                           ephemeral=True)
        game = VerifyGame(member, interaction)
        await interaction.response.send_message(game.prompt, view=game, ephemeral=True)


class VerifyLockConfirm(discord.ui.View):
    def __init__(self, ctx):
        super().__init__(timeout=60)
        self.ctx = ctx

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id != self.ctx.author.id:
            await interaction.response.send_message("That prompt isn't yours.", ephemeral=True)
            return False
        return True

    @discord.ui.button(label="Lock now", emoji="🔒", style=discord.ButtonStyle.danger)
    async def go(self, interaction: discord.Interaction, button: discord.ui.Button):
        self.stop()
        await interaction.response.edit_message(content=None, embed=sf("🔒 Locking channels…"), view=None)
        ok, failed = await verify_lock(self.ctx.guild)
        txt = f"✅ **Locked.** Unverified members now only see the verify channel ({ok} channel(s) updated)."
        if failed:
            txt += f"\n⚠️ {failed} channel(s) failed. I need **Manage Channels** / **Manage Permissions** there."
        await interaction.edit_original_response(content=None, embed=sf(txt))
        await threat(self.ctx.guild, "🔒 Verification lock", f"By {self.ctx.author.mention}. {ok} channel(s) updated.",
                     color=discord.Color.orange())

    @discord.ui.button(label="Cancel", style=discord.ButtonStyle.secondary)
    async def no(self, interaction: discord.Interaction, button: discord.ui.Button):
        self.stop()
        await interaction.response.edit_message(content=None, embed=sf("Cancelled. Nothing was changed."), view=None)


@bot.hybrid_group(name="verify", fallback="status", description="Verification game for new members")
@commands.guild_only()
@owner_perms(manage_guild=True)
async def verify_cmd(ctx):
    v = gcfg(ctx.guild.id)["verify"]
    get = lambda i: ctx.guild.get_role(i) if i else None
    role, mrole, urole = get(v["role"]), get(v["member_role"]), get(v["unverified_role"])
    ch = ctx.guild.get_channel(v["channel"]) if v["channel"] else None
    m = lambda x: x.mention if x else "not set"
    await ctx.send(f"**Verification:** {'🟢 ON' if v['enabled'] else '🔴 OFF'}\n"
                   f"**Verified role:** {m(role)}\n**Member role:** {m(mrole)}\n**Unverified role:** {m(urole)}\n"
                   f"**Channel:** {m(ch)}\n**Channel lock:** {'🔒 locked' if v['locked'] else '🔓 not locked'}\n"
                   f"Set up with `{px(ctx)}verify setup #channel @verified [@member]`, then `{px(ctx)}verify lock`.",
                   allowed_mentions=discord.AllowedMentions.none())


@verify_cmd.command(name="setup", description="Post the Verify button and choose the roles members get")
@app_commands.describe(channel="Where the Verify button is posted", role="Verified role, given when someone passes",
                       member_role="Optional Member role, also given when someone passes")
@commands.guild_only()
@owner_perms(manage_guild=True)
async def verify_setup(ctx, channel: discord.TextChannel, role: discord.Role, member_role: Optional[discord.Role] = None):
    me = ctx.guild.me
    for r in (role, member_role):
        if r and (r.is_default() or r.managed or r >= me.top_role):
            return await ctx.send(f"❌ {r.name}: pick a normal role that sits **below my top role**.")
        if r and r.permissions.administrator:
            return await ctx.send(f"❌ {r.name} has Administrator. Pick a role without it.")
    try:
        await verify_ensure_unverified(ctx.guild)
    except discord.HTTPException:
        return await ctx.send("❌ I need **Manage Roles** to create the Unverified role.")
    try:
        await verify_post_panel(channel)
    except discord.HTTPException:
        return await ctx.send(f"❌ I can't post in {channel.mention}. Give me **Send Messages** and **Embed Links** there.")
    v = gcfg(ctx.guild.id)["verify"]
    v.update({"enabled": True, "role": role.id, "channel": channel.id, "member_role": member_role.id if member_role else None})
    save_config()
    extra = f" and {member_role.mention}" if member_role else ""
    await ctx.send(f"✅ Verification is **on**. New joins get **Unverified**; passing gives {role.mention}{extra}.\n"
                   f"Next: run `{px(ctx)}verify lock` so Unverified members can only see {channel.mention}.",
                   allowed_mentions=discord.AllowedMentions.none())
    await threat(ctx.guild, "✅ Verification set up", f"By {ctx.author.mention}. Verified: {role.mention}. Channel: {channel.mention}.",
                 color=discord.Color.green())


@verify_cmd.command(name="lock", description="Hide all channels from Unverified members except the verify channel")
@commands.guild_only()
@owner_perms(manage_guild=True)
async def verify_lock_cmd(ctx):
    v = gcfg(ctx.guild.id)["verify"]
    ch = ctx.guild.get_channel(v["channel"]) if v["channel"] else None
    if not ch or not v["role"]:
        return await ctx.send(f"❌ Run `{px(ctx)}verify setup #channel @role` first.")
    if not ctx.guild.me.guild_permissions.manage_channels:
        return await ctx.send("❌ I need **Manage Channels** to change channel permissions.")
    n = len(ctx.guild.channels)
    await ctx.send(f"🔒 **Preview:** I'll hide **{n}** channel(s) from the **Unverified** role and leave only {ch.mention} "
                   "visible (read-only, with the Verify button).\n"
                   "• Members already in the server keep their access; only new joins get Unverified.\n"
                   "• New channels you create later are locked automatically.\n"
                   f"• Undo any time with `{px(ctx)}verify unlock`.",
                   view=VerifyLockConfirm(ctx), allowed_mentions=discord.AllowedMentions.none())


@verify_cmd.command(name="unlock", description="Give Unverified members normal channel access again")
@commands.guild_only()
@owner_perms(manage_guild=True)
async def verify_unlock_cmd(ctx):
    await ctx.defer()
    ok, failed = await verify_unlock(ctx.guild)
    await ctx.send(f"🔓 Unlocked ({ok} channel(s) cleared)." + (f" ⚠️ {failed} failed." if failed else ""))
    await threat(ctx.guild, "🔓 Verification unlock", f"By {ctx.author.mention}.", color=discord.Color.green())


@verify_cmd.command(name="sync", description="Remove Unverified from verified members and give it to everyone unverified")
@commands.guild_only()
@owner_perms(manage_guild=True)
async def verify_sync_cmd(ctx):
    if not ctx.guild.me.guild_permissions.manage_roles:
        return await ctx.send("❌ I need **Manage Roles** for that.")
    await ctx.defer()
    r = await verify_sync(ctx.guild, apply=False)
    if r.get("error"):
        return await ctx.send(f"❌ {r['error']}")
    nr, na = len(r["remove"]), len(r["add"])
    if not nr and not na:
        return await ctx.send("✅ Everything is already in sync." + (f" ({r['skipped']} skipped: above my role/owner)" if r["skipped"] else ""))
    lock = " ⚠️ Channels are **locked**, so those members will lose access until they verify." if na and gcfg(ctx.guild.id)["verify"].get("locked") else ""
    await ctx.send(f"🔄 **Preview**\n• Remove **Unverified** from **{nr}** member(s) who already have the Verified role\n"
                   f"• Give **Unverified** to **{na}** member(s) without the Verified role{lock}\n"
                   f"• Skipped (bots excluded): {r['skipped']} above my role / owner",
                   view=VerifySyncConfirm(ctx, nr, na), allowed_mentions=discord.AllowedMentions.none())


@verify_cmd.command(name="panel", description="Post the Verify button again")
@app_commands.describe(channel="Channel to post in (default: the saved one)")
@commands.guild_only()
@owner_perms(manage_guild=True)
async def verify_panel(ctx, channel: Optional[discord.TextChannel] = None):
    v = gcfg(ctx.guild.id)["verify"]
    channel = channel or (ctx.guild.get_channel(v["channel"]) if v["channel"] else None)
    if not channel or not v["role"]:
        return await ctx.send(f"❌ Run `{px(ctx)}verify setup #channel @role` first.")
    try:
        await verify_post_panel(channel)
    except discord.HTTPException:
        return await ctx.send(f"❌ I can't post in {channel.mention}.")
    await ctx.send(f"✅ Posted in {channel.mention}.")


@verify_cmd.command(name="enable", description="Turn verification on")
@commands.guild_only()
@owner_perms(manage_guild=True)
async def verify_enable(ctx):
    v = gcfg(ctx.guild.id)["verify"]
    if not v["role"]:
        return await ctx.send(f"❌ Run `{px(ctx)}verify setup #channel @role` first.")
    v["enabled"] = True
    save_config()
    await ctx.send("🟢 Verification is **on**.")


@verify_cmd.command(name="disable", description="Turn verification off (the button stops working)")
@commands.guild_only()
@owner_perms(manage_guild=True)
async def verify_disable(ctx):
    gcfg(ctx.guild.id)["verify"]["enabled"] = False
    save_config()
    await ctx.send("🔴 Verification is **off**.")


# ---------------- auto-mod settings ----------------
@bot.group(name="automod", invoke_without_command=True, help="Show auto-mod limits.  ₹automod")
@commands.guild_only()
@security_only()
async def automod_cmd(ctx):
    gid = ctx.guild.id
    g = gcfg(gid)
    e = discord.Embed(title="🤖 Auto-mod", color=SCI_CYAN)
    e.add_field(name="Anti-raid", value="🟢 ON" if g["enabled"] else f"🔴 OFF — `/antiraid enable`", inline=False)
    e.add_field(name="Mods exempt?", value="Yes (Manage Messages)" if g["exempt_staff"]
                else "No — only admins, trusted members and owners", inline=False)
    e.add_field(name="Mass mention", value=f"{lim(gid, 'MENTION_LIMIT')}+ in one message (repeats count)")
    e.add_field(name="Mention spam", value=f"{lim(gid, 'MENTION_BURST_LIMIT')}+ in {lim(gid, 'MENTION_BURST_WINDOW')}s")
    e.add_field(name="Flooding", value=f"{lim(gid, 'FLOOD_LIMIT')}+ in {lim(gid, 'FLOOD_WINDOW')}s")
    e.add_field(name="Duplicates", value=f"{lim(gid, 'DUP_LIMIT')}+ in {lim(gid, 'DUP_WINDOW')}s")
    e.add_field(name="Invites", value=f"{lim(gid, 'INVITE_LIMIT')}+ in {lim(gid, 'INVITE_WINDOW')}s")
    e.add_field(name="Response", value=f"Threat issue + moderator ping (buttons: mute {lim(gid, 'MUTE_MINUTES')}m, clear, warn, ban, dismiss). "
                                        f"Real raids lock down and auto-mute.")
    e.add_field(name="Trusted", value=f"{len(g['trusted'])} member(s)")
    await ctx.send(embed=e)


@automod_cmd.group(name="safe", invoke_without_command=True,
                   help="Spam safe-haven channels (bot commands, gambling...).  ₹automod safe add|remove #channel")
@security_only()
async def automod_safe(ctx):
    ids = gcfg(ctx.guild.id)["safe_channels"]
    items = [c.mention if isinstance(c, discord.TextChannel) else f"**{c.name}** (category)"
             for c in (ctx.guild.get_channel(i) for i in ids) if c]
    await ctx.send("🛟 **Spam safe havens:** " + (", ".join(items) if items else "none") +
                   f"\nFlood, duplicate and mention-burst checks are skipped there. Invite links and mass mentions are still blocked.\n"
                   f"`{px(ctx)}automod safe add #channel` · `{px(ctx)}automod safe remove #channel` (a category covers all its channels).",
                   allowed_mentions=discord.AllowedMentions.none())


@automod_safe.command(name="add", help="Make a channel or category a spam safe haven.  ₹automod safe add #channel")
@security_only()
async def automod_safe_add(ctx, channel: discord.abc.GuildChannel):
    if not isinstance(channel, (discord.TextChannel, discord.CategoryChannel, discord.ForumChannel)):
        return await ctx.send("❌ Pick a text channel or a category.")
    ids = gcfg(ctx.guild.id)["safe_channels"]
    if channel.id in ids:
        return await ctx.send("Already a safe haven.")
    ids.append(channel.id)
    save_config()
    await ctx.send(f"🛟 {channel.mention if hasattr(channel, 'mention') else channel.name} is now a spam safe haven.",
                   allowed_mentions=discord.AllowedMentions.none())
    await threat(ctx.guild, "🛟 Safe haven added", f"{channel.name} by {ctx.author.mention}.", color=discord.Color.green())


@automod_safe.command(name="remove", help="Stop treating a channel as a safe haven.  ₹automod safe remove #channel")
@security_only()
async def automod_safe_remove(ctx, channel: discord.abc.GuildChannel):
    ids = gcfg(ctx.guild.id)["safe_channels"]
    if channel.id not in ids:
        return await ctx.send("That isn't a safe haven.")
    ids.remove(channel.id)
    save_config()
    await ctx.send(f"✅ {channel.name} is protected by anti-spam again.")


@automod_cmd.command(name="exemptstaff", help="Exempt mods (Manage Messages) from auto-mod.  ₹automod exemptstaff on|off")
@security_only()
async def automod_exemptstaff(ctx, mode: str):
    if mode.lower() not in ("on", "off"):
        return await ctx.send(f"❌ Use `{px(ctx)}automod exemptstaff on` or `off`.")
    gcfg(ctx.guild.id)["exempt_staff"] = mode.lower() == "on"
    save_config()
    await ctx.send("✅ Mods are now " + ("**exempt** from" if mode.lower() == "on" else "**subject to**") + " auto-mod.")


@automod_cmd.command(name="set", help="Change a limit for this server.  ₹automod set flood_limit 8")
@security_only()
async def automod_set(ctx, key: str, value: int):
    k = key.upper()
    if k not in LIMIT_META:
        return await ctx.send("❌ Unknown limit. Options: " + ", ".join(f"`{x.lower()}`" for x in LIMIT_META))
    label, lo, hi = LIMIT_META[k]
    if not lo <= value <= hi:
        return await ctx.send(f"❌ {label} must be between {lo} and {hi}.")
    gcfg(ctx.guild.id)["limits"][k] = value
    save_config()
    await ctx.send(f"✅ {label} is now **{value}** in this server.")


@automod_cmd.command(name="reset", help="Reset one limit (or all) to the default.  ₹automod reset [limit]")
@security_only()
async def automod_reset(ctx, key: str = "all"):
    limits = gcfg(ctx.guild.id)["limits"]
    if key.lower() == "all":
        limits.clear()
    elif key.upper() in LIMIT_META:
        limits.pop(key.upper(), None)
    else:
        return await ctx.send("❌ Unknown limit. Use `all` or a name from `" + px(ctx) + "automod set`.")
    save_config()
    await ctx.send("✅ Limits reset to the defaults.")


@bot.command(name="history", aliases=["threats"], help="Recent threat-log entries.  ₹history [count]")
@commands.guild_only()
@security_only()
async def history_cmd(ctx, count: int = 10):
    items = gcfg(ctx.guild.id)["history"][:max(1, min(count, 25))]
    if not items:
        return await ctx.send("All quiet. Nothing has been logged yet.")
    e = discord.Embed(title="📜 Recent threats", color=SCI_CYAN)
    for i in items:
        e.add_field(name=f"{i['title']} · <t:{i['t']}:R>", value=i["text"][:200] or "—", inline=False)
    await ctx.send(embed=e)


# ---------------- blacklist (banned on sight, alts too) ----------------
# Server blacklist: managed by members with Ban Members. Global blacklist (gblacklist): bot owner only,
# bans in every server the bot is in. Discord exposes no IP / alt link, so alts are caught by heuristics:
#   strong (auto-ban): identical avatar hash, or identical name on an account younger than BL_YOUNG_DAYS
#   weak (alert with Ban / Dismiss buttons): similar name
import difflib
import unicodedata

BL_YOUNG_DAYS = 30
BL_SIMILAR = 0.85


def norm_name(s) -> str:
    return re.sub(r"[\W_]+", "", unicodedata.normalize("NFKC", s or "").lower())


def bl_server(guild_id: int) -> dict:
    return gcfg(guild_id)["blacklist"]


def bl_global() -> dict:
    return gcfg(0)["blacklist"]  # guild id 0 = bot-wide data


def bl_all(guild: discord.Guild) -> dict:
    """uid -> entry for this server's list plus the global list (server entries win)."""
    out = {uid: {**e, "scope": "global"} for uid, e in bl_global().items()}
    out.update({uid: {**e, "scope": "server"} for uid, e in bl_server(guild.id).items()})
    return out


def bl_entry(user, by: int, reason: str, alt_of=None) -> dict:
    return {
        "name": norm_name(user.name),
        "display": norm_name(getattr(user, "global_name", None)),
        "avatar": user.avatar.key if getattr(user, "avatar", None) else None,
        "reason": (reason or "No reason")[:200], "by": by, "ts": int(time.time()), "alt_of": alt_of,
    }


def bl_match(user, entries: dict):
    """Return (level, uid, why) for the best match: 'id' > 'strong' > 'weak', or None."""
    if str(user.id) in entries:
        return "id", str(user.id), "blacklisted"
    age = (discord.utils.utcnow() - user.created_at).days
    names = [n for n in (norm_name(user.name), norm_name(getattr(user, "global_name", None))) if len(n) >= 4]
    best = None
    for uid, e in entries.items():
        if e.get("avatar") and getattr(user, "avatar", None) and user.avatar.key == e["avatar"]:
            return "strong", uid, "same avatar"
        for a in names:
            for b in (e.get("name"), e.get("display")):
                if not b or len(b) < 4 or abs(len(a) - len(b)) > 3:
                    continue
                if a == b:
                    if len(a) >= 6 and age < BL_YOUNG_DAYS:
                        return "strong", uid, f"same name on a {age}d-old account"
                    best = best or ("weak", uid, "same name")
                else:
                    sm = difflib.SequenceMatcher(None, a, b)
                    if sm.quick_ratio() >= BL_SIMILAR and sm.ratio() >= BL_SIMILAR:
                        best = best or ("weak", uid, "similar name")
    return best


async def bl_ban(guild: discord.Guild, user_id: int, reason: str):
    """Ban by ID (works even if they aren't in the server). Returns an error string or None."""
    try:
        await guild.ban(discord.Object(id=user_id), reason=reason[:500], delete_message_seconds=3600)
        return None
    except discord.Forbidden:
        return "missing permission or role too low"
    except discord.HTTPException as e:
        return str(e)[:100]


class AltReviewView(discord.ui.View):
    def __init__(self, member: discord.Member, orig_id: str):
        super().__init__(timeout=86400)
        self.member = member
        self.orig_id = orig_id

    @discord.ui.button(label="Ban + blacklist", emoji="🔨", style=discord.ButtonStyle.danger)
    async def ban_btn(self, interaction: discord.Interaction, button: discord.ui.Button):
        if not (interaction.user.guild_permissions.ban_members or is_bot_owner(interaction.user)):
            return await interaction.response.send_message("You need Ban Members.", ephemeral=True)
        err = await bl_ban(interaction.guild, self.member.id, f"Blacklist alt of {self.orig_id} (confirmed by {interaction.user})")
        if err:
            return await interaction.response.send_message(f"❌ {err}", ephemeral=True)
        bl_server(interaction.guild.id)[str(self.member.id)] = bl_entry(
            self.member, interaction.user.id, "Confirmed alt", alt_of=self.orig_id)
        save_config()
        await interaction.response.edit_message(content=f"🔨 Banned + blacklisted by {interaction.user.mention}.", view=None)

    @discord.ui.button(label="Dismiss", style=discord.ButtonStyle.secondary)
    async def dismiss_btn(self, interaction: discord.Interaction, button: discord.ui.Button):
        if not (interaction.user.guild_permissions.ban_members or is_bot_owner(interaction.user)):
            return await interaction.response.send_message("You need Ban Members.", ephemeral=True)
        await interaction.response.edit_message(content=f"✅ Dismissed by {interaction.user.mention}.", view=None)


async def bl_handle_member(member: discord.Member, weak_alert: bool = False) -> bool:
    """Ban a blacklisted member / strong alt on sight. Weak matches only alert (on join). True if banned."""
    guild = member.guild
    if member.id in (guild.owner_id, BOT_OWNER_ID, bot.user.id):
        return False
    entries = bl_all(guild)
    if not entries:
        return False
    hit = bl_match(member, entries)
    if not hit or (member.bot and hit[0] != "id"):
        return False
    level, uid, why = hit
    e = entries[uid]
    if level == "weak":
        if weak_alert:
            ch = get_log_channel(guild)
            if ch:
                try:
                    await ch.send(
                        f"🔎 **Possible alt of a blacklisted user** — {member.mention} (`{member}`, `{member.id}`)\n"
                        f"Match: {why} with <@{uid}> (`{uid}`) — {e.get('reason', '')}",
                        view=AltReviewView(member, uid), allowed_mentions=discord.AllowedMentions.none())
                except discord.HTTPException:
                    pass
        return False
    reason = f"Blacklist: {e.get('reason', '')}" if level == "id" else f"Blacklist alt of {uid} ({why})"
    err = await bl_ban(guild, member.id, reason)
    if err is None and level == "strong":
        bl_server(guild.id)[str(member.id)] = bl_entry(member, bot.user.id, f"Alt of {uid}: {why}", alt_of=uid)
        save_config()
    await threat(guild, "🚫 Blacklisted user banned" if level == "id" else "🚫 Blacklisted alt banned",
                 f"**User:** {member.mention} (`{member}`, `{member.id}`)\n"
                 f"**Why:** {'on the ' + e['scope'] + ' blacklist' if level == 'id' else why + ' of ' + uid}\n"
                 f"**Result:** {'Banned' if err is None else '⚠️ Ban failed: ' + err}",
                 color=discord.Color.dark_red(), user=member)
    return err is None


async def bl_enforce(guild: discord.Guild, weak: bool = False) -> list:
    """Ban every current member who is blacklisted or a strong alt. Returns weak matches if weak=True."""
    if not guild.me.guild_permissions.ban_members or not bl_all(guild):
        return []
    entries = bl_all(guild)
    weak_hits = []
    for i, m in enumerate(list(guild.members)):
        if i % 500 == 0:
            await asyncio.sleep(0)
        if m.id in (guild.owner_id, BOT_OWNER_ID, bot.user.id) or (m.bot and str(m.id) not in entries):
            continue
        hit = bl_match(m, entries)
        if not hit:
            continue
        if hit[0] == "weak":
            weak_hits.append((m, hit))
        elif await bl_handle_member(m):
            weak_hits.append((m, None))  # marker: banned
    return weak_hits if weak else [x for x in weak_hits if x[1] is None]


async def _bl_scan_all():
    for g in list(bot.guilds):
        try:
            await bl_enforce(g)
        except Exception:
            logging.exception("Blacklist scan failed for %s", g.id)


@bot.event
async def on_guild_join(guild: discord.Guild):
    if dc_active():  # a new server gets its own sector straight away
        gcfg(guild.id)
        save_config()
    try:
        await bl_enforce(guild)
    except Exception:
        logging.exception("Blacklist scan failed for new guild %s", guild.id)


@bot.listen("on_guild_update")
async def _dc_guild_renamed(before: discord.Guild, after: discord.Guild):
    """Keep the data centre category named after the server."""
    if before.name == after.name or not dc_active():
        return
    ch = dc_find_channel(after.id)
    if not ch:
        return
    try:
        async with dc_locks[after.id]:
            await dc_sync_layout(after.id, ch)
        await dc_sort()
    except Exception:
        logging.exception("Data centre rename failed for guild %s", after.id)


def _bl_lines(store: dict, limit: int = 20) -> str:
    rows = sorted(store.items(), key=lambda kv: kv[1].get("ts", 0))
    lines = []
    for uid, e in rows[:limit]:
        alt = f" · alt of <@{e['alt_of']}>" if e.get("alt_of") else ""
        lines.append(f"<@{uid}> (`{uid}`) — {e.get('reason', '')}{alt}")
    if len(rows) > limit:
        lines.append(f"…and {len(rows) - limit} more")
    return "\n".join(lines) or "Empty."


async def _bl_add(ctx, scope: str, user: discord.User, reason: str):
    if user.id in (ctx.author.id, bot.user.id, BOT_OWNER_ID, ctx.guild.owner_id):
        return await ctx.send("❌ You can't blacklist that account.")
    store = bl_global() if scope == "global" else bl_server(ctx.guild.id)
    if str(user.id) in store:
        return await ctx.send("❌ Already on that blacklist.")
    await ctx.defer() if ctx.interaction else None
    store[str(user.id)] = bl_entry(user, ctx.author.id, reason)
    save_config()
    targets = [g for g in bot.guilds if g.id != dc_guild_id] if scope == "global" else [ctx.guild]
    ok, failed = 0, []
    for g in targets:
        err = await bl_ban(g, user.id, f"{scope.title()} blacklist by {ctx.author}: {reason}")
        if err is None:
            ok += 1
            await threat(g, "🚫 Blacklisted", f"**User:** {user.mention} (`{user}`, `{user.id}`)\n"
                         f"**By:** {ctx.author.mention}\n**Scope:** {scope}\n**Reason:** {reason}",
                         color=discord.Color.dark_red(), user=user)
        else:
            failed.append(f"{g.name}: {err}")
        if scope == "global":
            await asyncio.sleep(0.3)
    alts = 0
    for g in targets:
        alts += len(await bl_enforce(g))
    text = f"🚫 **{user}** (`{user.id}`) blacklisted ({scope}) — banned in {ok}/{len(targets)} server(s)."
    if alts:
        text += f"\n🔍 Also banned {alts} detected alt(s) already in the server(s)."
    if failed:
        text += "\n⚠️ Couldn't ban in: " + "; ".join(failed)[:600]
    await ctx.send(text + "\nFuture joins are banned on sight.", allowed_mentions=discord.AllowedMentions.none())


async def _bl_remove(ctx, scope: str, user: discord.User):
    store = bl_global() if scope == "global" else bl_server(ctx.guild.id)
    if store.pop(str(user.id), None) is None:
        return await ctx.send("❌ They aren't on that blacklist.")
    save_config()
    await ctx.send(f"✅ Removed `{user.id}` from the {scope} blacklist. They stay banned until unbanned "
                   f"(`{px(ctx)}unban {user.id}`).")


@bot.hybrid_group(name="blacklist", fallback="list", description="Banned-on-sight list for this server")
@commands.guild_only()
@owner_perms(ban_members=True)
async def blacklist(ctx):
    """Server blacklist: banned on sight, alts too.  ₹blacklist add|remove|check|scan"""
    e = discord.Embed(title="🚫 Blacklist", description=_bl_lines(bl_server(ctx.guild.id)), color=discord.Color.dark_red())
    e.set_footer(text=f"{len(bl_server(ctx.guild.id))} server · {len(bl_global())} global entries")
    await ctx.send(embed=e, allowed_mentions=discord.AllowedMentions.none())


@blacklist.command(name="add", description="Blacklist a user: banned on sight, alts too")
@commands.guild_only()
@owner_perms(ban_members=True)
async def blacklist_add(ctx, user: discord.User, *, reason: str = "No reason"):
    """Ban a user now and on every rejoin; detected alts are banned too.  ₹blacklist add @user|id [reason]"""
    await _bl_add(ctx, "server", user, reason)


@blacklist.command(name="remove", description="Remove a user from this server's blacklist")
@commands.guild_only()
@owner_perms(manage_guild=True)
async def blacklist_remove(ctx, user: discord.User):
    """Remove from the blacklist (needs Manage Server).  ₹blacklist remove @user|id"""
    await _bl_remove(ctx, "server", user)


@blacklist.command(name="check", description="Check if a user is blacklisted or looks like an alt")
@commands.guild_only()
@owner_perms(ban_members=True)
async def blacklist_check(ctx, user: discord.User):
    """Is this user blacklisted / a likely alt?  ₹blacklist check @user|id"""
    entries = bl_all(ctx.guild)
    hit = bl_match(user, entries)
    if not hit:
        return await ctx.send("✅ Not blacklisted and no alt match.")
    level, uid, why = hit
    e = entries[uid]
    text = {"id": f"🚫 Blacklisted ({e['scope']}) — {e.get('reason', '')}",
            "strong": f"⚠️ Strong alt match of <@{uid}> ({why}) — would be banned on sight.",
            "weak": f"🔎 Possible alt of <@{uid}> ({why}) — alerts staff on join."}[level]
    await ctx.send(text, allowed_mentions=discord.AllowedMentions.none())


@blacklist.command(name="scan", description="Scan current members for blacklisted users and alts")
@commands.guild_only()
@owner_perms(ban_members=True)
async def blacklist_scan(ctx):
    """Ban blacklisted members / strong alts now and list possible alts.  ₹blacklist scan"""
    if ctx.interaction:
        await ctx.defer()
    res = await bl_enforce(ctx.guild, weak=True)
    banned = [m for m, h in res if h is None]
    weak = [(m, h) for m, h in res if h is not None]
    lines = [f"🔨 Banned **{len(banned)}** blacklisted member(s)/alt(s)."]
    if weak:
        lines.append("🔎 **Possible alts (not banned):**")
        lines += [f"{m.mention} (`{m.id}`) — {h[2]} of <@{h[1]}>" for m, h in weak[:15]]
    await ctx.send("\n".join(lines), allowed_mentions=discord.AllowedMentions.none())


@bot.hybrid_group(name="gblacklist", fallback="list", description="Global blacklist (bot owner only)")
@commands.guild_only()
@commands.check(lambda ctx: is_bot_owner(ctx.author))
async def gblacklist(ctx):
    """Global blacklist, bot owner only.  ₹gblacklist add|remove"""
    e = discord.Embed(title="🌐🚫 Global blacklist", description=_bl_lines(bl_global()), color=discord.Color.dark_red())
    await ctx.send(embed=e, allowed_mentions=discord.AllowedMentions.none())


@gblacklist.command(name="add", description="Ban a user in EVERY server the bot is in (bot owner only)")
@commands.guild_only()
@commands.check(lambda ctx: is_bot_owner(ctx.author))
async def gblacklist_add(ctx, user: discord.User, *, reason: str = "No reason"):
    """Global ban on sight, alts too.  ₹gblacklist add @user|id [reason]"""
    await _bl_add(ctx, "global", user, reason)


@gblacklist.command(name="remove", description="Remove a user from the global blacklist (bot owner only)")
@commands.guild_only()
@commands.check(lambda ctx: is_bot_owner(ctx.author))
async def gblacklist_remove(ctx, user: discord.User):
    """Remove from the global blacklist.  ₹gblacklist remove @user|id"""
    await _bl_remove(ctx, "global", user)


# ---------------- data centre (bot owner only) ----------------
def _dc_bar(done: int, total: int, width: int = 18) -> str:
    n = width if not total else int(width * done / total)
    return "▰" * n + "▱" * (width - n)


def dc_boot_embed(stage: int, done: int = 0, total: int = 0, current: str = "") -> discord.Embed:
    """Progress card shown while /set data centre runs. stage: 0 core, 1 sectors, 2 index."""
    mark = lambda i: "✔" if stage > i else ("▸" if stage == i else "·")
    sect = f"{_dc_bar(done, total)} {done}/{total}" if stage >= 1 else "standing by"
    index = "sorting A→Z" if stage == 2 else ("done" if stage > 2 else "waiting")
    e = discord.Embed(title="◤ DATA CENTRE // BOOT SEQUENCE ◢", color=SCI_CYAN)
    e.description = ("```\n"
                     f"[{mark(0)}] CORE ......... {'ONLINE' if stage > 0 else 'initialising'}\n"
                     f"[{mark(1)}] SECTORS ...... {sect}\n"
                     f"[{mark(2)}] INDEX ........ {index}\n"
                     "```" + (f"`NOW` 🛰️ **{current}**" if current else ""))
    e.set_footer(text="Keep this server open while the sequence runs.")
    return e


async def setup_data_centre(guild: discord.Guild, progress=None):
    """Turn `guild` into the data centre: a core category plus one sorted sector (category) per server.
    Returns (ok, failed). progress(stage, done, total, current) is awaited as it goes."""
    global dc_guild_id, dc_sort_dirty
    prev = dc_guild()
    core = next((c for c in guild.categories if c.name == DC_CORE), None) or await guild.create_category(
        DC_CORE, overwrites=_dc_overwrites(guild), reason="Data centre setup")
    info = next((c for c in guild.text_channels if c.topic and DC_MARKER in c.topic), None)
    if not info:
        info = await guild.create_text_channel(
            "data-centre-info", category=core, overwrites=dict(core.overwrites), reason="Data centre setup",
            topic=f"{DC_MARKER} Every server the bot is in gets its own sector (category) here. Do not delete.")
    elif info.category_id != core.id:
        await info.edit(category=core, sync_permissions=True)
    if prev and prev.id != guild.id:  # retire the old marker so discovery finds only the new one
        for c in prev.text_channels:
            if c.topic and DC_MARKER in c.topic:
                try:
                    await c.edit(topic=c.topic.replace(DC_MARKER, "").strip() or None)
                except discord.HTTPException:
                    pass
    dc_guild_id = guild.id
    for d in (dc_chan_ids, dc_msg_ids, dc_cat_ids, dc_view_msgs, dc_view_cache, saved_cache):
        d.clear()
    dc_named.clear()
    targets = sorted((g for g in bot.guilds if g.id != guild.id), key=lambda g: g.name.lower())
    total = len(targets)
    ok = failed = 0
    for i, g in enumerate(targets):
        if progress:
            await progress(1, i, total, g.name)
        try:
            await _load(g.id)       # pulls data from the old storage if needed
            gcfg(g.id)
            async with _locks[g.id]:
                await _save(g.id)
            payload = to_py(cfg[str(g.id)])
            await dc_write(g.id, CFG_DC_FILE, payload)
            saved_cache[str(g.id)] = payload
            await dc_publish_views(g.id)
            ok += 1
        except Exception:
            logging.exception("Data centre copy failed for guild %s", g.id)
            failed += 1
    if progress:
        await progress(1, total, total, "")
        await progress(2, total, total, "")
    await dc_sort()
    await dc_publish_index()
    for c in list(guild.categories):  # older layout: leave no empty "📦 Guild Data" behind
        if c.name.startswith(DC_CATEGORY) and not c.channels:
            try:
                await c.delete(reason="Data centre: legacy category is empty")
            except discord.HTTPException:
                pass
    return ok, failed


async def _data_centre_flow(guild: discord.Guild, update) -> discord.Embed:
    me = guild.me.guild_permissions
    if not (me.administrator or (me.manage_channels and me.manage_roles)):
        return discord.Embed(title="◢ ACCESS DENIED ◣", color=SCI_RED,
                             description="I need **Administrator** (or Manage Channels + Manage Roles) in this server first.")
    last = [0.0]

    async def progress(stage, done, total, current):
        now = time.monotonic()
        if stage == 1 and done < total and now - last[0] < 1.2:
            return  # keep to Discord's edit rate limit
        last[0] = now
        try:
            await update(dc_boot_embed(stage, done, total, current))
        except discord.HTTPException:
            pass

    await progress(0, 0, 0, "")
    try:
        ok, failed = await setup_data_centre(guild, progress)
    except discord.HTTPException as e:
        return discord.Embed(title="◢ BOOT FAILED ◣", description=f"{e}", color=SCI_RED)
    names = sorted((g.name for g in bot.guilds if g.id != guild.id), key=str.lower)
    sectors = "\n".join(f"`{i:02d}` 🛰️ {n}" for i, n in enumerate(names[:15], 1))
    if len(names) > 15:
        sectors += f"\n…and {len(names) - 15} more"
    e = discord.Embed(title="◤ DATA CENTRE // ONLINE ◢", color=SCI_GREEN,
                      description=("```\n> CORE     : ONLINE\n"
                                   f"> SECTORS  : {ok} ONLINE{f' · {failed} FAILED' if failed else ''}\n"
                                   f"> SORT     : A→Z\n> SERVER   : {guild.name}\n```"))
    e.add_field(name="◈ SECTOR MAP", inline=False,
                value=sectors or "No other servers yet. New ones get a sector automatically.")
    e.add_field(name="◈ EVERY SECTOR HAS", inline=False,
                value=f"`{DC_OVERVIEW}` · `{DC_VAULT}` · `{DC_LEDGER}`")
    if failed:
        e.add_field(name="⚠️ ATTENTION", value=f"{failed} server(s) failed. Check the logs and run this again.",
                    inline=False)
    e.set_footer(text="Keep this server private: only you should be in it.")
    return e


setgroup = app_commands.Group(name="set", description="Bot-owner settings", guild_only=True)
dataset = app_commands.Group(name="data", description="Data storage", parent=setgroup)


@dataset.command(name="centre", description="Make THIS server the bot's data centre (bot owner only)")
async def set_data_centre(interaction: discord.Interaction):
    if not is_bot_owner(interaction.user):
        return await reply(interaction, "Only the bot owner can use this.")
    await interaction.response.defer(ephemeral=True)

    async def update(e):
        await interaction.edit_original_response(embed=e)

    await update(dc_boot_embed(0))
    await update(await _data_centre_flow(interaction.guild, update))


bot.tree.add_command(setgroup)


@bot.group(name="set", invoke_without_command=True, hidden=True)
@commands.guild_only()
@commands.check(lambda ctx: is_bot_owner(ctx.author))
async def set_group(ctx):
    await ctx.send(f"Usage: `{px(ctx)}set data centre`")


@set_group.group(name="data", invoke_without_command=True, hidden=True)
async def set_data(ctx):
    await ctx.send(f"Usage: `{px(ctx)}set data centre`")


@set_data.command(name="centre", aliases=["center"], hidden=True)
async def set_data_centre_prefix(ctx):
    msg = await ctx.send(embed=dc_boot_embed(0))

    async def update(e):
        await msg.edit(embed=e)

    await msg.edit(embed=await _data_centre_flow(ctx.guild, update))


# ================================================================
#  GAMES · BLACKOUT DUEL  (original game: 2 players, hidden grid, steal + shield + scanner)
# ================================================================
BO_TILES = ["💣"] * 4 + ["🔋"] * 5 + ["📡"] * 3 + ["🦹"] * 2 + ["🛡️"] * 2   # 16 tiles = 4x4 grid
BO_WIN_POINTS, BO_LIVES = 4, 3
BO_ACTIVE: set = set()  # user ids currently in a Blackout game or invite


def _bo_hearts(n: int) -> str:
    return "❤️" * n + "🖤" * (BO_LIVES - n)


class BlackoutCell(discord.ui.Button):
    def __init__(self, idx: int):
        super().__init__(style=discord.ButtonStyle.secondary, label="?", row=idx // 4)
        self.idx = idx

    async def callback(self, interaction: discord.Interaction):
        await self.view.pick(interaction, self)


class BlackoutGame(discord.ui.View):
    def __init__(self, p1: discord.Member, p2: discord.Member):
        super().__init__(timeout=90)  # 90s of silence = the player on turn forfeits
        self.players = [p1, p2]
        self.turn = random.randint(0, 1)
        self.tiles = BO_TILES[:]
        random.shuffle(self.tiles)
        self.points, self.lives, self.shield = [0, 0], [BO_LIVES, BO_LIVES], [False, False]
        self.opened, self.done, self.message = 0, False, None
        self.log = "The grid is dark. Pick a tile."
        self.cells = [BlackoutCell(i) for i in range(16)]
        for c in self.cells:
            self.add_item(c)

    # ---- helpers ----
    def _bombs_near(self, idx: int) -> int:
        r, c = divmod(idx, 4)
        return sum(
            1 for dr in (-1, 0, 1) for dc in (-1, 0, 1)
            if (dr or dc) and 0 <= r + dr < 4 and 0 <= c + dc < 4 and self.tiles[(r + dr) * 4 + c + dc] == "💣"
        )

    def embed(self, final: Optional[str] = None) -> discord.Embed:
        rows = []
        for i, p in enumerate(self.players):
            mark = "▶ " if (i == self.turn and not final) else "▫ "
            rows.append(f"{mark}**{p.display_name}**\n{_bo_hearts(self.lives[i])}  🔋 **{self.points[i]}/{BO_WIN_POINTS}**"
                        + ("  🛡️" if self.shield[i] else ""))
        e = discord.Embed(title="⚡ BLACKOUT DUEL", color=SCI_CYAN)
        e.description = "\n\n".join(rows) + f"\n\n{self.log}"
        e.set_footer(text=final or f"{self.players[self.turn].display_name}'s turn · 🔋 = go again")
        return e

    def _end(self, text: str):
        self.done = True
        for p in self.players:
            BO_ACTIVE.discard(p.id)
        for c in self.children:
            c.disabled = True
        self.stop()
        return self.embed(final=text)

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id not in (p.id for p in self.players):
            await interaction.response.send_message("You're not in this duel. Start your own with the blackout command.", ephemeral=True)
            return False
        if interaction.data.get("custom_id") != "bo:forfeit" and interaction.user.id != self.players[self.turn].id:
            await interaction.response.send_message("⏳ Not your turn.", ephemeral=True)
            return False
        return True

    # ---- gameplay ----
    async def pick(self, interaction: discord.Interaction, cell: BlackoutCell):
        me, other = self.turn, 1 - self.turn
        tile = self.tiles[cell.idx]
        cell.disabled, cell.label, cell.emoji = True, None, tile
        self.opened += 1
        name, again = self.players[me].display_name, False
        if tile == "💣":
            cell.style = discord.ButtonStyle.danger
            if self.shield[me]:
                self.shield[me] = False
                self.log = f"💣 **{name}** hit a bomb, but the 🛡️ shield soaked it up!"
            else:
                self.lives[me] -= 1
                self.log = f"💥 **{name}** hit a bomb and lost a life!"
        elif tile == "🔋":
            cell.style, again = discord.ButtonStyle.success, True
            self.points[me] += 1
            self.log = f"🔋 **{name}** grabbed a charge and goes again!"
        elif tile == "📡":
            n = self._bombs_near(cell.idx)
            cell.style, cell.label = discord.ButtonStyle.primary, str(n)
            self.log = f"📡 **{name}** scanned: **{n}** bomb(s) touch that tile (diagonals count)."
        elif tile == "🦹":
            if self.points[other]:
                self.points[other] -= 1
                self.points[me] += 1
                self.log = f"🦹 **{name}** stole a charge from **{self.players[other].display_name}**!"
            else:
                self.log = f"🦹 **{name}** found a thief tile, but there was nothing to steal."
        else:  # 🛡️
            self.shield[me] = True
            self.log = f"🛡️ **{name}** picked up a shield: it blocks the next bomb."

        # ---- win checks ----
        if self.points[me] >= BO_WIN_POINTS or self.lives[other] <= 0:
            return await interaction.response.edit_message(embed=self._end(f"🏆 {name} wins!"), view=self)
        if self.lives[me] <= 0:
            return await interaction.response.edit_message(
                embed=self._end(f"🏆 {self.players[other].display_name} wins!"), view=self)
        if self.opened >= 16:
            a, b = self.points
            res = "🤝 Draw!" if a == b else f"🏆 {self.players[0 if a > b else 1].display_name} wins on points!"
            return await interaction.response.edit_message(embed=self._end(res), view=self)
        if not again:
            self.turn = other
        await interaction.response.edit_message(embed=self.embed(), view=self)

    @discord.ui.button(label="Forfeit", emoji="🏳️", style=discord.ButtonStyle.secondary, row=4, custom_id="bo:forfeit")
    async def forfeit(self, interaction: discord.Interaction, button: discord.ui.Button):
        loser = next(i for i, p in enumerate(self.players) if p.id == interaction.user.id)
        self.log = f"🏳️ **{self.players[loser].display_name}** forfeited."
        await interaction.response.edit_message(
            embed=self._end(f"🏆 {self.players[1 - loser].display_name} wins!"), view=self)

    async def on_timeout(self):
        if self.done or not self.message:
            return
        loser = self.turn
        self.log = f"⏰ **{self.players[loser].display_name}** took too long."
        try:
            await self.message.edit(embed=self._end(f"🏆 {self.players[1 - loser].display_name} wins!"), view=self)
        except discord.HTTPException:
            pass


class BlackoutInvite(discord.ui.View):
    def __init__(self, challenger: discord.Member, opponent: discord.Member):
        super().__init__(timeout=60)
        self.challenger, self.opponent, self.message, self.answered = challenger, opponent, None, False

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id not in (self.challenger.id, self.opponent.id):
            await interaction.response.send_message("This invite isn't for you.", ephemeral=True)
            return False
        return True

    def _release(self):
        self.answered = True
        BO_ACTIVE.discard(self.challenger.id)
        BO_ACTIVE.discard(self.opponent.id)
        self.stop()

    @discord.ui.button(label="Accept", emoji="⚔️", style=discord.ButtonStyle.success)
    async def accept(self, interaction: discord.Interaction, button: discord.ui.Button):
        if interaction.user.id != self.opponent.id:
            return await interaction.response.send_message("Only the challenged player can accept.", ephemeral=True)
        self.answered = True
        self.stop()
        game = BlackoutGame(self.challenger, self.opponent)  # both stay in BO_ACTIVE until the game ends
        game.message = interaction.message
        await interaction.response.edit_message(content=None, embed=game.embed(), view=game)

    @discord.ui.button(label="Decline", emoji="✖️", style=discord.ButtonStyle.danger)
    async def decline(self, interaction: discord.Interaction, button: discord.ui.Button):
        self._release()
        await interaction.response.edit_message(content="❌ Duel cancelled.", embed=None, view=None)

    async def on_timeout(self):
        if self.answered:
            return
        self._release()
        try:
            await self.message.edit(content="⌛ Invite expired.", embed=None, view=None)
        except (discord.HTTPException, AttributeError):
            pass


@bot.hybrid_command(name="blackout", aliases=["bo"], description="Challenge someone to a Blackout Duel (4x4 hidden grid)")
@commands.guild_only()
async def blackout_cmd(ctx: commands.Context, opponent: discord.Member):
    if opponent.bot or opponent.id == ctx.author.id:
        return await ctx.send("❌ Pick another real member to duel.")
    if {ctx.author.id, opponent.id} & (BO_ACTIVE | G_BUSY):
        return await ctx.send("❌ One of you is already in a Blackout game.")
    BO_ACTIVE.update({ctx.author.id, opponent.id})
    e = discord.Embed(title="⚡ BLACKOUT DUEL", color=SCI_CYAN, description=(
        f"{ctx.author.mention} challenges {opponent.mention}!\n\n"
        "**Rules:** 16 hidden tiles, take turns opening one.\n"
        "🔋 charge: +1 point and **go again**\n"
        "💣 bomb: lose a life (3 lives)\n"
        "🦹 thief: steal 1 point from your rival\n"
        "🛡️ shield: blocks your next bomb\n"
        "📡 scanner: shows how many bombs touch it (diagonals too)\n\n"
        f"First to **{BO_WIN_POINTS} points** wins, or last one alive."))
    view = BlackoutInvite(ctx.author, opponent)
    view.message = await ctx.send(content=opponent.mention, embed=e, view=view)


# ================================================================
#  GAME ARCADE · 20 games  (see the `games` command)
# ================================================================
def gem(title: str, desc: str, foot: Optional[str] = None, color=None) -> discord.Embed:
    e = discord.Embed(title=title, description=desc, color=color or SCI_CYAN)
    if foot:
        e.set_footer(text=foot)
    return e


G_BUSY: set = set()   # user ids inside a 2-player game or invite
G_CHAN: set = set()   # channels running a "first to type it" group game


class SoloView(discord.ui.View):
    """Base for single-player button games: only the player can press, buttons lock on timeout."""
    def __init__(self, user, timeout: float = 120):
        super().__init__(timeout=timeout)
        self.user, self.message = user, None

    async def interaction_check(self, i: discord.Interaction) -> bool:
        if i.user.id != self.user.id:
            await i.response.send_message("That's not your game. Start your own!", ephemeral=True)
            return False
        return True

    def lock(self):
        for c in self.children:
            c.disabled = True

    async def on_timeout(self):
        self.lock()
        try:
            await self.message.edit(view=self)
        except (discord.HTTPException, AttributeError):
            pass


# ---------------------------------------------------------------- 2-player plumbing
class GInvite(discord.ui.View):
    def __init__(self, a, b, starter):
        super().__init__(timeout=60)
        self.a, self.b, self.starter, self.message, self.done = a, b, starter, None, False

    async def interaction_check(self, i: discord.Interaction) -> bool:
        if i.user.id not in (self.a.id, self.b.id):
            await i.response.send_message("This invite isn't for you.", ephemeral=True)
            return False
        return True

    def release(self):
        self.done = True
        G_BUSY.discard(self.a.id)
        G_BUSY.discard(self.b.id)
        self.stop()

    @discord.ui.button(label="Accept", emoji="⚔️", style=discord.ButtonStyle.success)
    async def accept(self, i: discord.Interaction, button: discord.ui.Button):
        if i.user.id != self.b.id:
            return await i.response.send_message("Only the challenged player can accept.", ephemeral=True)
        self.done = True
        self.stop()
        await self.starter(i, self.a, self.b)

    @discord.ui.button(label="Decline", emoji="✖️", style=discord.ButtonStyle.danger)
    async def decline(self, i: discord.Interaction, button: discord.ui.Button):
        self.release()
        await i.response.edit_message(content="❌ Cancelled.", embed=None, view=None)

    async def on_timeout(self):
        if self.done:
            return
        self.release()
        try:
            await self.message.edit(content="⌛ Invite expired.", embed=None, view=None)
        except (discord.HTTPException, AttributeError):
            pass


async def challenge(ctx, opponent: discord.Member, title: str, rules: str, starter) -> None:
    if opponent.bot or opponent.id == ctx.author.id:
        return await ctx.send("❌ Pick another real member to play against.")
    if {ctx.author.id, opponent.id} & (G_BUSY | BO_ACTIVE):
        return await ctx.send("❌ One of you is already in a game.")
    G_BUSY.update({ctx.author.id, opponent.id})
    v = GInvite(ctx.author, opponent, starter)
    e = gem(title, f"{ctx.author.mention} challenges {opponent.mention}!\n\n{rules}")
    v.message = await ctx.send(content=opponent.mention, embed=e, view=v)


class DuelView(discord.ui.View):
    """Turn-based 2-player base. Subclasses implement render(final)."""
    def __init__(self, a, b, timeout: float = 90):
        super().__init__(timeout=timeout)
        self.players, self.turn, self.message, self.over = [a, b], 0, None, False

    def render(self, final: Optional[str] = None) -> discord.Embed:
        raise NotImplementedError

    async def interaction_check(self, i: discord.Interaction) -> bool:
        if i.user.id not in (p.id for p in self.players):
            await i.response.send_message("You're not in this game.", ephemeral=True)
            return False
        if i.user.id != self.players[self.turn].id:
            await i.response.send_message("⏳ Not your turn.", ephemeral=True)
            return False
        return True

    def end(self, text: str) -> discord.Embed:
        self.over = True
        for p in self.players:
            G_BUSY.discard(p.id)
        for c in self.children:
            c.disabled = True
        self.stop()
        return self.render(final=text)

    async def on_timeout(self):
        if self.over or not self.message:
            return
        loser, winner = self.players[self.turn], self.players[1 - self.turn]
        try:
            await self.message.edit(embed=self.end(f"⏰ {loser.display_name} took too long. 🏆 {winner.display_name} wins!"), view=self)
        except discord.HTTPException:
            pass


# ================= 1. TIC-TAC-TOE (2p) =================
TTT_LINES = [(0, 1, 2), (3, 4, 5), (6, 7, 8), (0, 3, 6), (1, 4, 7), (2, 5, 8), (0, 4, 8), (2, 4, 6)]


def ttt_winner(b: list):
    for x, y, z in TTT_LINES:
        if b[x] is not None and b[x] == b[y] == b[z]:
            return b[x]
    return None


class TTTCell(discord.ui.Button):
    def __init__(self, idx: int):
        super().__init__(style=discord.ButtonStyle.secondary, label="\u200b", row=idx // 3)
        self.idx = idx

    async def callback(self, i: discord.Interaction):
        await self.view.play(i, self)


class TTTGame(DuelView):
    MARKS = ["❌", "⭕"]

    def __init__(self, a, b):
        super().__init__(a, b, timeout=60)
        self.board = [None] * 9
        for n in range(9):
            self.add_item(TTTCell(n))

    def render(self, final=None):
        return gem("❌⭕ TIC-TAC-TOE", f"❌ **{self.players[0].display_name}**  vs  ⭕ **{self.players[1].display_name}**",
                   final or f"{self.MARKS[self.turn]} {self.players[self.turn].display_name}'s turn")

    async def play(self, i, cell):
        m = self.turn
        self.board[cell.idx] = m
        cell.disabled, cell.label, cell.emoji = True, None, self.MARKS[m]
        cell.style = discord.ButtonStyle.danger if m == 0 else discord.ButtonStyle.primary
        if ttt_winner(self.board) is not None:
            return await i.response.edit_message(embed=self.end(f"🏆 {self.players[m].display_name} wins!"), view=self)
        if all(x is not None for x in self.board):
            return await i.response.edit_message(embed=self.end("🤝 Draw!"), view=self)
        self.turn = 1 - m
        await i.response.edit_message(embed=self.render(), view=self)


async def _ttt_start(i, a, b):
    g = TTTGame(a, b)
    g.message = i.message
    await i.response.edit_message(content=None, embed=g.render(), view=g)


@bot.hybrid_command(name="tictactoe", aliases=["ttt"], description="Tic-Tac-Toe against a member")
@commands.guild_only()
async def ttt_cmd(ctx, opponent: discord.Member):
    await challenge(ctx, opponent, "❌⭕ TIC-TAC-TOE", "Get three in a row. 60s per move.", _ttt_start)


# ================= 2. CONNECT FOUR (2p) =================
def c4_winner(g: list) -> int:
    for r in range(6):
        for c in range(7):
            p = g[r][c]
            if not p:
                continue
            for dr, dc in ((0, 1), (1, 0), (1, 1), (1, -1)):
                if all(0 <= r + dr * k < 6 and 0 <= c + dc * k < 7 and g[r + dr * k][c + dc * k] == p for k in range(4)):
                    return p
    return 0


class C4Game(DuelView):
    DISC = {0: "⚪", 1: "🔴", 2: "🟡"}

    def __init__(self, a, b):
        super().__init__(a, b, timeout=90)
        self.grid = [[0] * 7 for _ in range(6)]
        for c in range(7):
            self.add_item(GameButton(c, label=str(c + 1), row=0 if c < 4 else 1))

    def render(self, final=None):
        rows = "\n".join("".join(self.DISC[x] for x in r) for r in self.grid)
        head = "1️⃣2️⃣3️⃣4️⃣5️⃣6️⃣7️⃣"
        names = f"🔴 **{self.players[0].display_name}**  vs  🟡 **{self.players[1].display_name}**"
        return gem("🔴🟡 CONNECT FOUR", f"{names}\n\n{head}\n{rows}",
                   final or f"{self.DISC[self.turn + 1]} {self.players[self.turn].display_name}'s turn")

    async def on_pick(self, i, button):
        c, me = button.value, self.turn + 1
        for r in range(5, -1, -1):
            if self.grid[r][c] == 0:
                self.grid[r][c] = me
                break
        if c4_winner(self.grid):
            return await i.response.edit_message(embed=self.end(f"🏆 {self.players[self.turn].display_name} wins!"), view=self)
        if all(self.grid[0]):
            return await i.response.edit_message(embed=self.end("🤝 The board is full: draw!"), view=self)
        for b in self.children:
            b.disabled = self.grid[0][b.value] != 0
        self.turn = 1 - self.turn
        await i.response.edit_message(embed=self.render(), view=self)


async def _c4_start(i, a, b):
    g = C4Game(a, b)
    g.message = i.message
    await i.response.edit_message(content=None, embed=g.render(), view=g)


@bot.hybrid_command(name="connect4", aliases=["c4"], description="Connect Four against a member")
@commands.guild_only()
async def c4_cmd(ctx, opponent: discord.Member):
    await challenge(ctx, opponent, "🔴🟡 CONNECT FOUR", "Drop discs, connect four in any direction.", _c4_start)


# ================= 3. QUICK DRAW (2p) =================
class QDView(discord.ui.View):
    def __init__(self, a, b):
        super().__init__(timeout=40)
        self.players, self.live, self.over, self.message, self.task, self.t0 = [a, b], False, False, None, None, 0.0

    async def interaction_check(self, i: discord.Interaction) -> bool:
        if i.user.id not in (p.id for p in self.players):
            await i.response.send_message("You're not in this duel.", ephemeral=True)
            return False
        return True

    def _free(self):
        self.over = True
        for p in self.players:
            G_BUSY.discard(p.id)
        self.stop()

    @discord.ui.button(label="WAIT…", emoji="✋", style=discord.ButtonStyle.danger)
    async def hit(self, i: discord.Interaction, button: discord.ui.Button):
        if self.over:
            return await i.response.defer()
        me = i.user
        other = self.players[1] if me.id == self.players[0].id else self.players[0]
        self._free()
        button.disabled = True
        if not self.live:
            text = f"🚨 **{me.display_name}** jumped the gun! 🏆 **{other.display_name}** wins."
        else:
            text = f"🏆 **{me.display_name}** drew first! ({int((time.monotonic() - self.t0) * 1000)} ms)"
        await i.response.edit_message(embed=gem("🤠 QUICK DRAW", text), view=self)

    async def arm(self):
        await asyncio.sleep(random.uniform(2.5, 7))
        if self.over:
            return
        self.live, self.t0 = True, time.monotonic()
        b = self.children[0]
        b.label, b.emoji, b.style = "DRAW!", "🔫", discord.ButtonStyle.success
        try:
            await self.message.edit(embed=gem("🤠 QUICK DRAW", "# DRAW!"), view=self)
        except discord.HTTPException:
            pass

    async def on_timeout(self):
        if self.over:
            return
        self._free()
        self.children[0].disabled = True
        try:
            await self.message.edit(embed=gem("🤠 QUICK DRAW", "Nobody drew. 😴"), view=self)
        except discord.HTTPException:
            pass


async def _qd_start(i, a, b):
    v = QDView(a, b)
    v.message = i.message
    await i.response.edit_message(content=None, embed=gem(
        "🤠 QUICK DRAW", "Wait for the button to turn **green**, then tap it first.\nTap early and you lose!"), view=v)
    v.task = asyncio.create_task(v.arm())


@bot.hybrid_command(name="quickdraw", aliases=["qd"], description="Reaction duel: first to tap after DRAW wins")
@commands.guild_only()
async def qd_cmd(ctx, opponent: discord.Member):
    await challenge(ctx, opponent, "🤠 QUICK DRAW", "Wait for green, tap first. Tapping early loses.", _qd_start)


# ================= 4. ROCK PAPER SCISSORS (best of 3) =================
RPS_BEATS = {"🪨": "✂️", "📄": "🪨", "✂️": "📄"}
RPS_NAMES = {"🪨": "Rock", "📄": "Paper", "✂️": "Scissors"}


class RPSView(SoloView):
    def __init__(self, user):
        super().__init__(user, timeout=90)
        self.me = self.cpu = 0
        self.log = "First to 2 wins. Choose!"
        for e, n in RPS_NAMES.items():
            self.add_item(GameButton(e, label=n, emoji=e))

    def embed(self):
        return gem("🪨📄✂️ ROCK PAPER SCISSORS", f"**You {self.me}** — **Bot {self.cpu}**\n\n{self.log}")

    async def on_pick(self, i, button):
        mine, theirs = button.value, random.choice(list(RPS_BEATS))
        if mine == theirs:
            self.log = f"{mine} vs {theirs}: tie!"
        elif RPS_BEATS[mine] == theirs:
            self.me += 1
            self.log = f"{mine} beats {theirs}: you win the round!"
        else:
            self.cpu += 1
            self.log = f"{theirs} beats {mine}: the bot wins the round."
        if 2 in (self.me, self.cpu):
            self.log += "\n\n" + ("🏆 **You win the match!**" if self.me == 2 else "🤖 **The bot wins the match.**")
            self.lock()
            self.stop()
        await i.response.edit_message(embed=self.embed(), view=self)


@bot.hybrid_command(name="rps", description="Rock Paper Scissors vs the bot (best of 3)")
@commands.guild_only()
async def rps_cmd(ctx):
    v = RPSView(ctx.author)
    v.message = await ctx.send(embed=v.embed(), view=v)


# ================= 5. BLACKJACK =================
def bj_total(hand: list) -> int:
    t = sum(10 if r >= 10 else 11 if r == 1 else r for r, _ in hand)
    aces = sum(1 for r, _ in hand if r == 1)
    while t > 21 and aces:
        t -= 10
        aces -= 1
    return t


def bj_name(card) -> str:
    r, s = card
    return {1: "A", 11: "J", 12: "Q", 13: "K"}.get(r, str(r)) + s


class BlackjackView(SoloView):
    def __init__(self, user):
        super().__init__(user, timeout=90)
        self.deck = [(r, s) for r in range(1, 14) for s in "♠♥♦♣"]
        random.shuffle(self.deck)
        self.p = [self.deck.pop(), self.deck.pop()]
        self.d = [self.deck.pop(), self.deck.pop()]
        self.result = None
        if bj_total(self.p) == 21:
            self.settle()

    def settle(self):
        while bj_total(self.d) < 17 and bj_total(self.p) <= 21:
            self.d.append(self.deck.pop())
        pt, dt = bj_total(self.p), bj_total(self.d)
        if pt > 21:
            self.result = "💥 Bust! You lose."
        elif pt == 21 and len(self.p) == 2 and not (dt == 21 and len(self.d) == 2):
            self.result = "🃏 **Blackjack!** You win!"
        elif dt > 21:
            self.result = "🎉 Dealer busts, you win!"
        elif pt > dt:
            self.result = "🏆 You win!"
        elif pt == dt:
            self.result = "🤝 Push (tie)."
        else:
            self.result = "😔 Dealer wins."
        self.lock()
        self.stop()

    def embed(self):
        hide = self.result is None
        dealer = f"`{bj_name(self.d[0])}` `??`" if hide else " ".join(f"`{bj_name(c)}`" for c in self.d)
        dtot = "?" if hide else bj_total(self.d)
        e = gem("🃏 BLACKJACK", f"**Dealer** ({dtot}): {dealer}\n**You** ({bj_total(self.p)}): "
                + " ".join(f"`{bj_name(c)}`" for c in self.p) + (f"\n\n{self.result}" if self.result else ""))
        return e

    @discord.ui.button(label="Hit", emoji="➕", style=discord.ButtonStyle.primary)
    async def hit(self, i, button):
        self.p.append(self.deck.pop())
        if bj_total(self.p) >= 21:
            self.settle()
        await i.response.edit_message(embed=self.embed(), view=self)

    @discord.ui.button(label="Stand", emoji="✋", style=discord.ButtonStyle.secondary)
    async def stand(self, i, button):
        self.settle()
        await i.response.edit_message(embed=self.embed(), view=self)


@bot.hybrid_command(name="blackjack", aliases=["bj"], description="Play Blackjack against the dealer")
@commands.guild_only()
async def bj_cmd(ctx):
    v = BlackjackView(ctx.author)
    if v.result:
        return await ctx.send(embed=v.embed(), view=v)
    v.message = await ctx.send(embed=v.embed(), view=v)


# ================= 6. LIGHTS OUT (5x5 puzzle) =================
class LightsOut(SoloView):
    def __init__(self, user):
        super().__init__(user, timeout=300)
        self.on, self.moves = [False] * 25, 0
        self.cells = [GameButton(n, label="\u200b", row=n // 5) for n in range(25)]
        while not any(self.on):
            for n in random.sample(range(25), 9):
                self._toggle(n)
        for c in self.cells:
            self.add_item(c)
        self._paint()

    def _toggle(self, n: int):
        r, c = divmod(n, 5)
        for rr, cc in ((r, c), (r - 1, c), (r + 1, c), (r, c - 1), (r, c + 1)):
            if 0 <= rr < 5 and 0 <= cc < 5:
                self.on[rr * 5 + cc] = not self.on[rr * 5 + cc]

    def _paint(self):
        for c in self.cells:
            lit = self.on[c.value]
            c.emoji, c.label = ("💡" if lit else "⬛"), None
            c.style = discord.ButtonStyle.success if lit else discord.ButtonStyle.secondary

    def embed(self, win=False):
        return gem("💡 LIGHTS OUT", "🎉 **All lights off!**" if win else "Tap a tile: it flips itself and its 4 neighbours.\nTurn **every** light off.",
                   f"Moves: {self.moves}")

    async def on_pick(self, i, button):
        self._toggle(button.value)
        self.moves += 1
        self._paint()
        win = not any(self.on)
        if win:
            self.lock()
            self.stop()
        await i.response.edit_message(embed=self.embed(win), view=self)


@bot.hybrid_command(name="lightsout", aliases=["lo"], description="Lights Out puzzle: switch every light off")
@commands.guild_only()
async def lo_cmd(ctx):
    v = LightsOut(ctx.author)
    v.message = await ctx.send(embed=v.embed(), view=v)


# ================= 7. MINESWEEPER (5x5, 5 mines) =================
class MineView(SoloView):
    def __init__(self, user):
        super().__init__(user, timeout=300)
        self.mines, self.seen = None, set()
        self.cells = [GameButton(n, label="?", row=n // 5) for n in range(25)]
        for c in self.cells:
            self.add_item(c)

    def _near(self, n: int) -> int:
        r, c = divmod(n, 5)
        return sum(1 for dr in (-1, 0, 1) for dc in (-1, 0, 1) if (dr or dc)
                   and 0 <= r + dr < 5 and 0 <= c + dc < 5 and (r + dr) * 5 + c + dc in self.mines)

    def embed(self, text=None):
        return gem("💣 MINESWEEPER", text or "Reveal all **20 safe** tiles. Numbers = mines touching that tile (diagonals count).\nThe first tap is always safe.",
                   f"Safe tiles found: {len(self.seen)}/20")

    async def on_pick(self, i, button):
        n = button.value
        if self.mines is None:
            self.mines = set(random.sample([x for x in range(25) if x != n], 5))
        if n in self.mines:
            for c in self.cells:
                if c.value in self.mines:
                    c.emoji, c.label, c.style = "💣", None, discord.ButtonStyle.danger
            self.lock()
            self.stop()
            return await i.response.edit_message(embed=self.embed("💥 **Boom!** You hit a mine."), view=self)
        button.label, button.style, button.disabled = str(self._near(n)), discord.ButtonStyle.success, True
        self.seen.add(n)
        if len(self.seen) == 20:
            self.lock()
            self.stop()
            return await i.response.edit_message(embed=self.embed("🏆 **Cleared!** Every safe tile found."), view=self)
        await i.response.edit_message(embed=self.embed(), view=self)


@bot.hybrid_command(name="mines", aliases=["minesweeper"], description="Minesweeper on a 5x5 button grid")
@commands.guild_only()
async def mines_cmd(ctx):
    v = MineView(ctx.author)
    v.message = await ctx.send(embed=v.embed(), view=v)


# ================= 8. MEMORY MATCH =================
class MemView(SoloView):
    def __init__(self, user):
        super().__init__(user, timeout=300)
        sym = ["🍎", "🍌", "🍇", "🍒", "🍋", "🥝", "🍉", "🍓"] * 2
        random.shuffle(sym)
        self.sym, self.first, self.matched, self.moves, self.busy = sym, None, set(), 0, False
        self.cells = [GameButton(n, label="?", row=n // 4) for n in range(16)]
        for c in self.cells:
            self.add_item(c)

    def embed(self, text=None):
        return gem("🧠 MEMORY MATCH", text or "Flip two tiles. Match all 8 pairs in as few moves as you can.",
                   f"Moves: {self.moves} · Pairs: {len(self.matched) // 2}/8")

    def _show(self, c):
        c.label, c.emoji = None, self.sym[c.value]

    def _hide(self, c):
        c.label, c.emoji, c.style = "?", None, discord.ButtonStyle.secondary

    async def on_pick(self, i, button):
        n = button.value
        if self.busy or n in self.matched or n == self.first:
            return await i.response.defer()
        self._show(button)
        button.style = discord.ButtonStyle.primary
        if self.first is None:
            self.first = n
            return await i.response.edit_message(embed=self.embed(), view=self)
        a, self.first = self.first, None
        self.moves += 1
        other = self.cells[a]
        if self.sym[a] == self.sym[n]:
            self.matched |= {a, n}
            for c in (other, button):
                c.style, c.disabled = discord.ButtonStyle.success, True
            if len(self.matched) == 16:
                self.stop()
                return await i.response.edit_message(embed=self.embed(f"🏆 **Done in {self.moves} moves!**"), view=self)
            return await i.response.edit_message(embed=self.embed(), view=self)
        self.busy = True
        await i.response.edit_message(embed=self.embed("❌ No match…"), view=self)
        await asyncio.sleep(1.2)
        self._hide(other)
        self._hide(button)
        self.busy = False
        await i.edit_original_response(embed=self.embed(), view=self)


@bot.hybrid_command(name="memory", aliases=["match"], description="Memory match: find all 8 pairs")
@commands.guild_only()
async def mem_cmd(ctx):
    v = MemView(ctx.author)
    v.message = await ctx.send(embed=v.embed(), view=v)


# ================= 9. SIMON (sequence memory) =================
SIMON = ["🔴", "🟢", "🔵", "🟡"]


class SimonView(SoloView):
    def __init__(self, user):
        super().__init__(user, timeout=90)
        self.seq, self.pos = [], 0
        for e in SIMON:
            self.add_item(GameButton(e, emoji=e))

    def embed(self, text):
        return gem("🎵 SIMON", text, f"Round {len(self.seq)}/10")

    def _set(self, disabled: bool):
        for c in self.children:
            c.disabled = disabled

    async def next_round(self):
        self.seq.append(random.choice(SIMON))
        self.pos = 0
        self._set(True)
        await self.message.edit(embed=self.embed("👀 Watch the sequence…"), view=self)
        await asyncio.sleep(1)
        for k, e in enumerate(self.seq, 1):
            await self.message.edit(embed=self.embed(f"**{k}.**  {e}"), view=self)
            await asyncio.sleep(0.8)
        self._set(False)
        await self.message.edit(embed=self.embed("🎮 Your turn! Repeat it."), view=self)

    async def on_pick(self, i, button):
        if not self.seq or self.pos >= len(self.seq):
            return await i.response.defer()
        if button.value != self.seq[self.pos]:
            self.lock()
            self.stop()
            return await i.response.edit_message(embed=self.embed(f"❌ Wrong! You cleared **{len(self.seq) - 1}** round(s)."), view=self)
        self.pos += 1
        if self.pos < len(self.seq):
            return await i.response.defer()
        if len(self.seq) >= 10:
            self.lock()
            self.stop()
            return await i.response.edit_message(embed=self.embed("🏆 **Perfect memory!** All 10 rounds cleared."), view=self)
        self._set(True)
        await i.response.edit_message(embed=self.embed("✅ Nice!"), view=self)
        await asyncio.sleep(0.8)
        await self.next_round()


@bot.hybrid_command(name="simon", description="Simon: repeat the growing colour sequence")
@commands.guild_only()
async def simon_cmd(ctx):
    v = SimonView(ctx.author)
    v.message = await ctx.send(embed=v.embed("Get ready…"), view=v)
    await v.next_round()


# ================= 10. TRIVIA (5 questions) =================
TRIVIA = [
    ("What is the capital of Japan?", "Tokyo", ["Kyoto", "Osaka", "Seoul"]),
    ("Which planet is closest to the Sun?", "Mercury", ["Venus", "Mars", "Earth"]),
    ("What is the chemical symbol for gold?", "Au", ["Ag", "Gd", "Go"]),
    ("How many continents are there?", "7", ["5", "6", "8"]),
    ("Which is the largest ocean?", "Pacific", ["Atlantic", "Indian", "Arctic"]),
    ("Who painted the Mona Lisa?", "Leonardo da Vinci", ["Michelangelo", "Raphael", "Picasso"]),
    ("What is the hardest natural substance?", "Diamond", ["Quartz", "Iron", "Topaz"]),
    ("How many sides does a hexagon have?", "6", ["5", "7", "8"]),
    ("Which gas do plants absorb from the air?", "Carbon dioxide", ["Oxygen", "Nitrogen", "Helium"]),
    ("Which is the largest planet in our solar system?", "Jupiter", ["Saturn", "Neptune", "Earth"]),
    ("Which language is discord.py written in?", "Python", ["Java", "Rust", "Go"]),
    ("In which year did humans first land on the Moon?", "1969", ["1959", "1972", "1965"]),
    ("Which is the fastest land animal?", "Cheetah", ["Lion", "Horse", "Leopard"]),
    ("How many bones does an adult human have?", "206", ["186", "212", "256"]),
    ("What is the smallest prime number?", "2", ["0", "1", "3"]),
    ("Which planet is known as the Red Planet?", "Mars", ["Venus", "Jupiter", "Mercury"]),
    ("What is 5 in binary?", "101", ["110", "111", "100"]),
    ("Who wrote Romeo and Juliet?", "William Shakespeare", ["Charles Dickens", "Jane Austen", "Mark Twain"]),
    ("How many minutes are in a day?", "1440", ["1240", "1400", "2400"]),
    ("What is H2O commonly called?", "Water", ["Oxygen", "Hydrogen", "Salt"]),
]


class TriviaView(SoloView):
    def __init__(self, user, q: str, answer: str, wrong: list, n: int):
        super().__init__(user, timeout=20)
        self.q, self.answer, self.n, self.correct = q, answer, n, None
        opts = [answer] + wrong
        random.shuffle(opts)
        for k, o in enumerate(opts):
            self.add_item(GameButton(o, label=o, row=k // 2))

    def embed(self, text=None):
        return gem(f"❓ TRIVIA {self.n}/5", text or f"**{self.q}**", "20 seconds")

    async def on_pick(self, i, button):
        self.correct = button.value == self.answer
        for c in self.children:
            c.disabled = True
            if c.value == self.answer:
                c.style = discord.ButtonStyle.success
        if not self.correct:
            button.style = discord.ButtonStyle.danger
        self.stop()
        await i.response.edit_message(embed=self.embed(f"**{self.q}**\n\n" + ("✅ Correct!" if self.correct else f"❌ It was **{self.answer}**.")), view=self)

    async def on_timeout(self):
        self.lock()  # the command loop shows the time-out text


@bot.hybrid_command(name="trivia", description="5 trivia questions, 20 seconds each")
@commands.guild_only()
async def trivia_cmd(ctx):
    score, msg = 0, None
    for n, (q, a, w) in enumerate(random.sample(TRIVIA, 5), 1):
        v = TriviaView(ctx.author, q, a, w, n)
        if msg is None:
            msg = await ctx.send(embed=v.embed(), view=v)
        else:
            await msg.edit(embed=v.embed(), view=v)
        v.message = msg
        await v.wait()
        if v.correct is None:
            await msg.edit(embed=v.embed(f"**{q}**\n\n⏰ Time's up! It was **{a}**."), view=v)
        score += bool(v.correct)
        await asyncio.sleep(1.8)
    grade = ["😬", "😅", "🙂", "😎", "🔥", "🏆"][score]
    await msg.edit(embed=gem("❓ TRIVIA RESULT", f"{grade} You scored **{score}/5**!"), view=None)


# ================= 11. WOULD YOU RATHER (everyone votes) =================
WYR = [
    ("be able to fly", "be able to breathe underwater"), ("never use social media again", "never watch a movie again"),
    ("always be 10 minutes late", "always be 20 minutes early"), ("have unlimited pizza", "have unlimited ice cream"),
    ("be invisible", "read minds"), ("live in space", "live under the sea"),
    ("have a pet dragon", "have a pet robot"), ("speak every language", "play every instrument"),
    ("only whisper", "only shout"), ("have no internet for a year", "have no music for a year"),
    ("time travel to the past", "time travel to the future"), ("be a famous gamer", "be a famous musician"),
]


class WYRView(discord.ui.View):
    def __init__(self, a: str, b: str):
        super().__init__(timeout=60)
        self.opts, self.votes, self.message = (a, b), {}, None
        self.add_item(GameButton(0, label=a[:80], emoji="🅰️"))
        self.add_item(GameButton(1, label=b[:80], emoji="🅱️"))

    def embed(self, final=False):
        counts = [sum(1 for v in self.votes.values() if v == k) for k in (0, 1)]
        total = sum(counts) or 1
        lines = []
        for k, (o, c) in enumerate(zip(self.opts, counts)):
            filled = round(10 * c / total)
            lines.append(f"{'🅰️' if k == 0 else '🅱️'} **{o}**\n{'🟦' * filled}{'⬜' * (10 - filled)} {c} ({round(100 * c / total)}%)")
        return gem("🤔 WOULD YOU RATHER…", "\n\n".join(lines), "Final results" if final else "Anyone can vote · tap again to change · 60s")

    async def on_pick(self, i, button):
        self.votes[i.user.id] = button.value
        await i.response.edit_message(embed=self.embed(), view=self)

    async def on_timeout(self):
        for c in self.children:
            c.disabled = True
        try:
            await self.message.edit(embed=self.embed(final=True), view=self)
        except (discord.HTTPException, AttributeError):
            pass


@bot.hybrid_command(name="wyr", aliases=["wouldyourather"], description="Would You Rather: the whole channel votes")
@commands.guild_only()
async def wyr_cmd(ctx):
    a, b = random.choice(WYR)
    v = WYRView(a, b)
    v.message = await ctx.send(embed=v.embed(), view=v)


# ================= 12. SLOTS =================
SLOT_SYMS = ["🍒", "🍋", "🍇", "🔔", "💎", "7️⃣"]


@bot.hybrid_command(name="slots", description="Spin the slot machine")
@commands.guild_only()
async def slots_cmd(ctx):
    msg = await ctx.send(embed=gem("🎰 SLOTS", "🔄 | 🔄 | 🔄"))
    reels = [random.choice(SLOT_SYMS) for _ in range(3)]
    for k in range(1, 4):
        await asyncio.sleep(0.7)
        shown = reels[:k] + ["🔄"] * (3 - k)
        await msg.edit(embed=gem("🎰 SLOTS", " | ".join(shown)))
    if len(set(reels)) == 1:
        res = "💰 **JACKPOT!!!**" if reels[0] in ("💎", "7️⃣") else "🎉 **Triple!** Big win!"
    elif len(set(reels)) == 2:
        res = "✨ Nice pair!"
    else:
        res = "💨 No luck. Spin again!"
    await msg.edit(embed=gem("🎰 SLOTS", f"{' | '.join(reels)}\n\n{res}"))


# ================= 13. COIN FLIP =================
@bot.hybrid_command(name="flip", aliases=["coinflip", "cf"], description="Flip a coin (optionally call heads or tails)")
@commands.guild_only()
async def flip_cmd(ctx, call: Optional[str] = None):
    side = random.choice(["Heads", "Tails"])
    text = f"🪙 It landed on **{side}**!"
    if call and call.lower() in ("heads", "tails", "h", "t"):
        won = side.lower().startswith(call.lower()[0])
        text += "\n" + ("✅ You called it!" if won else "❌ Wrong call.")
    await ctx.send(embed=gem("🪙 COIN FLIP", text))


# ================= 14. MAGIC 8-BALL =================
EIGHT = ["It is certain.", "Without a doubt.", "Yes, definitely.", "Most likely.", "Signs point to yes.",
         "Reply hazy, try again.", "Ask again later.", "Better not tell you now.", "Cannot predict now.",
         "Don't count on it.", "My reply is no.", "Very doubtful.", "Outlook not so good."]


@bot.hybrid_command(name="eightball", aliases=["8ball"], description="Ask the magic 8-ball")
@commands.guild_only()
async def eight_cmd(ctx, *, question: str):
    await ctx.send(embed=gem("🎱 MAGIC 8-BALL", f"**Q:** {question[:200]}\n**A:** {random.choice(EIGHT)}"))


# ================= 15. NUMBER GUESS =================
@bot.hybrid_command(name="guess", description="Guess my number from 1 to 100 in 7 tries")
@commands.guild_only()
async def guess_cmd(ctx):
    secret, tries = random.randint(1, 100), 7
    await ctx.send(embed=gem("🔢 NUMBER GUESS", f"{ctx.author.mention}, I'm thinking of a number **1–100**.\n"
                                                f"Type your guesses in chat. You have **{tries}** tries. (`quit` to stop)"))
    chk = lambda m: m.author.id == ctx.author.id and m.channel.id == ctx.channel.id and (
        m.content.strip().isdigit() or m.content.strip().lower() == "quit")
    while tries:
        try:
            m = await bot.wait_for("message", check=chk, timeout=40)
        except asyncio.TimeoutError:
            return await ctx.send(f"⏰ Time's up! It was **{secret}**.")
        if m.content.strip().lower() == "quit":
            return await ctx.send(f"🏳️ It was **{secret}**.")
        g = int(m.content.strip())
        tries -= 1
        if g == secret:
            return await ctx.send(f"🎉 **{g}** is right! {ctx.author.mention} wins with {7 - tries} guess(es).")
        hint = "⬆️ Higher" if g < secret else "⬇️ Lower"
        await ctx.send(f"{hint}! **{tries}** tries left.")
    await ctx.send(f"💀 Out of tries! It was **{secret}**.")


# ================= 16. HANGMAN =================
HANG_WORDS = ["python", "discord", "keyboard", "rocket", "planet", "jungle", "pirate", "dragon", "castle", "island",
              "guitar", "window", "puzzle", "wizard", "thunder", "mystery", "bicycle", "penguin", "volcano", "diamond"]


@bot.hybrid_command(name="hangman", aliases=["hm"], description="Hangman: type letters or the whole word")
@commands.guild_only()
async def hangman_cmd(ctx):
    word, lives, used = random.choice(HANG_WORDS), 6, set()

    def board(note=""):
        shown = " ".join(c.upper() if c in used else "▫️" for c in word)
        return gem("🪢 HANGMAN", f"{shown}\n\n❤️ {'❤️' * lives}{'🖤' * (6 - lives)}\nUsed: {' '.join(sorted(used)).upper() or '—'}\n{note}",
                   "Type a letter or the whole word · quit to stop")

    msg = await ctx.send(embed=board())
    chk = lambda m: m.author.id == ctx.author.id and m.channel.id == ctx.channel.id and m.content.strip().isalpha() and (
        len(m.content.strip()) == 1 or len(m.content.strip()) == len(word) or m.content.strip().lower() == "quit")
    while lives and not all(c in used for c in word):
        try:
            m = await bot.wait_for("message", check=chk, timeout=60)
        except asyncio.TimeoutError:
            return await msg.edit(embed=gem("🪢 HANGMAN", f"⏰ Time's up! The word was **{word}**."))
        t = m.content.strip().lower()
        if t == "quit":
            return await msg.edit(embed=gem("🪢 HANGMAN", f"🏳️ The word was **{word}**."))
        if len(t) == 1:
            if t in used:
                continue
            used.add(t)
            if t not in word:
                lives -= 1
        else:
            if t == word:
                used |= set(word)
                break
            lives -= 1
        await msg.edit(embed=board())
    if lives:
        await msg.edit(embed=gem("🪢 HANGMAN", f"🎉 You got it! The word was **{word}**."))
    else:
        await msg.edit(embed=gem("🪢 HANGMAN", f"💀 Dead! The word was **{word}**."))


# ================= 17. WORDLE =================
WORDLE = ["crane", "pride", "flame", "ghost", "light", "brave", "storm", "plant", "sweet", "train", "dream", "cloud",
          "river", "stone", "sword", "queen", "knife", "tiger", "music", "night", "ocean", "pizza", "robot", "smile",
          "tower", "vivid", "zebra", "magic", "apple", "beach", "candy", "dance", "eagle", "flute", "grape", "honey",
          "igloo", "joker", "koala", "lemon", "mango", "noble", "olive", "piano", "quiet", "radio", "snake", "table",
          "unity", "voice", "water", "young", "bread", "chair", "dozen", "earth", "fresh", "giant", "heart", "juice",
          "laugh", "mouse", "nurse", "paint", "rapid", "shark", "tulip", "wheel"]


def wordle_score(guess: str, answer: str) -> str:
    res, left = ["⬛"] * 5, list(answer)
    for k in range(5):
        if guess[k] == answer[k]:
            res[k] = "🟩"
            left.remove(guess[k])
    for k in range(5):
        if res[k] == "⬛" and guess[k] in left:
            res[k] = "🟨"
            left.remove(guess[k])
    return "".join(res)


@bot.hybrid_command(name="wordle", aliases=["wd"], description="Wordle: guess the 5-letter word in 6 tries")
@commands.guild_only()
async def wordle_cmd(ctx):
    answer, rows = random.choice(WORDLE), []

    def board(note):
        return gem("🟩 WORDLE", "\n".join(rows) + ("\n" if rows else "") + note, f"Guess {len(rows)}/6 · any 5-letter word · quit to stop")

    msg = await ctx.send(embed=board("Type a 5-letter word in chat."))
    chk = lambda m: m.author.id == ctx.author.id and m.channel.id == ctx.channel.id and m.content.strip().isalpha() and (
        len(m.content.strip()) == 5 or m.content.strip().lower() == "quit")
    while len(rows) < 6:
        try:
            m = await bot.wait_for("message", check=chk, timeout=90)
        except asyncio.TimeoutError:
            return await msg.edit(embed=gem("🟩 WORDLE", f"⏰ Time's up! It was **{answer.upper()}**."))
        g = m.content.strip().lower()
        if g == "quit":
            return await msg.edit(embed=gem("🟩 WORDLE", f"🏳️ It was **{answer.upper()}**."))
        rows.append(f"{wordle_score(g, answer)}  `{g.upper()}`")
        if g == answer:
            return await msg.edit(embed=gem("🟩 WORDLE", "\n".join(rows) + f"\n\n🎉 Solved in **{len(rows)}**!"))
        await msg.edit(embed=board("Keep going!"))
    await msg.edit(embed=gem("🟩 WORDLE", "\n".join(rows) + f"\n\n💀 It was **{answer.upper()}**."))


# ================= 18-20. GROUP RACES: first to type it wins =================
async def _race(ctx, title: str, prompt: str, check_text, seconds: int, intro: str):
    if ctx.channel.id in G_CHAN:
        await ctx.send("❌ A race is already running in this channel.")
        return "busy", 0.0
    G_CHAN.add(ctx.channel.id)
    try:
        await ctx.send(embed=gem(title, f"{intro}\n\n{prompt}", f"{seconds} seconds · first correct message wins"))
        t0 = time.monotonic()
        try:
            m = await bot.wait_for("message", timeout=seconds, check=lambda m: (
                not m.author.bot and m.channel.id == ctx.channel.id and check_text(m.content.strip().lower())))
        except asyncio.TimeoutError:
            return None, 0.0
        return m, time.monotonic() - t0
    finally:
        G_CHAN.discard(ctx.channel.id)


SCRAMBLE = ["rocket", "planet", "garden", "monkey", "guitar", "window", "castle", "pirate", "dragon", "silver",
            "bridge", "forest", "orange", "pencil", "turtle", "wizard", "magnet", "violin", "jungle", "puzzle"]


@bot.hybrid_command(name="scramble", aliases=["unscramble"], description="Unscramble the word: first to type it wins")
@commands.guild_only()
async def scramble_cmd(ctx):
    word = random.choice(SCRAMBLE)
    letters = list(word)
    while "".join(letters) == word:
        random.shuffle(letters)
    m, t = await _race(ctx, "🔤 SCRAMBLE", f"# {' '.join(letters).upper()}", lambda s: s == word, 25, "Unscramble the word!")
    if m == "busy":
        return
    if m is None:
        return await ctx.send(f"⌛ Nobody got it. The word was **{word}**.")
    await ctx.send(f"🏆 {m.author.mention} unscrambled **{word}** in **{t:.1f}s**!")


@bot.hybrid_command(name="mathrace", aliases=["mr"], description="Math race: first correct answer wins")
@commands.guild_only()
async def mathrace_cmd(ctx):
    a, b, c = random.randint(6, 19), random.randint(3, 12), random.randint(10, 99)
    expr, ans = random.choice([(f"{a} × {b} + {c}", a * b + c), (f"{c} − {a} × {b}", c - a * b), (f"{a} + {b} + {c}", a + b + c)])
    m, t = await _race(ctx, "🧮 MATH RACE", f"# {expr} = ?", lambda s: s == str(ans), 20, "Solve it (mind the order of operations)!")
    if m == "busy":
        return
    if m is None:
        return await ctx.send(f"⌛ Nobody solved it. The answer was **{ans}**.")
    await ctx.send(f"🏆 {m.author.mention} solved it in **{t:.1f}s**! (**{ans}**)")


TYPE_LINES = ["the quick brown fox jumps over the lazy dog", "never gonna let a good bug go to waste",
              "a bot a day keeps the raiders away", "pack my box with five dozen liquor jugs",
              "slow and steady wins the race", "discord servers are better with friends",
              "the early bird catches the worm", "practice makes progress not perfection"]


@bot.hybrid_command(name="typerace", aliases=["tr"], description="Typing race: first to type the sentence wins")
@commands.guild_only()
async def typerace_cmd(ctx):
    line = random.choice(TYPE_LINES)
    shown = "\u200b".join(line)  # invisible characters: copy-paste won't match, typing will
    m, t = await _race(ctx, "⌨️ TYPE RACE", f"**{shown}**", lambda s: s == line, 40, "Type the sentence exactly (no copy-paste!):")
    if m == "busy":
        return
    if m is None:
        return await ctx.send("⌛ Nobody finished in time.")
    wpm = (len(line) / 5) / (t / 60)
    await ctx.send(f"🏆 {m.author.mention} typed it in **{t:.1f}s** (**{wpm:.0f} WPM**)!")


# ================= GAME LIST =================
GAME_LIST = [
    ("blackout @user", "⚡ Blackout Duel (2p)"), ("tictactoe @user", "❌⭕ Tic-Tac-Toe (2p)"),
    ("connect4 @user", "🔴🟡 Connect Four (2p)"), ("quickdraw @user", "🤠 Quick Draw reaction duel (2p)"),
    ("rps", "🪨📄✂️ Rock Paper Scissors vs bot"), ("blackjack", "🃏 Blackjack"),
    ("lightsout", "💡 Lights Out puzzle"), ("mines", "💣 Minesweeper"), ("memory", "🧠 Memory match"),
    ("simon", "🎵 Simon sequence memory"), ("trivia", "❓ Trivia (5 questions)"),
    ("wyr", "🤔 Would You Rather (everyone votes)"), ("slots", "🎰 Slot machine"), ("flip [heads|tails]", "🪙 Coin flip"),
    ("eightball <question>", "🎱 Magic 8-ball"), ("guess", "🔢 Number guess"), ("hangman", "🪢 Hangman"),
    ("wordle", "🟩 Wordle"), ("scramble", "🔤 Word scramble race"), ("mathrace", "🧮 Math race"),
    ("typerace", "⌨️ Typing race"),
]


# ================================================================
#  ARCADE 2 · 79 more games (100 total) + the special car race
#  New games are prefix commands (a bot can only have 100 slash commands);
#  `/play <game>` launches any of the 100 from slash.
# ================================================================
ARCADE: dict = {}   # name -> (description, category, usage args)
ARCADE_CATS = {
    "classic": ("🏛", "Classic"), "quiz": ("🧠", "Quiz"), "type": ("⌨", "Type Race"),
    "luck": ("🎲", "Luck"), "skill": ("🕹", "Skill"), "duel": ("⚔", "Duels"), "group": ("👥", "Group"),
    "race": ("🏎", "Racing"),
}


def arcade(name: str, desc: str, cat: str, aliases=(), args: str = ""):
    """Register a prefix-only game command and remember it for the games menu and /play."""
    def deco(fn):
        fn = commands.guild_only()(fn)
        c = bot.command(name=name, aliases=list(aliases), help=desc)(fn)
        ARCADE[name] = (desc, cat, args)
        return c
    return deco


def _flag(code: str) -> str:
    return "".join(chr(0x1F1E6 + ord(ch) - 65) for ch in code)


def _plain(s: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFD", s.lower()) if unicodedata.category(c) != "Mn").strip()


# ---------------------------------------------------------------- quiz engine
class QuizView(discord.ui.View):
    """One multiple-choice question. Solo: first press decides. Duel: first CORRECT press wins the point."""
    def __init__(self, players, title, q, answer, wrong, n, total, secs=20):
        super().__init__(timeout=secs)
        self.players, self.title, self.q, self.answer = players, title, q, answer
        self.n, self.total, self.secs = n, total, secs
        self.winner, self.out, self.message = None, set(), None
        opts = [answer] + list(wrong)[:3]
        random.shuffle(opts)
        for k, o in enumerate(opts):
            self.add_item(GameButton(o, label=str(o)[:80], row=k // 2))

    def embed(self, text=None):
        return gem(f"{self.title} {self.n}/{self.total}", text or f"**{self.q}**", f"{self.secs} seconds")

    async def interaction_check(self, i: discord.Interaction) -> bool:
        if i.user.id not in (p.id for p in self.players):
            await i.response.send_message("That's not your game. Start your own!", ephemeral=True)
            return False
        if i.user.id in self.out:
            await i.response.send_message("You already answered this one.", ephemeral=True)
            return False
        return True

    def _reveal(self):
        for c in self.children:
            c.disabled = True
            if c.value == self.answer:
                c.style = discord.ButtonStyle.success

    async def on_pick(self, i, button):
        if button.value == self.answer:
            self.winner = i.user
            self._reveal()
            self.stop()
            return await i.response.edit_message(
                embed=self.embed(f"**{self.q}**\n\n✅ {i.user.display_name} got it: **{self.answer}**"), view=self)
        self.out.add(i.user.id)
        button.disabled, button.style = True, discord.ButtonStyle.danger
        if len(self.out) >= len(self.players):
            self._reveal()
            self.stop()
            return await i.response.edit_message(embed=self.embed(f"**{self.q}**\n\n❌ It was **{self.answer}**."), view=self)
        await i.response.edit_message(
            embed=self.embed(f"**{self.q}**\n\n❌ {i.user.display_name} missed. Someone else can still answer!"), view=self)

    async def on_timeout(self):
        for c in self.children:
            c.disabled = True


async def run_quiz(ctx, title: str, gen, rounds: int = 5, players=None, secs: int = 20, msg=None):
    players = players or [ctx.author]
    score = {p.id: 0 for p in players}
    try:
        for n in range(1, rounds + 1):
            q, a, w = gen()
            v = QuizView(players, title, q, a, w, n, rounds, secs)
            if msg is None:
                msg = await ctx.send(embed=v.embed(), view=v)
            else:
                await msg.edit(content=None, embed=v.embed(), view=v)
            v.message = msg
            await v.wait()
            if v.winner is not None:
                score[v.winner.id] += 1
            elif len(v.out) < len(players):
                v._reveal()
                await msg.edit(embed=v.embed(f"**{q}**\n\n⏰ Time's up! It was **{a}**."), view=v)
            await asyncio.sleep(1.6)
        if len(players) == 1:
            s = score[players[0].id]
            grade = "🏆" if s == rounds else "🔥" if s >= rounds * 0.8 else "😎" if s >= rounds * 0.6 else "🙂" if s >= rounds * 0.4 else "😅"
            return await msg.edit(embed=gem(f"{title} RESULT", f"{grade} You scored **{s}/{rounds}**!"), view=None)
        a, b = players
        sa, sb = score[a.id], score[b.id]
        res = "🤝 Draw!" if sa == sb else f"🏆 **{(a if sa > sb else b).display_name}** wins!"
        await msg.edit(embed=gem(f"{title} RESULT", f"**{a.display_name}** {sa} — {sb} **{b.display_name}**\n\n{res}"), view=None)
    finally:
        for p in players:
            G_BUSY.discard(p.id)


def dict_gen(pairs: list, qfmt: str):
    """Question about a key whose answer is the value; wrong answers come from the other values."""
    bag = []

    def gen():
        nonlocal bag
        if not bag:
            bag = random.sample(pairs, len(pairs))
        k, v = bag.pop()
        others = list({x[1] for x in pairs if x[1] != v})
        return qfmt.format(k), v, random.sample(others, 3)
    return gen


def list_gen(items: list):
    """Hand-written (question, answer, wrong-list) items, never repeating until the pool is used."""
    bag = []

    def gen():
        nonlocal bag
        if not bag:
            bag = random.sample(items, len(items))
        return bag.pop()
    return gen


def _near(ans: int, lo: int = 1) -> list:
    pool = [ans + d for d in (-10, -5, -3, -2, -1, 1, 2, 3, 5, 10) if ans + d >= lo]
    return [str(x) for x in random.sample(pool, 3)]


def _reg_quiz(name, title, desc, gen, aliases=(), rounds=5):
    @arcade(name, desc, "quiz", aliases)
    async def _cmd(ctx):
        await run_quiz(ctx, title, gen, rounds)


# ---------------------------------------------------------------- quiz data
CAPITALS = [("France", "Paris"), ("Japan", "Tokyo"), ("Italy", "Rome"), ("Spain", "Madrid"), ("Germany", "Berlin"),
            ("Egypt", "Cairo"), ("Canada", "Ottawa"), ("Australia", "Canberra"), ("Brazil", "Brasília"),
            ("India", "New Delhi"), ("China", "Beijing"), ("Russia", "Moscow"), ("Mexico", "Mexico City"),
            ("Argentina", "Buenos Aires"), ("Turkey", "Ankara"), ("Greece", "Athens"), ("Portugal", "Lisbon"),
            ("Norway", "Oslo"), ("Sweden", "Stockholm"), ("Poland", "Warsaw"), ("Kenya", "Nairobi"),
            ("Thailand", "Bangkok"), ("Vietnam", "Hanoi"), ("South Korea", "Seoul"), ("Peru", "Lima"),
            ("Chile", "Santiago"), ("Cuba", "Havana"), ("Ireland", "Dublin"), ("Austria", "Vienna"),
            ("Pakistan", "Islamabad"), ("Saudi Arabia", "Riyadh"), ("Nigeria", "Abuja"), ("Morocco", "Rabat"),
            ("Finland", "Helsinki"), ("Switzerland", "Bern"), ("Netherlands", "Amsterdam"), ("Belgium", "Brussels"),
            ("Denmark", "Copenhagen"), ("Hungary", "Budapest"), ("Indonesia", "Jakarta")]

FLAG_CODES = [("FR", "France"), ("JP", "Japan"), ("IT", "Italy"), ("ES", "Spain"), ("DE", "Germany"),
              ("GB", "United Kingdom"), ("US", "United States"), ("CA", "Canada"), ("BR", "Brazil"), ("IN", "India"),
              ("CN", "China"), ("RU", "Russia"), ("MX", "Mexico"), ("AR", "Argentina"), ("TR", "Turkey"),
              ("GR", "Greece"), ("PT", "Portugal"), ("NO", "Norway"), ("SE", "Sweden"), ("PL", "Poland"),
              ("KR", "South Korea"), ("AU", "Australia"), ("EG", "Egypt"), ("ZA", "South Africa"), ("NG", "Nigeria"),
              ("IE", "Ireland"), ("CH", "Switzerland"), ("NL", "Netherlands"), ("BE", "Belgium"), ("PK", "Pakistan"),
              ("SA", "Saudi Arabia"), ("TH", "Thailand"), ("VN", "Vietnam"), ("ID", "Indonesia"), ("CL", "Chile"),
              ("CU", "Cuba"), ("KE", "Kenya"), ("FI", "Finland"), ("DK", "Denmark"), ("AT", "Austria")]
FLAGS = [(_flag(c), n) for c, n in FLAG_CODES]

ANIMAL_SOUNDS = [("🐄", "Moo"), ("🐶", "Woof"), ("🐱", "Meow"), ("🐑", "Baa"), ("🐷", "Oink"), ("🐴", "Neigh"),
                 ("🦆", "Quack"), ("🐸", "Ribbit"), ("🦁", "Roar"), ("🐍", "Hiss"), ("🐝", "Buzz"), ("🐺", "Howl"),
                 ("🐔", "Cluck"), ("🦉", "Hoot"), ("🐘", "Trumpet"), ("🐦", "Tweet")]

ANIMALS = [("🦊", "Fox"), ("🐼", "Panda"), ("🦒", "Giraffe"), ("🐧", "Penguin"), ("🦘", "Kangaroo"), ("🐨", "Koala"),
           ("🦓", "Zebra"), ("🐙", "Octopus"), ("🦋", "Butterfly"), ("🐢", "Turtle"), ("🦈", "Shark"),
           ("🐬", "Dolphin"), ("🦅", "Eagle"), ("🦜", "Parrot"), ("🐘", "Elephant"), ("🦏", "Rhino"),
           ("🦔", "Hedgehog"), ("🦩", "Flamingo"), ("🐊", "Crocodile"), ("🦥", "Sloth"), ("🦦", "Otter")]

SPACE_Q = [
    ("Which planet is the Red Planet?", "Mars", ["Venus", "Jupiter", "Mercury"]),
    ("Largest planet in our solar system?", "Jupiter", ["Saturn", "Neptune", "Earth"]),
    ("Which planet has the most famous rings?", "Saturn", ["Mars", "Mercury", "Venus"]),
    ("Closest planet to the Sun?", "Mercury", ["Venus", "Earth", "Mars"]),
    ("What is our galaxy called?", "Milky Way", ["Andromeda", "Triangulum", "Whirlpool"]),
    ("A star's giant death explosion is a…", "Supernova", ["Nebula", "Quasar", "Comet"]),
    ("First person to walk on the Moon?", "Neil Armstrong", ["Buzz Aldrin", "Yuri Gagarin", "John Glenn"]),
    ("First human in space?", "Yuri Gagarin", ["Neil Armstrong", "Alan Shepard", "Buzz Aldrin"]),
    ("Which planet has the Great Red Spot?", "Jupiter", ["Mars", "Saturn", "Neptune"]),
    ("Which planet spins tilted on its side?", "Uranus", ["Neptune", "Saturn", "Mars"]),
    ("Hottest planet in the solar system?", "Venus", ["Mercury", "Mars", "Jupiter"]),
    ("How many planets orbit the Sun?", "8", ["7", "9", "10"]),
    ("The Sun is a…", "Star", ["Planet", "Comet", "Moon"]),
    ("What force keeps planets in orbit?", "Gravity", ["Magnetism", "Friction", "Inertia"]),
    ("Earth's natural satellite is…", "The Moon", ["Phobos", "Titan", "Europa"]),
]

ELEMENTS = [("H", "Hydrogen"), ("He", "Helium"), ("Li", "Lithium"), ("C", "Carbon"), ("N", "Nitrogen"), ("O", "Oxygen"),
            ("Na", "Sodium"), ("Mg", "Magnesium"), ("Al", "Aluminium"), ("Si", "Silicon"), ("P", "Phosphorus"),
            ("S", "Sulfur"), ("Cl", "Chlorine"), ("K", "Potassium"), ("Ca", "Calcium"), ("Fe", "Iron"),
            ("Cu", "Copper"), ("Zn", "Zinc"), ("Ag", "Silver"), ("Au", "Gold"), ("Hg", "Mercury"), ("Pb", "Lead"),
            ("Sn", "Tin"), ("Ne", "Neon"), ("Ar", "Argon"), ("U", "Uranium")]

MORSE = {"A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.", "G": "--.", "H": "....", "I": "..",
         "J": ".---", "K": "-.-", "L": ".-..", "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-",
         "R": ".-.", "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-", "Y": "-.--", "Z": "--.."}

ZODIAC = [("March 25", "♈ Aries"), ("April 28", "♉ Taurus"), ("June 5", "♊ Gemini"), ("July 10", "♋ Cancer"),
          ("August 8", "♌ Leo"), ("September 1", "♍ Virgo"), ("October 5", "♎ Libra"), ("November 10", "♏ Scorpio"),
          ("December 10", "♐ Sagittarius"), ("January 5", "♑ Capricorn"), ("February 5", "♒ Aquarius"),
          ("March 5", "♓ Pisces")]

TRUEFALSE = [
    ("The Great Wall of China is visible from the Moon with the naked eye.", False),
    ("Adult humans have 206 bones.", True), ("Lightning never strikes the same place twice.", False),
    ("A tomato is botanically a fruit.", True), ("Sharks are mammals.", False),
    ("Water boils at 100°C at sea level.", True), ("The Sahara is the largest desert on Earth.", False),
    ("Octopuses have three hearts.", True), ("Gold is denser than silver.", True), ("Spiders are insects.", False),
    ("The Pacific is the largest ocean.", True), ("Mount Everest is in the Andes.", False),
    ("Sound travels faster than light.", False), ("Bats are blind.", False), ("Honey can last for thousands of years.", True),
    ("Venus is the closest planet to the Sun.", False), ("Python is a programming language.", True),
    ("A group of crows is called a murder.", True), ("Humans only use 10% of their brains.", False),
    ("Goldfish only remember things for 3 seconds.", False), ("The Earth orbits the Sun.", True),
    ("Diamonds are made of carbon.", True),
]

ODD_GROUPS = {
    "fruit": ["apple", "banana", "grape", "mango", "pear", "cherry", "peach"],
    "animal": ["lion", "tiger", "wolf", "zebra", "eagle", "horse", "panda"],
    "vehicle": ["car", "bus", "train", "plane", "bike", "truck", "boat"],
    "color": ["red", "blue", "green", "yellow", "purple", "orange", "pink"],
    "planet": ["mars", "venus", "earth", "saturn", "jupiter", "neptune"],
    "instrument": ["piano", "guitar", "violin", "drum", "flute", "harp", "trumpet"],
    "country": ["france", "japan", "brazil", "egypt", "canada", "india", "spain"],
    "tool": ["hammer", "saw", "drill", "wrench", "pliers", "chisel"],
    "sport": ["soccer", "tennis", "golf", "boxing", "rugby", "cricket", "hockey"],
}

SYNONYMS = [("happy", "joyful"), ("big", "large"), ("fast", "quick"), ("smart", "clever"), ("sad", "unhappy"),
            ("begin", "start"), ("tiny", "small"), ("angry", "mad"), ("brave", "courageous"), ("rich", "wealthy"),
            ("error", "mistake"), ("silent", "quiet"), ("strong", "powerful"), ("tired", "exhausted"),
            ("hard", "difficult"), ("choose", "select"), ("huge", "enormous"), ("calm", "peaceful"),
            ("shut", "close"), ("buy", "purchase")]
ANTONYMS = [("hot", "cold"), ("up", "down"), ("happy", "sad"), ("fast", "slow"), ("light", "dark"), ("big", "small"),
            ("open", "closed"), ("early", "late"), ("hard", "soft"), ("strong", "weak"), ("rich", "poor"),
            ("full", "empty"), ("old", "new"), ("true", "false"), ("love", "hate"), ("day", "night"),
            ("win", "lose"), ("push", "pull"), ("inside", "outside"), ("clean", "dirty")]

SPELLING = [("necessary", ["neccessary", "necesary", "neccesary"]), ("definitely", ["definately", "definitly", "defanitely"]),
            ("separate", ["seperate", "separete", "seprate"]), ("receive", ["recieve", "receeve", "receve"]),
            ("embarrass", ["embarass", "embarrasss", "emberrass"]), ("occurrence", ["occurence", "ocurrence", "occurance"]),
            ("accommodate", ["acommodate", "accomodate", "acommadate"]), ("rhythm", ["rythm", "rhythem", "rhytm"]),
            ("calendar", ["calender", "calandar", "calander"]), ("friend", ["freind", "frend", "firend"]),
            ("beautiful", ["beutiful", "beautifull", "buetiful"]), ("government", ["goverment", "govenment", "governmant"]),
            ("restaurant", ["restarant", "resturant", "restaraunt"]), ("library", ["libary", "librery", "liberry"]),
            ("believe", ["beleive", "belive", "beleave"]), ("tomorrow", ["tomorow", "tommorow", "tomorrw"]),
            ("interesting", ["intresting", "interesing", "interresting"]), ("environment", ["enviroment", "environmant", "enviornment"]),
            ("language", ["langauge", "languege", "langage"]), ("probably", ["probly", "probabley", "prbably"])]

EMOJI_MOVIES = [("🦁👑", "The Lion King"), ("🧊👸", "Frozen"), ("🐠🔍", "Finding Nemo"), ("🕷🧑", "Spider-Man"),
                ("🦇🧑", "Batman"), ("🚢🧊❤", "Titanic"), ("🧙💍", "The Lord of the Rings"), ("🤖❤🌱", "WALL-E"),
                ("👻🚫", "Ghostbusters"), ("🦖🏝", "Jurassic Park"), ("⚡👓🧙", "Harry Potter"), ("🐀👨‍🍳", "Ratatouille"),
                ("🏠🎈👴", "Up"), ("🤠🧸", "Toy Story"), ("🧞🪔", "Aladdin"), ("🦈🌊", "Jaws"),
                ("👽📞🏠", "E.T."), ("🐼🥋", "Kung Fu Panda"), ("🍫🏭", "Charlie and the Chocolate Factory"),
                ("🏴‍☠️🦜", "Pirates of the Caribbean")]

CODING_Q = [
    ("Which language runs natively in web browsers?", "JavaScript", ["Python", "C++", "Rust"]),
    ("What does HTML stand for?", "HyperText Markup Language", ["High Text Machine Language", "Hyper Tool Multi Language", "Home Text Markup Language"]),
    ("What does CPU stand for?", "Central Processing Unit", ["Computer Personal Unit", "Central Program Utility", "Core Processing Unit"]),
    ("Which keyword defines a function in Python?", "def", ["func", "fn", "define"]),
    ("Which symbol starts a comment in Python?", "#", ["//", "--", "/*"]),
    ("What is Git used for?", "Version control", ["Image editing", "Web hosting", "Databases"]),
    ("How many symbols does binary use?", "2", ["8", "10", "16"]),
    ("What does RAM stand for?", "Random Access Memory", ["Read And Move", "Rapid Application Memory", "Run Aloud Memory"]),
    ("SQL is used to…", "Query databases", ["Draw graphics", "Compress files", "Send emails"]),
    ("What does API stand for?", "Application Programming Interface", ["Applied Program Internet", "Automated Process Integration", "Advanced Protocol Interface"]),
    ("What does print(2 ** 3) show in Python?", "8", ["6", "5", "9"]),
    ("Which data structure is first-in, first-out?", "Queue", ["Stack", "Tree", "Graph"]),
    ("What does len('bot') return?", "3", ["2", "4", "1"]),
    ("What does HTTP stand for?", "HyperText Transfer Protocol", ["High Transfer Text Process", "Hyper Terminal Tool Protocol", "Home Tool Transfer Protocol"]),
    ("Which of these is a Python web framework?", "Django", ["Laravel", "Rails", "Spring"]),
    ("discord.py is a library for making…", "Discord bots", ["Websites", "Game engines", "Spreadsheets"]),
]

CONTINENTS = [("Brazil", "South America"), ("Egypt", "Africa"), ("Japan", "Asia"), ("France", "Europe"), ("Canada", "North America"),
              ("Australia", "Oceania"), ("India", "Asia"), ("Kenya", "Africa"), ("Peru", "South America"), ("Norway", "Europe"),
              ("Mexico", "North America"), ("Thailand", "Asia"), ("Nigeria", "Africa"), ("Chile", "South America"),
              ("Italy", "Europe"), ("New Zealand", "Oceania"), ("Vietnam", "Asia"), ("Argentina", "South America"),
              ("Morocco", "Africa"), ("Cuba", "North America")]

HISTORY_Q = [
    ("In which year did World War II end?", "1945", ["1939", "1950", "1944"]),
    ("Who was the first President of the USA?", "George Washington", ["Abraham Lincoln", "Thomas Jefferson", "John Adams"]),
    ("Which empire built the Colosseum?", "Roman Empire", ["Greek Empire", "Ottoman Empire", "Persian Empire"]),
    ("The Great Fire of London happened in…", "1666", ["1616", "1688", "1706"]),
    ("Who sailed across the Atlantic to the Americas in 1492?", "Christopher Columbus", ["Vasco da Gama", "Marco Polo", "Ferdinand Magellan"]),
    ("The Berlin Wall fell in…", "1989", ["1979", "1991", "1985"]),
    ("Which civilization built Machu Picchu?", "Inca", ["Aztec", "Maya", "Olmec"]),
    ("The French Revolution began in…", "1789", ["1776", "1804", "1815"]),
    ("Who led India's non-violent independence movement?", "Mahatma Gandhi", ["Jawaharlal Nehru", "Subhas Chandra Bose", "Bhagat Singh"]),
    ("Which ancient wonder stood in Egypt?", "Great Pyramid of Giza", ["Hanging Gardens of Babylon", "Colossus of Rhodes", "Temple of Artemis"]),
    ("Who painted the Mona Lisa?", "Leonardo da Vinci", ["Michelangelo", "Raphael", "Vincent van Gogh"]),
    ("India gained independence in…", "1947", ["1950", "1942", "1930"]),
    ("Which ship sank on its maiden voyage in 1912?", "Titanic", ["Bismarck", "Mayflower", "Endeavour"]),
    ("Who invented the telephone?", "Alexander Graham Bell", ["Thomas Edison", "Nikola Tesla", "Guglielmo Marconi"]),
    ("The Industrial Revolution began in…", "Great Britain", ["France", "Germany", "Russia"]),
    ("Humans first landed on the Moon in…", "1969", ["1959", "1972", "1965"]),
]

SCIENCE_Q = [
    ("What gas do plants absorb from the air?", "Carbon dioxide", ["Oxygen", "Nitrogen", "Hydrogen"]),
    ("What is the chemical formula of water?", "H₂O", ["CO₂", "O₂", "HO"]),
    ("How many bones does an adult human have?", "206", ["198", "212", "300"]),
    ("Hardest natural substance?", "Diamond", ["Gold", "Quartz", "Iron"]),
    ("The powerhouse of the cell is the…", "Mitochondria", ["Nucleus", "Ribosome", "Chloroplast"]),
    ("Which blood cells carry oxygen?", "Red blood cells", ["White blood cells", "Platelets", "Plasma"]),
    ("Boiling point of water in °C?", "100", ["90", "110", "212"]),
    ("Which organ pumps blood around the body?", "Heart", ["Liver", "Lungs", "Kidney"]),
    ("Largest organ of the human body?", "Skin", ["Liver", "Heart", "Brain"]),
    ("A dolphin is a…", "Mammal", ["Fish", "Reptile", "Amphibian"]),
    ("Which force pulls objects toward Earth?", "Gravity", ["Friction", "Magnetism", "Tension"]),
    ("Freezing point of water in °F?", "32", ["0", "12", "100"]),
    ("Which vitamin do we make from sunlight?", "Vitamin D", ["Vitamin C", "Vitamin A", "Vitamin B12"]),
    ("Closest star to Earth?", "The Sun", ["Proxima Centauri", "Sirius", "Polaris"]),
    ("Sound cannot travel through…", "A vacuum", ["Water", "Steel", "Air"]),
    ("Which metal is liquid at room temperature?", "Mercury", ["Iron", "Lead", "Copper"]),
]

CURRENCIES = [("India", "Rupee"), ("United States", "Dollar"), ("Japan", "Yen"), ("United Kingdom", "Pound"),
              ("Germany", "Euro"), ("Russia", "Ruble"), ("China", "Yuan"), ("Mexico", "Peso"), ("Brazil", "Real"),
              ("South Korea", "Won"), ("Turkey", "Lira"), ("Switzerland", "Franc"), ("Sweden", "Krona"),
              ("South Africa", "Rand"), ("Thailand", "Baht"), ("Saudi Arabia", "Riyal"), ("Poland", "Zloty"),
              ("Vietnam", "Dong"), ("Indonesia", "Rupiah"), ("Nigeria", "Naira")]

HELLOS = [("Bonjour", "French"), ("Hola", "Spanish"), ("Ciao", "Italian"), ("Hallo", "German"), ("Konnichiwa", "Japanese"),
          ("Namaste", "Hindi"), ("Annyeong", "Korean"), ("Olá", "Portuguese"), ("Privet", "Russian"), ("Merhaba", "Turkish"),
          ("Marhaba", "Arabic"), ("Ni hao", "Chinese"), ("Hej", "Swedish"), ("Sawubona", "Zulu"), ("Jambo", "Swahili"),
          ("Sawasdee", "Thai")]


# ---------------------------------------------------------------- quiz generators
def _roman(n: int) -> str:
    out = ""
    for v, s in ((100, "C"), (90, "XC"), (50, "L"), (40, "XL"), (10, "X"), (9, "IX"), (5, "V"), (4, "IV"), (1, "I")):
        while n >= v:
            out, n = out + s, n - v
    return out


def gen_roman():
    n = random.randint(4, 99)
    return f"What number is **{_roman(n)}**?", str(n), _near(n)


def gen_binary():
    n = random.randint(3, 63)
    return f"Binary `{bin(n)[2:]}` equals what in decimal?", str(n), _near(n)


def gen_hex():
    n = random.randint(16, 255)
    return f"Hex `0x{n:X}` equals what in decimal?", str(n), _near(n)


def gen_morse():
    k = random.choice(list(MORSE))
    return f"Which letter is `{MORSE[k]}` in Morse code?", k, random.sample([x for x in MORSE if x != k], 3)


def gen_truefalse():
    s, v = random.choice(TRUEFALSE)
    return f"True or false?\n**{s}**", ("True" if v else "False"), ["False" if v else "True"]


def gen_odd():
    a, b = random.sample(list(ODD_GROUPS), 2)
    three, odd = random.sample(ODD_GROUPS[a], 3), random.choice(ODD_GROUPS[b])
    return "Which one does **not** belong?", odd.title(), [x.title() for x in three]


def gen_pattern():
    kind = random.choice(("add", "mul", "sq", "fib", "alt"))
    if kind == "add":
        s, d = random.randint(1, 20), random.randint(2, 9)
        seq = [s + d * k for k in range(6)]
    elif kind == "mul":
        s, m = random.randint(1, 4), random.choice((2, 3))
        seq = [s * m ** k for k in range(6)]
    elif kind == "sq":
        s = random.randint(1, 6)
        seq = [(s + k) ** 2 for k in range(6)]
    elif kind == "fib":
        a, b = random.randint(1, 5), random.randint(1, 5)
        seq = [a, b]
        while len(seq) < 6:
            seq.append(seq[-1] + seq[-2])
    else:
        s = random.randint(1, 9)
        seq = [s, s + 2, s + 3, s + 5, s + 6, s + 8]  # +2, +1, +2, +1 …
    ans = seq[5]
    return f"What comes next?\n**{', '.join(map(str, seq[:5]))}, ?**", str(ans), _near(ans)


def gen_mathquiz():
    op = random.choice("+-*/")
    if op == "+":
        a, b = random.randint(20, 99), random.randint(20, 99)
        ans, txt = a + b, f"{a} + {b}"
    elif op == "-":
        a, b = random.randint(50, 150), random.randint(10, 49)
        ans, txt = a - b, f"{a} − {b}"
    elif op == "*":
        a, b = random.randint(6, 15), random.randint(4, 12)
        ans, txt = a * b, f"{a} × {b}"
    else:
        b = random.randint(3, 12)
        ans = random.randint(4, 15)
        txt = f"{b * ans} ÷ {b}"
    return f"**{txt}** = ?", str(ans), _near(ans)


def gen_spelling():
    word, wrongs = random.choice(SPELLING)
    return "Which spelling is **correct**?", word, wrongs


def gen_movie():
    e, t = random.choice(EMOJI_MOVIES)
    others = [x[1] for x in EMOJI_MOVIES if x[1] != t]
    return f"Which movie is this?\n# {e}", t, random.sample(others, 3)


_reg_quiz("capitals", "🏙 CAPITALS", "Name the capital city (5 questions)", dict_gen(CAPITALS, "What is the capital of **{}**?"), ("capital",))
_reg_quiz("flags", "🚩 FLAGS", "Which country has this flag?", dict_gen(FLAGS, "Which country is this?\n# {}"))
_reg_quiz("animalsound", "🐮 ANIMAL SOUNDS", "What sound does the animal make?", dict_gen(ANIMAL_SOUNDS, "What sound does {} make?"), ("sounds",))
_reg_quiz("whatanimal", "🦊 NAME THE ANIMAL", "Name the animal from its emoji", dict_gen(ANIMALS, "Which animal is this?\n# {}"), ("animals",))
_reg_quiz("space", "🪐 SPACE QUIZ", "Planets, stars and space trivia", list_gen(SPACE_Q))
_reg_quiz("elements", "⚗ ELEMENTS", "Which element has this chemical symbol?", dict_gen(ELEMENTS, "Which element has the symbol **{}**?"), ("periodic",))
_reg_quiz("roman", "🏛 ROMAN NUMERALS", "Read the Roman numeral", gen_roman, ("romannumerals",))
_reg_quiz("binary", "💾 BINARY", "Convert binary to decimal", gen_binary, ("bin",))
_reg_quiz("hexquiz", "🔣 HEX", "Convert hex to decimal", gen_hex, ("hex",))
_reg_quiz("morse", "📡 MORSE", "Decode Morse code letters", gen_morse)
_reg_quiz("zodiac", "🔮 ZODIAC", "Which star sign matches the birthday?", dict_gen(ZODIAC, "Which star sign is someone born on **{}**?"), ("starsign",))
_reg_quiz("truefalse", "✅ TRUE OR FALSE", "True or false facts", gen_truefalse, ("tf",), rounds=6)
_reg_quiz("oddone", "🧩 ODD ONE OUT", "Spot the one that does not belong", gen_odd, ("odd",))
_reg_quiz("pattern", "🔢 PATTERN", "Find the next number in the pattern", gen_pattern, ("sequence",))
_reg_quiz("synonym", "📖 SYNONYMS", "Pick the word with the same meaning", dict_gen(SYNONYMS, "Which word means the same as **{}**?"), ("syn",))
_reg_quiz("antonym", "🔄 ANTONYMS", "Pick the opposite word", dict_gen(ANTONYMS, "What is the opposite of **{}**?"), ("opposite",))
_reg_quiz("spelling", "✍ SPELLING BEE", "Pick the correct spelling", gen_spelling, ("spell",))
_reg_quiz("emojimovie", "🎬 EMOJI MOVIES", "Guess the movie from emojis", gen_movie, ("movie",))
_reg_quiz("coding", "💻 CODING QUIZ", "Programming and tech trivia", list_gen(CODING_Q), ("tech",))
_reg_quiz("continent", "🌍 CONTINENTS", "Which continent is the country in?", dict_gen(CONTINENTS, "Which continent is **{}** in?"))
_reg_quiz("mathquiz", "➗ MATH QUIZ", "Quick maths with 4 choices", gen_mathquiz, ("mq",))
_reg_quiz("historyquiz", "📜 HISTORY", "History trivia", list_gen(HISTORY_Q), ("hq",))
_reg_quiz("science", "🔬 SCIENCE", "Science trivia", list_gen(SCIENCE_Q), ("sci",))
_reg_quiz("currency", "💱 CURRENCIES", "Which currency does the country use?", dict_gen(CURRENCIES, "What currency does **{}** use?"), ("money",))
_reg_quiz("hello", "👋 HELLO WORLD", "Which language is this greeting?", dict_gen(HELLOS, "Which language says **{}**?"), ("greeting",))


# ================================================================ TYPE RACES (16) · first to type it wins
def _reg_race(name, title, desc, gen, secs=25, aliases=()):
    """gen() -> (big prompt text, accepted answers (list of str), intro line)."""
    @arcade(name, desc, "type", aliases)
    async def _cmd(ctx):
        prompt, answers, intro = gen()
        ok = {_plain(str(a)) for a in answers}
        m, t = await _race(ctx, title, prompt, lambda s: _plain(s) in ok, secs, intro)
        if m == "busy":
            return
        if m is None:
            return await ctx.send(f"⌛ Nobody got it. The answer was **{answers[0]}**.")
        await ctx.send(f"🏆 {m.author.mention} got **{answers[0]}** in **{t:.1f}s**!")


RACE_WORDS = ["rocket", "planet", "garden", "monkey", "guitar", "window", "castle", "pirate", "dragon", "silver",
              "bridge", "forest", "orange", "pencil", "turtle", "wizard", "magnet", "violin", "jungle", "puzzle",
              "thunder", "diamond", "kitchen", "journey", "mystery", "network", "library", "freedom"]
RACE_ANIMALS = ["elephant", "giraffe", "penguin", "dolphin", "kangaroo", "octopus", "crocodile", "flamingo",
                "hedgehog", "squirrel", "leopard", "buffalo", "gorilla", "peacock", "lobster", "panther"]
ACRONYM_WORDS = ["Super", "Happy", "Brave", "Quick", "Mighty", "Rapid", "Silent", "Golden", "Dancing", "Flying",
                 "Cosmic", "Lucky", "Wild", "Frozen", "Electric", "Crazy", "Tiny", "Giant", "Clever", "Fierce"]


def g_reverse():
    w = random.choice(RACE_WORDS)
    return f"# {w.upper()}", [w[::-1]], "Type it **backwards**!"


def g_retype():
    s = "".join(random.choices("abcdefghjkmnpqrstuvwxyz23456789", k=6))
    return f"# `{s.upper()}`", [s], "Type the code (any case)!"


def g_missing():
    w = random.choice(RACE_WORDS)
    k = random.randrange(len(w))
    return f"# {w[:k].upper()}**_**{w[k + 1:].upper()}", [w[k]], "Which letter is missing? Type just the letter!"


def g_vowels():
    w = " ".join(random.sample(RACE_WORDS, 3))
    return f"# {w.upper()}", [str(sum(c in "aeiou" for c in w))], "How many **vowels** (A E I O U)? Type the number!"


def g_nextletter():
    k = random.randint(0, 24)
    return f"# {chr(65 + k)}", [chr(97 + k + 1)], "Which letter comes **right after** this one?"


def g_sum():
    nums = [random.randint(3, 40) for _ in range(random.randint(4, 5))]
    return "# " + " + ".join(map(str, nums)), [str(sum(nums))], "Add them up!"


def g_acronym():
    ws = random.sample(ACRONYM_WORDS, 4)
    return f"# {' '.join(ws)}", ["".join(w[0] for w in ws).lower()], "Type the **first letters** of the words, joined together!"


def g_alpha():
    letters = random.sample("abcdefghijklmnopqrstuvwxyz", 5)
    return f"# {' '.join(letters).upper()}", ["".join(sorted(letters))], "Put the letters in **alphabetical order** (no spaces)!"


def g_longest():
    ws = random.sample(RACE_WORDS + RACE_ANIMALS, 4)
    while len({len(w) for w in ws}) < 4:
        ws = random.sample(RACE_WORDS + RACE_ANIMALS, 4)
    return f"# {'  ·  '.join(ws)}", [max(ws, key=len)], "Type the **longest** word!"


def g_capital():
    c, cap = random.choice(CAPITALS)
    return f"# {c}", [cap], "Type the **capital city**!"


def g_flag():
    f, n = random.choice(FLAGS)
    return f"# {f}", [n], "Type the **country** name!"


def g_element():
    s, n = random.choice(ELEMENTS)
    return f"# {n}", [s], "Type the **chemical symbol**!"


def g_animal():
    w = random.choice(RACE_ANIMALS)
    letters = list(w)
    while "".join(letters) == w:
        random.shuffle(letters)
    return f"# {' '.join(letters).upper()}", [w], "Unscramble the **animal**!"


def g_countemoji():
    target = random.choice(["🍎", "⭐", "🔥", "🐱"])
    pool = [target, "🍋", "🍇", "💎", "🌙", "⚡"]
    cells = [random.choice(pool) for _ in range(20)]
    n = cells.count(target)
    rows = [" ".join(cells[i:i + 5]) for i in range(0, 20, 5)]
    return "\n".join(rows), [str(n)], f"How many {target} are there? Type the number!"


def g_roman():
    n = random.randint(4, 99)
    return f"# {_roman(n)}", [str(n)], "Type the Roman numeral as a **number**!"


def g_binary():
    n = random.randint(5, 63)
    return f"# `{bin(n)[2:]}`", [str(n)], "Type this binary number in **decimal**!"


for _n, _t, _d, _g, _s in [
    ("reverse", "🔁 REVERSE", "Type the word backwards", g_reverse, 25),
    ("retype", "🔐 CODE CRACK", "Retype the random code", g_retype, 25),
    ("missing", "❓ MISSING LETTER", "Find the missing letter", g_missing, 20),
    ("vowels", "🅰 VOWEL COUNT", "Count the vowels", g_vowels, 25),
    ("nextletter", "🔤 NEXT LETTER", "Type the next letter of the alphabet", g_nextletter, 15),
    ("sumrace", "➕ SUM RACE", "Add the numbers first", g_sum, 25),
    ("acronym", "🔡 ACRONYM", "Type the first letters of the words", g_acronym, 25),
    ("alpha", "🔠 ALPHABETISE", "Sort the letters A-Z", g_alpha, 25),
    ("longest", "📏 LONGEST WORD", "Type the longest word", g_longest, 20),
    ("capitalrace", "🏙 CAPITAL RACE", "Type the capital city first", g_capital, 25),
    ("flagrace", "🚩 FLAG RACE", "Type the country of the flag", g_flag, 25),
    ("elementrace", "⚗ ELEMENT RACE", "Type the chemical symbol", g_element, 20),
    ("animalrace", "🐾 ANIMAL SCRAMBLE", "Unscramble the animal", g_animal, 30),
    ("countemoji", "🔢 EMOJI COUNT", "Count the emoji first", g_countemoji, 25),
    ("romanrace", "🏛 ROMAN RACE", "Convert the Roman numeral", g_roman, 25),
    ("binaryrace", "💾 BINARY RACE", "Convert binary to decimal", g_binary, 30),
]:
    _reg_race(_n, _t, _d, _g, _s)


# ================================================================ LUCK (10) · instant games
@arcade("dice", "Roll a six-sided die (dice 20 for a d20)", "luck", ("roll",), "[sides]")
async def dice_cmd(ctx, sides: int = 6):
    sides = max(2, min(sides, 1000))
    msg = await ctx.send(embed=gem("🎲 DICE", "Rolling…"))
    for _ in range(2):
        await asyncio.sleep(0.5)
        await msg.edit(embed=gem("🎲 DICE", f"Rolling… **{random.randint(1, sides)}**"))
    r = random.randint(1, sides)
    note = " 🔥 **MAX ROLL!**" if r == sides and sides > 2 else " 💀 Critical fail." if r == 1 and sides > 2 else ""
    await msg.edit(embed=gem("🎲 DICE", f"You rolled a **{r}** (d{sides}){note}"))


@arcade("snakeeyes", "Roll two dice, hit doubles to win", "luck", ("2dice",))
async def snake_cmd(ctx):
    a, b = random.randint(1, 6), random.randint(1, 6)
    res = "🐍 **SNAKE EYES!** Legendary!" if a == b == 1 else "🎉 **Doubles!**" if a == b else "💨 No doubles."
    await ctx.send(embed=gem("🎲🎲 SNAKE EYES", f"{a} + {b} = **{a + b}**\n\n{res}"))


CARD_RANKS = ["A", "2", "3", "4", "5", "6", "7", "8", "9", "10", "J", "Q", "K"]
CARD_SUITS = ["♠️", "♥️", "♦️", "♣️"]


@arcade("card", "Draw a random playing card", "luck", ("drawcard",))
async def card_cmd(ctx):
    r, s = random.choice(CARD_RANKS), random.choice(CARD_SUITS)
    extra = "\n🃏 **Ace!**" if r == "A" else "\n👑 **Royalty!**" if r in "JQK" else ""
    await ctx.send(embed=gem("🃏 CARD DRAW", f"# {r}{s}{extra}"))


@arcade("lottery", "Pick 3 numbers 1-20 and match the draw", "luck", ("lotto",), "[n1 n2 n3]")
async def lottery_cmd(ctx, *picks: int):
    mine = sorted(set(p for p in picks if 1 <= p <= 20))[:3]
    while len(mine) < 3:
        k = random.randint(1, 20)
        if k not in mine:
            mine.append(k)
    draw = random.sample(range(1, 21), 3)
    hit = len(set(mine) & set(draw))
    res = ["💨 No matches.", "🙂 One match!", "😮 Two matches! Big win!", "💰 **JACKPOT!** All three!"][hit]
    await ctx.send(embed=gem("🎟 LOTTERY", f"Your numbers: **{' · '.join(map(str, sorted(mine)))}**\n"
                                           f"Draw: **{' · '.join(map(str, sorted(draw)))}**\n\n{res}"))


@arcade("scratch", "Scratch card: reveal 9 spots, match 3 to win", "luck", ("scratchcard",))
async def scratch_cmd(ctx):
    syms = ["🍒", "🍋", "🔔", "💎", "7️⃣", "⭐"]
    cells = [random.choice(syms) for _ in range(9)]
    best = max(set(cells), key=cells.count)
    n = cells.count(best)
    grid = "\n".join(" ".join(f"||{c}||" for c in cells[i:i + 3]) for i in range(0, 9, 3))
    res = f"🏆 **{n}× {best}** — you win!" if n >= 3 else "💨 No triple. Try again!"
    await ctx.send(embed=gem("🪙 SCRATCH CARD", f"Tap the spoilers!\n\n{grid}", res))


WHEEL = [("💀 Bankrupt", 1), ("💰 100 coins", 3), ("💰 250 coins", 2), ("💎 Jackpot 1000", 1),
         ("🎁 Mystery gift", 2), ("🔁 Spin again", 2), ("🍀 Lucky charm", 2), ("😅 Nothing", 3)]


@arcade("wheel", "Spin the wheel of fortune", "luck", ("spin", "fortunewheel"))
async def wheel_cmd(ctx):
    names = [w for w, k in WHEEL for _ in range(k)]
    msg = await ctx.send(embed=gem("🎡 WHEEL OF FORTUNE", "Spinning…"))
    for _ in range(4):
        await asyncio.sleep(0.6)
        await msg.edit(embed=gem("🎡 WHEEL OF FORTUNE", f"▸ {random.choice(names)}"))
    await msg.edit(embed=gem("🎡 WHEEL OF FORTUNE", f"It stopped on…\n# {random.choice(names)}"))


FORTUNES = ["A pleasant surprise is waiting for you.", "Big things start with small steps.", "Today, luck is on your side.",
            "Someone is thinking of you right now.", "Your next idea will be a great one.", "Patience brings the best rewards.",
            "A new door is about to open.", "You will soon meet an old friend.", "Take the chance, you won't regret it.",
            "Adventure is closer than you think.", "A bug you fix today saves a night of sleep.", "Your hard work is about to pay off."]


@arcade("fortune", "Crack open a fortune cookie", "luck", ("cookie",))
async def fortune_cmd(ctx):
    await ctx.send(embed=gem("🥠 FORTUNE COOKIE", f"*{random.choice(FORTUNES)}*\n\nLucky numbers: **{' · '.join(str(n) for n in sorted(random.sample(range(1, 60), 5)))}**"))


@arcade("pick", "Let fate choose between options", "luck", ("choose",), "a, b, c")
async def pick_cmd(ctx, *, options: str):
    opts = [o.strip() for o in re.split(r",|\bor\b|\|", options) if o.strip()]
    if len(opts) < 2:
        return await ctx.send("❌ Give me at least two options, e.g. `pick pizza, burgers, tacos`.")
    await ctx.send(embed=gem("🎯 FATE HAS SPOKEN", f"Options: {' · '.join(o[:40] for o in opts[:10])}\n\nI choose **{random.choice(opts[:10])[:80]}**"))


@arcade("luckmeter", "How lucky are you today?", "luck", ("luck",), "[@user]")
async def luck_cmd(ctx, member: Optional[discord.Member] = None):
    member = member or ctx.author
    pct = random.Random(f"{member.id}{time.strftime('%Y%j')}").randint(0, 100)
    bar = "▰" * (pct // 10) + "▱" * (10 - pct // 10)
    tag = "🍀 Insanely lucky" if pct >= 90 else "😎 Lucky" if pct >= 60 else "🙂 Average" if pct >= 30 else "😬 Careful today"
    await ctx.send(embed=gem("🍀 LUCK METER", f"**{member.display_name}**\n`{bar}` **{pct}%**\n{tag}", "Resets every day"))


ROULETTE_RED = {1, 3, 5, 7, 9, 12, 14, 16, 18, 19, 21, 23, 25, 27, 30, 32, 34, 36}


@arcade("roulette", "Bet on red, black, green or a number 0-36", "luck", (), "<red|black|green|0-36>")
async def roulette_cmd(ctx, bet: str = "red"):
    n = random.randint(0, 36)
    col = "green" if n == 0 else "red" if n in ROULETTE_RED else "black"
    icon = {"green": "🟢", "red": "🔴", "black": "⚫"}[col]
    b = bet.lower()
    if b.isdigit():
        won = int(b) == n
    else:
        won = b == col
    await ctx.send(embed=gem("🎡 ROULETTE", f"The ball landed on {icon} **{n}**\nYour bet: **{bet}**\n\n"
                                            + ("🎉 **You win!**" if won else "💨 You lose.")))


# ================================================================ SKILL (10) · solo button games
def _card_val(c):
    return c


class HighLowView(SoloView):
    def __init__(self, user):
        super().__init__(user, timeout=90)
        self.cur, self.streak = random.randint(2, 12), 0
        self.add_item(GameButton("hi", label="Higher", emoji="⬆️"))
        self.add_item(GameButton("lo", label="Lower", emoji="⬇️"))

    def embed(self, note="Will the next card be higher or lower? (1-13)"):
        return gem("🃏 HIGHER OR LOWER", f"# {self.cur}\n{note}", f"Streak: {self.streak} · reach 10 to win")

    async def on_pick(self, i, button):
        nxt = random.randint(1, 13)
        old, self.cur = self.cur, nxt
        if nxt == old:
            return await i.response.edit_message(embed=self.embed(f"🤝 Same card ({old})! Safe, keep going."), view=self)
        if (nxt > old) == (button.value == "hi"):
            self.streak += 1
            if self.streak >= 10:
                self.lock(); self.stop()
                return await i.response.edit_message(embed=self.embed("🏆 **10 in a row! You win!**"), view=self)
            return await i.response.edit_message(embed=self.embed(f"✅ It was **{nxt}**. Nice!"), view=self)
        self.lock(); self.stop()
        await i.response.edit_message(embed=self.embed(f"❌ It was **{nxt}**. Game over with a streak of **{self.streak}**."), view=self)


@arcade("highlow", "Higher or lower: build a streak of 10", "skill", ("hl",))
async def highlow_cmd(ctx):
    v = HighLowView(ctx.author)
    v.message = await ctx.send(embed=v.embed(), view=v)


class WhackCell(discord.ui.Button):
    def __init__(self, idx):
        super().__init__(style=discord.ButtonStyle.secondary, label="\u200b", row=idx // 3)
        self.idx = idx

    async def callback(self, i):
        await self.view.hit(i, self.idx)


class WhackView(SoloView):
    def __init__(self, user, total=12):
        super().__init__(user, timeout=90)
        self.total, self.n, self.score, self.mole = total, 0, 0, random.randrange(9)
        self.t0 = time.monotonic()
        for k in range(9):
            self.add_item(WhackCell(k))
        self.paint()

    def paint(self):
        for c in self.children:
            c.emoji, c.label = ("🐹", None) if c.idx == self.mole else (None, "\u200b")
            c.style = discord.ButtonStyle.success if c.idx == self.mole else discord.ButtonStyle.secondary

    def embed(self, done=False):
        t = time.monotonic() - self.t0
        txt = f"Hit the 🐹!  **{self.score}/{self.n}** hit" if not done else f"🏁 Score **{self.score}/{self.total}** in **{t:.1f}s**"
        return gem("🔨 WHACK-A-MOLE", txt, f"Mole {min(self.n + 1, self.total)}/{self.total}")

    async def hit(self, i, idx):
        self.n += 1
        if idx == self.mole:
            self.score += 1
        if self.n >= self.total:
            self.lock(); self.stop()
            return await i.response.edit_message(embed=self.embed(True), view=self)
        self.mole = random.randrange(9)
        self.paint()
        await i.response.edit_message(embed=self.embed(), view=self)


@arcade("whack", "Whack 12 moles as fast as you can", "skill", ("mole",))
async def whack_cmd(ctx):
    v = WhackView(ctx.author)
    v.message = await ctx.send(embed=v.embed(), view=v)


class ReflexView(SoloView):
    def __init__(self, user):
        super().__init__(user, timeout=30)
        self.armed, self.t0, self.task = False, 0.0, None
        self.btn = GameButton("go", label="Wait for green…", emoji="🔴")
        self.add_item(self.btn)

    async def arm(self):
        await asyncio.sleep(random.uniform(2.0, 5.5))
        self.armed, self.t0 = True, time.monotonic()
        self.btn.label, self.btn.emoji, self.btn.style = "NOW!", "🟢", discord.ButtonStyle.success
        try:
            await self.message.edit(view=self)
        except discord.HTTPException:
            pass

    async def on_pick(self, i, button):
        self.lock(); self.stop()
        if self.task:
            self.task.cancel()
        if not self.armed:
            return await i.response.edit_message(embed=gem("⚡ REFLEX TEST", "💥 Too early! Wait for green."), view=self)
        ms = (time.monotonic() - self.t0) * 1000
        grade = "🚀 Superhuman" if ms < 250 else "⚡ Lightning" if ms < 350 else "🙂 Solid" if ms < 500 else "🐢 Slowpoke"
        await i.response.edit_message(embed=gem("⚡ REFLEX TEST", f"Reaction time: **{ms:.0f} ms**\n{grade}\n\n*(network lag is included)*"), view=self)


@arcade("reflex", "Reaction test: tap when it turns green", "skill", ("reaction",))
async def reflex_cmd(ctx):
    v = ReflexView(ctx.author)
    v.message = await ctx.send(embed=gem("⚡ REFLEX TEST", "Tap the button the instant it turns **green**.\nTap early and you fail!"), view=v)
    v.task = asyncio.create_task(v.arm())


class DoorsView(SoloView):
    def __init__(self, user):
        super().__init__(user, timeout=90)
        self.prize, self.pick, self.opened, self.stage = random.randrange(3), None, None, 0
        for k in range(3):
            self.add_item(GameButton(k, label=f"Door {k + 1}", emoji="🚪"))

    def embed(self, note):
        return gem("🚪 THREE DOORS", note, "Behind one door is 🚗, behind the others 🐐")

    async def on_pick(self, i, button):
        if self.stage == 0:
            self.pick = button.value
            self.opened = random.choice([d for d in range(3) if d not in (self.pick, self.prize)])
            for c in self.children:
                if c.value == self.opened:
                    c.disabled, c.emoji, c.style = True, "🐐", discord.ButtonStyle.danger
                if c.value == self.pick:
                    c.style = discord.ButtonStyle.primary
            self.stage = 1
            return await i.response.edit_message(embed=self.embed(
                f"You chose **Door {self.pick + 1}**. I open **Door {self.opened + 1}**: a 🐐!\nStay, or switch to the other door?"), view=self)
        final = button.value
        for c in self.children:
            c.disabled = True
            c.emoji = "🚗" if c.value == self.prize else "🐐"
            c.style = discord.ButtonStyle.success if c.value == self.prize else discord.ButtonStyle.danger
        self.stop()
        res = "🏆 **You won the car!**" if final == self.prize else "🐐 A goat. Better luck next time!"
        await i.response.edit_message(embed=self.embed(f"You picked **Door {final + 1}**.\n\n{res}\n*(Switching wins 2/3 of the time!)*"), view=self)

    def switch_stage(self):
        pass


@arcade("doors", "Three doors (Monty Hall): stay or switch?", "skill", ("montyhall",))
async def doors_cmd(ctx):
    v = DoorsView(ctx.author)
    v.message = await ctx.send(embed=v.embed("Pick a door."), view=v)


class CupsView(SoloView):
    def __init__(self, user, ball):
        super().__init__(user, timeout=60)
        self.ball = ball
        for k in range(3):
            self.add_item(GameButton(k, label=f"Cup {k + 1}", emoji="🥤"))

    async def on_pick(self, i, button):
        for c in self.children:
            c.disabled = True
            if c.value == self.ball:
                c.emoji, c.style = "⚽", discord.ButtonStyle.success
        self.stop()
        res = "🏆 **You found it!**" if button.value == self.ball else f"❌ It was under **Cup {self.ball + 1}**."
        await i.response.edit_message(embed=gem("🥤 SHELL GAME", res), view=self)


@arcade("cups", "Shell game: follow the ball", "skill", ("shell",))
async def cups_cmd(ctx):
    pos = random.randrange(3)  # where the ball is
    msg = await ctx.send(embed=gem("🥤 SHELL GAME", "The ball ⚽ is under **Cup " + str(pos + 1) + "**. Watch closely…"))
    await asyncio.sleep(1.5)
    for _ in range(5):
        a, b = random.sample(range(3), 2)
        if pos == a:
            pos = b
        elif pos == b:
            pos = a
        await msg.edit(embed=gem("🥤 SHELL GAME", f"🔀 Cup **{a + 1}** ↔ Cup **{b + 1}**"))
        await asyncio.sleep(0.9)
    v = CupsView(ctx.author, pos)
    v.message = msg
    await msg.edit(embed=gem("🥤 SHELL GAME", "Where is the ball now?"), view=v)


class TreasureCell(discord.ui.Button):
    def __init__(self, idx):
        super().__init__(style=discord.ButtonStyle.secondary, label="\u200b", row=idx // 5)
        self.idx = idx

    async def callback(self, i):
        await self.view.dig(i, self)


class TreasureView(SoloView):
    def __init__(self, user):
        super().__init__(user, timeout=120)
        self.spot, self.digs = random.randrange(25), 6
        for k in range(25):
            self.add_item(TreasureCell(k))

    def embed(self, note):
        return gem("🏴‍☠️ TREASURE HUNT", note, f"Digs left: {self.digs}")

    async def dig(self, i, cell):
        self.digs -= 1
        cell.disabled = True
        if cell.idx == self.spot:
            cell.emoji, cell.style = "💎", discord.ButtonStyle.success
            self.lock(); self.stop()
            return await i.response.edit_message(embed=self.embed("🏆 **You found the treasure!**"), view=self)
        d = abs(cell.idx // 5 - self.spot // 5) + abs(cell.idx % 5 - self.spot % 5)
        hint, style = (("🔥", discord.ButtonStyle.danger) if d <= 1 else ("🟠", discord.ButtonStyle.primary) if d <= 3 else ("🧊", discord.ButtonStyle.secondary))
        cell.emoji, cell.style = hint, style
        if self.digs <= 0:
            self.lock(); self.stop()
            for c in self.children:
                if c.idx == self.spot:
                    c.emoji = "💎"
            return await i.response.edit_message(embed=self.embed("💀 Out of digs. The treasure was 💎."), view=self)
        await i.response.edit_message(embed=self.embed(f"{hint} " + ("Burning hot!" if d <= 1 else "Warm…" if d <= 3 else "Cold.")), view=self)


@arcade("treasure", "Dig for treasure with hot/cold hints", "skill", ("dig",))
async def treasure_cmd(ctx):
    v = TreasureView(ctx.author)
    v.message = await ctx.send(embed=v.embed("Dig a spot! 🔥 hot · 🟠 warm · 🧊 cold"), view=v)


ODD_PAIRS = [("😀", "😃"), ("🌕", "🌝"), ("🔵", "🟦"), ("🍎", "🍅"), ("🐶", "🐕"), ("⭐", "🌟"), ("❤️", "🧡"), ("🕐", "🕑")]


class OddEmojiView(SoloView):
    def __init__(self, user):
        super().__init__(user, timeout=90)
        self.round, self.score = 0, 0
        self.next_round()

    def next_round(self):
        self.clear_items()
        self.round += 1
        a, b = random.choice(ODD_PAIRS)
        if random.random() < 0.5:
            a, b = b, a
        self.odd = random.randrange(20)
        for k in range(20):
            self.add_item(GameButton(k, emoji=b if k == self.odd else a, row=k // 5))

    def embed(self, note="Tap the emoji that is different!"):
        return gem("🔍 ODD EMOJI", note, f"Round {self.round}/5 · score {self.score}")

    async def on_pick(self, i, button):
        ok = button.value == self.odd
        self.score += ok
        if self.round >= 5:
            self.lock(); self.stop()
            return await i.response.edit_message(embed=gem("🔍 ODD EMOJI", f"🏁 You found **{self.score}/5**!"), view=self)
        self.next_round()
        await i.response.edit_message(embed=self.embed(("✅ Correct! " if ok else "❌ Missed! ") + "Next one…"), view=self)


@arcade("oddemoji", "Find the different emoji in the grid", "skill", ("spotdiff",))
async def oddemoji_cmd(ctx):
    v = OddEmojiView(ctx.author)
    v.message = await ctx.send(embed=v.embed(), view=v)


class LadderView(SoloView):
    def __init__(self, user):
        super().__init__(user, timeout=90)
        self.rung = 0
        self.safe = random.randrange(2)
        self.add_item(GameButton(0, label="Left", emoji="⬅️"))
        self.add_item(GameButton(1, label="Right", emoji="➡️"))

    def embed(self, note):
        return gem("🪜 LADDER CLIMB", note, f"Rung {self.rung}/8")

    async def on_pick(self, i, button):
        if button.value != self.safe:
            self.lock(); self.stop()
            return await i.response.edit_message(embed=self.embed(f"💥 The rung broke! You fell from rung **{self.rung}**."), view=self)
        self.rung += 1
        if self.rung >= 8:
            self.lock(); self.stop()
            return await i.response.edit_message(embed=self.embed("🏆 **You reached the top!**"), view=self)
        self.safe = random.randrange(2)
        await i.response.edit_message(embed=self.embed("✅ Safe! Keep climbing. Left or right?"), view=self)


@arcade("ladder", "Climb 8 rungs: pick the safe side each time", "skill", ("climb",))
async def ladder_cmd(ctx):
    v = LadderView(ctx.author)
    v.message = await ctx.send(embed=v.embed("Left or right?"), view=v)


WIRES = [("Red", "🔴", discord.ButtonStyle.danger), ("Blue", "🔵", discord.ButtonStyle.primary),
         ("Green", "🟢", discord.ButtonStyle.success), ("Grey", "⚪", discord.ButtonStyle.secondary), ("Yellow", "🟡", discord.ButtonStyle.secondary)]


class WireView(SoloView):
    def __init__(self, user):
        super().__init__(user, timeout=60)
        self.safe = random.randrange(5)
        for k, (n, e, s) in enumerate(WIRES):
            b = GameButton(k, label=n, emoji=e)
            b.style = s
            self.add_item(b)
        wrong = random.sample([k for k in range(5) if k != self.safe], 2)
        self.clue = " and ".join(f"**{WIRES[k][0]}**" for k in wrong)

    async def on_pick(self, i, button):
        self.lock(); self.stop()
        for c in self.children:
            if c.value == self.safe:
                c.style = discord.ButtonStyle.success
        res = "✂️ **Defused!** 🏆" if button.value == self.safe else f"💥 **BOOM!** The right wire was **{WIRES[self.safe][0]}**."
        await i.response.edit_message(embed=gem("💣 CUT THE WIRE", res), view=self)


@arcade("wirecut", "Defuse the bomb: cut the right wire", "skill", ("defuse", "bomb"))
async def wirecut_cmd(ctx):
    v = WireView(ctx.author)
    v.message = await ctx.send(embed=gem("💣 CUT THE WIRE", f"The bomb is ticking!\nIntel says the safe wire is **not** {v.clue}.\nCut one wire!"), view=v)


@arcade("safecrack", "Crack the 3-digit code (Mastermind)", "skill", ("mastermind", "crack"))
async def safecrack_cmd(ctx):
    code = random.sample("0123456789", 3)
    rows = []
    chk = lambda m: m.author.id == ctx.author.id and m.channel.id == ctx.channel.id and (
        (m.content.strip().isdigit() and len(m.content.strip()) == 3) or m.content.strip().lower() == "quit")

    def board(note):
        return gem("🔐 SAFE CRACK", "\n".join(rows) + ("\n\n" if rows else "") + note, f"Try {len(rows)}/8 · 3 different digits · quit to stop")
    msg = await ctx.send(embed=board("Type a 3-digit guess. 🟢 = right digit & place, 🟡 = right digit, wrong place."))
    while len(rows) < 8:
        try:
            m = await bot.wait_for("message", check=chk, timeout=90)
        except asyncio.TimeoutError:
            return await msg.edit(embed=gem("🔐 SAFE CRACK", f"⏰ Time's up! The code was **{''.join(code)}**."))
        g = m.content.strip()
        if g.lower() == "quit":
            return await msg.edit(embed=gem("🔐 SAFE CRACK", f"🏳️ The code was **{''.join(code)}**."))
        green = sum(a == b for a, b in zip(g, code))
        yellow = sum(1 for a in g if a in code) - green
        rows.append(f"`{g}` ⟶ {'🟢' * green}{'🟡' * yellow}{'⚫' * (3 - green - yellow)}")
        if green == 3:
            return await msg.edit(embed=gem("🔐 SAFE CRACK", "\n".join(rows) + f"\n\n🏆 Cracked in **{len(rows)}**!"))
        await msg.edit(embed=board("Keep going!"))
    await msg.edit(embed=gem("🔐 SAFE CRACK", "\n".join(rows) + f"\n\n💀 The code was **{''.join(code)}**."))


# ================================================================ DUELS (10) · challenge a member
def _reg_duel(name, title, desc, gen, aliases=()):
    @arcade(name, desc, "duel", aliases, "@user")
    async def _cmd(ctx, opponent: discord.Member):
        async def start(i, a, b):
            await i.response.edit_message(content=None, view=None, embed=gem(
                title, f"{a.mention} vs {b.mention}\nFirst **correct** answer wins each point. Get ready!"))
            await asyncio.sleep(1.5)
            await run_quiz(None, title, gen, 5, [a, b], 15, msg=i.message)
        await challenge(ctx, opponent, title, "First correct answer wins the point · 5 questions.", start)


_MIX = SPACE_Q + SCIENCE_Q + HISTORY_Q + CODING_Q
for _n, _t, _d, _g in [
    ("triviaduel", "❓ TRIVIA DUEL", "Mixed trivia duel (2p)", list_gen(_MIX)),
    ("mathduel", "➗ MATH DUEL", "Quick-maths duel (2p)", gen_mathquiz),
    ("capitalduel", "🏙 CAPITAL DUEL", "Capital cities duel (2p)", dict_gen(CAPITALS, "What is the capital of **{}**?")),
    ("flagduel", "🚩 FLAG DUEL", "Flags duel (2p)", dict_gen(FLAGS, "Which country is this?\n# {}")),
    ("scienceduel", "🔬 SCIENCE DUEL", "Science and space duel (2p)", list_gen(SCIENCE_Q + SPACE_Q)),
    ("historyduel", "📜 HISTORY DUEL", "History duel (2p)", list_gen(HISTORY_Q)),
]:
    _reg_duel(_n, _t, _d, _g)


class DiceWarGame(DuelView):
    def __init__(self, a, b):
        super().__init__(a, b, timeout=60)
        self.scores, self.rolls, self.round = [0, 0], [None, None], 1
        self.log = "Each round both roll 2 dice. First to **3 rounds** wins."
        self.add_item(GameButton("roll", label="Roll", emoji="🎲"))

    def render(self, final=None):
        a, b = self.players
        return gem("🎲 DICE WAR", f"**{a.display_name}** {self.scores[0]} — {self.scores[1]} **{b.display_name}**\n\n{self.log}",
                   final or f"Round {self.round} · {self.players[self.turn].display_name}, roll!")

    async def on_pick(self, i, button):
        r1, r2 = random.randint(1, 6), random.randint(1, 6)
        self.rolls[self.turn] = (r1, r2)
        who = self.players[self.turn].display_name
        if self.turn == 0:
            self.log = f"{who} rolled 🎲 **{r1}** + 🎲 **{r2}** = **{r1 + r2}**"
            self.turn = 1
            return await i.response.edit_message(embed=self.render(), view=self)
        a, b = sum(self.rolls[0]), sum(self.rolls[1])
        head = f"{self.players[0].display_name}: **{a}**  vs  {self.players[1].display_name}: **{b}**"
        if a == b:
            self.log = f"{head}\n🤝 Tie, replay the round!"
        else:
            w = 0 if a > b else 1
            self.scores[w] += 1
            self.log = f"{head}\n🏆 {self.players[w].display_name} takes the round!"
            self.round += 1
        self.rolls, self.turn = [None, None], 0
        if 3 in self.scores:
            w = self.scores.index(3)
            return await i.response.edit_message(embed=self.end(f"🏆 {self.players[w].display_name} wins the war!"), view=self)
        await i.response.edit_message(embed=self.render(), view=self)


async def _dw_start(i, a, b):
    g = DiceWarGame(a, b)
    g.message = i.message
    await i.response.edit_message(content=None, embed=g.render(), view=g)


@arcade("dicewar", "Dice duel: first to win 3 rounds (2p)", "duel", ("dw",), "@user")
async def dicewar_cmd(ctx, opponent: discord.Member):
    await challenge(ctx, opponent, "🎲 DICE WAR", "Take turns rolling 2 dice. Highest total wins the round, first to 3 wins.", _dw_start)


class TugView(discord.ui.View):
    L = 12

    def __init__(self, a, b):
        super().__init__(timeout=40)
        self.players, self.pos, self.message, self.over = [a, b], self.L // 2, None, False
        self.add_item(GameButton("pull", label="PULL!", emoji="💪"))

    def embed(self, final=None):
        a, b = self.players
        rope = "▬" * self.pos + "🪢" + "▬" * (self.L - self.pos)
        return gem("🪢 TUG OF WAR", f"**{a.display_name}** 🧑 {rope} 🧑 **{b.display_name}**", final or "Mash PULL! Drag the knot to your side.")

    async def interaction_check(self, i):
        if i.user.id not in (p.id for p in self.players):
            await i.response.send_message("You're not in this game.", ephemeral=True)
            return False
        return True

    def finish(self, text):
        self.over = True
        for p in self.players:
            G_BUSY.discard(p.id)
        for c in self.children:
            c.disabled = True
        self.stop()
        return self.embed(text)

    async def on_pick(self, i, button):
        self.pos += 1 if i.user.id == self.players[1].id else -1
        if self.pos <= 0 or self.pos >= self.L:
            w = self.players[0] if self.pos <= 0 else self.players[1]
            return await i.response.edit_message(embed=self.finish(f"🏆 {w.display_name} wins!"), view=self)
        await i.response.edit_message(embed=self.embed(), view=self)

    async def on_timeout(self):
        if self.over:
            return
        w = None if self.pos == self.L // 2 else self.players[0] if self.pos < self.L // 2 else self.players[1]
        try:
            await self.message.edit(embed=self.finish(f"⏰ Time! 🏆 {w.display_name} was ahead." if w else "⏰ Time! 🤝 Dead even."), view=self)
        except (discord.HTTPException, AttributeError):
            pass


async def _tug_start(i, a, b):
    v = TugView(a, b)
    v.message = i.message
    await i.response.edit_message(content=None, embed=v.embed(), view=v)


@arcade("tugwar", "Button-mashing tug of war (2p)", "duel", ("tug",), "@user")
async def tugwar_cmd(ctx, opponent: discord.Member):
    await challenge(ctx, opponent, "🪢 TUG OF WAR", "Both mash PULL for 40 seconds. Drag the knot to your side!", _tug_start)


class RPSDuelView(discord.ui.View):
    def __init__(self, a, b):
        super().__init__(timeout=90)
        self.players, self.pick, self.score, self.message, self.over = [a, b], {}, [0, 0], None, False
        self.log = "Pick in secret. First to **2** wins."
        for e, n in RPS_NAMES.items():
            self.add_item(GameButton(e, label=n, emoji=e))

    def embed(self, final=None):
        a, b = self.players
        waiting = [p.display_name for p in self.players if p.id not in self.pick]
        return gem("🪨📄✂️ RPS DUEL", f"**{a.display_name}** {self.score[0]} — {self.score[1]} **{b.display_name}**\n\n{self.log}",
                   final or ("Waiting for: " + ", ".join(waiting)))

    async def interaction_check(self, i):
        if i.user.id not in (p.id for p in self.players):
            await i.response.send_message("You're not in this game.", ephemeral=True)
            return False
        return True

    def finish(self, text):
        self.over = True
        for p in self.players:
            G_BUSY.discard(p.id)
        for c in self.children:
            c.disabled = True
        self.stop()
        return self.embed(text)

    async def on_pick(self, i, button):
        if i.user.id in self.pick:
            return await i.response.send_message("Already locked in!", ephemeral=True)
        self.pick[i.user.id] = button.value
        await i.response.send_message(f"🔒 You picked {button.value}", ephemeral=True)
        a, b = self.players
        if len(self.pick) < 2:
            return await self.message.edit(embed=self.embed(), view=self)
        x, y = self.pick[a.id], self.pick[b.id]
        self.pick = {}
        if x == y:
            self.log = f"{x} vs {y}: tie, go again!"
        elif RPS_BEATS[x] == y:
            self.score[0] += 1
            self.log = f"{x} beats {y}: **{a.display_name}** wins the round!"
        else:
            self.score[1] += 1
            self.log = f"{y} beats {x}: **{b.display_name}** wins the round!"
        if 2 in self.score:
            w = self.players[self.score.index(2)]
            return await self.message.edit(embed=self.finish(f"🏆 {w.display_name} wins the match!"), view=self)
        await self.message.edit(embed=self.embed(), view=self)

    async def on_timeout(self):
        if self.over:
            return
        try:
            await self.message.edit(embed=self.finish("⏰ Game timed out."), view=self)
        except (discord.HTTPException, AttributeError):
            pass


async def _rpsd_start(i, a, b):
    v = RPSDuelView(a, b)
    v.message = i.message
    await i.response.edit_message(content=None, embed=v.embed(), view=v)


@arcade("rpsduel", "Rock Paper Scissors against a member (2p)", "duel", ("rps2",), "@user")
async def rpsduel_cmd(ctx, opponent: discord.Member):
    await challenge(ctx, opponent, "🪨📄✂️ RPS DUEL", "Best of 3, both pick in secret.", _rpsd_start)


# ================================================================ GROUP (8) · everyone joins in
class PollView(discord.ui.View):
    """Anonymous-ish live vote with bars. One vote per person (they can change it)."""
    def __init__(self, title, text, options, secs=30):
        super().__init__(timeout=secs)
        self.title, self.text, self.opts, self.votes, self.message, self.secs = title, text, options, {}, None, secs
        for k, o in enumerate(options):
            self.add_item(GameButton(k, label=str(o)[:80], row=k // 2))

    def embed(self, final=False):
        counts = [sum(1 for v in self.votes.values() if v == k) for k in range(len(self.opts))]
        tot = sum(counts)
        lines = []
        for k, o in enumerate(self.opts):
            w = round(10 * counts[k] / tot) if tot else 0
            lines.append(f"**{o}**\n`{'▰' * w}{'▱' * (10 - w)}` {counts[k]}")
        foot = f"{tot} vote(s) · " + ("voting closed" if final else f"closes in {self.secs}s")
        top = ""
        if final and tot:
            best = max(counts)
            winners = [self.opts[k] for k, c in enumerate(counts) if c == best]
            top = "\n\n🏆 " + (f"**{winners[0]}** wins!" if len(winners) == 1 else "It's a tie!")
        return gem(self.title, f"{self.text}\n\n" + "\n".join(lines) + top, foot)

    async def on_pick(self, i, button):
        self.votes[i.user.id] = button.value
        await i.response.edit_message(embed=self.embed(), view=self)

    async def on_timeout(self):
        for c in self.children:
            c.disabled = True
        try:
            await self.message.edit(embed=self.embed(True), view=self)
        except (discord.HTTPException, AttributeError):
            pass


async def _poll(ctx, title, text, options, secs=30):
    v = PollView(title, text, options, secs)
    v.message = await ctx.send(embed=v.embed(), view=v)


THIS_OR_THAT = [("🍕 Pizza", "🍔 Burger"), ("🌞 Summer", "❄️ Winter"), ("🐶 Dogs", "🐱 Cats"), ("🌙 Night owl", "🌅 Early bird"),
                ("📱 Phone", "💻 PC"), ("🏖 Beach", "🏔 Mountains"), ("☕ Coffee", "🍵 Tea"), ("🎮 Gaming", "🎬 Movies"),
                ("🦸 Fly", "🫥 Invisible"), ("🍫 Sweet", "🧂 Salty"), ("📚 Books", "📺 TV"), ("🚗 Cars", "🏍 Bikes")]


@arcade("thisorthat", "Everyone votes: this or that?", "group", ("tot",))
async def thisorthat_cmd(ctx):
    a, b = random.choice(THIS_OR_THAT)
    await _poll(ctx, "⚖️ THIS OR THAT", "Pick your side!", [a, b])


NEVER = ["Never have I ever stayed up all night gaming.", "Never have I ever forgotten someone's birthday.",
         "Never have I ever sent a text to the wrong person.", "Never have I ever fallen asleep in class or a meeting.",
         "Never have I ever eaten pizza for breakfast.", "Never have I ever pretended to be sick.",
         "Never have I ever lost my phone while holding it.", "Never have I ever broken a screen.",
         "Never have I ever laughed at the wrong moment.", "Never have I ever rage-quit a game."]


@arcade("neverhaveiever", "Never have I ever: vote I have / I haven't", "group", ("nhie",))
async def never_cmd(ctx):
    await _poll(ctx, "🙈 NEVER HAVE I EVER", f"**{random.choice(NEVER)}**", ["I have 🙋", "I haven't 😇"])


MOST_LIKELY = ["is most likely to become famous", "is most likely to oversleep", "is most likely to win a game",
               "is most likely to get lost", "is most likely to laugh at the wrong time", "is most likely to rage-quit",
               "is most likely to survive a zombie apocalypse", "is most likely to forget their phone",
               "is most likely to be a millionaire", "is most likely to adopt 10 cats"]


@arcade("mostlikely", "Vote who is most likely to…", "group", ("ml",))
async def mostlikely_cmd(ctx):
    pool = [m for m in ctx.guild.members if not m.bot]
    if len(pool) < 3:
        return await ctx.send("❌ Not enough members cached for this game.")
    picks = random.sample(pool, min(4, len(pool)))
    await _poll(ctx, "🗳 MOST LIKELY TO…", f"**Who {random.choice(MOST_LIKELY)}?**", [m.display_name[:40] for m in picks])


class FirstClickView(discord.ui.View):
    def __init__(self):
        super().__init__(timeout=20)
        self.winner, self.t0, self.message = None, 0.0, None

    @discord.ui.button(label="CLICK!", emoji="🟢", style=discord.ButtonStyle.success)
    async def go(self, i: discord.Interaction, button: discord.ui.Button):
        if i.user.bot or self.winner:
            return await i.response.defer()
        self.winner = i.user
        for c in self.children:
            c.disabled = True
        self.stop()
        await i.response.edit_message(embed=gem("⚡ FIRST CLICK", f"🏆 {i.user.mention} clicked first in **{(time.monotonic() - self.t0) * 1000:.0f} ms**!"), view=self)


@arcade("firstclick", "Everyone waits, first to click wins", "group", ("fc",))
async def firstclick_cmd(ctx):
    if ctx.channel.id in G_CHAN:
        return await ctx.send("❌ A game is already running in this channel.")
    G_CHAN.add(ctx.channel.id)
    try:
        msg = await ctx.send(embed=gem("⚡ FIRST CLICK", "Get ready… a button will appear. **First to click wins!**"))
        await asyncio.sleep(random.uniform(3, 8))
        v = FirstClickView()
        v.message, v.t0 = msg, time.monotonic()
        await msg.edit(embed=gem("⚡ FIRST CLICK", "🟢 **NOW!**"), view=v)
        await v.wait()
        if v.winner is None:
            for c in v.children:
                c.disabled = True
            await msg.edit(embed=gem("⚡ FIRST CLICK", "⌛ Nobody clicked."), view=v)
    finally:
        G_CHAN.discard(ctx.channel.id)


class JoinView(discord.ui.View):
    def __init__(self, title, text, secs, host):
        super().__init__(timeout=secs)
        self.title, self.text, self.secs, self.message = title, text, secs, None
        self.users = {host.id: host}
        self.add_item(GameButton("join", label="Join", emoji="🙋", row=0))

    def embed(self, final=False):
        names = ", ".join(u.display_name for u in self.users.values())[:900]
        return gem(self.title, f"{self.text}\n\n**Players ({len(self.users)}):** {names}", "closed" if final else f"joining closes in {self.secs}s")

    async def on_pick(self, i, button):
        self.users[i.user.id] = i.user
        await i.response.edit_message(embed=self.embed(), view=self)


async def _collect(ctx, title, text, secs=15):
    v = JoinView(title, text, secs, ctx.author)
    v.message = await ctx.send(embed=v.embed(), view=v)
    await v.wait()
    for c in v.children:
        c.disabled = True
    try:
        await v.message.edit(embed=v.embed(True), view=v)
    except discord.HTTPException:
        pass
    return list(v.users.values())


@arcade("luckydraw", "Join a draw, one random winner", "group", ("draw", "giveaway"), "[prize]")
async def luckydraw_cmd(ctx, *, prize: str = "the glory"):
    users = await _collect(ctx, "🎁 LUCKY DRAW", f"Prize: **{prize[:100]}**\nPress **Join** to enter!", 20)
    await ctx.send(embed=gem("🎁 LUCKY DRAW", f"🏆 The winner of **{prize[:100]}** is {random.choice(users).mention}!\n({len(users)} entered)"))


class BombView(discord.ui.View):
    def __init__(self, players):
        super().__init__(timeout=None)
        self.players, self.holder, self.passes, self.message = players, random.choice(players), 0, None
        self.add_item(GameButton("pass", label="Pass the bomb!", emoji="💣"))

    def embed(self, note=None):
        return gem("💣 BOMB PASS", note or f"The bomb is with {self.holder.mention}!\nPass it before it **explodes**…", f"{len(self.players)} players · {self.passes} passes")

    async def interaction_check(self, i):
        if i.user.id not in (p.id for p in self.players):
            await i.response.send_message("You're not in this round.", ephemeral=True)
            return False
        return True

    async def on_pick(self, i, button):
        if i.user.id != self.holder.id:
            return await i.response.send_message("💣 You don't have the bomb!", ephemeral=True)
        self.holder = random.choice([p for p in self.players if p.id != self.holder.id])
        self.passes += 1
        await i.response.edit_message(embed=self.embed(), view=self)


@arcade("bombpass", "Pass the bomb before it explodes (2+ players)", "group", ("hotpotato", "potato"))
async def bombpass_cmd(ctx):
    if ctx.channel.id in G_CHAN:
        return await ctx.send("❌ A game is already running in this channel.")
    G_CHAN.add(ctx.channel.id)
    try:
        users = await _collect(ctx, "💣 BOMB PASS", "Press **Join**. One player holds a ticking bomb, pass it on!", 15)
        if len(users) < 2:
            return await ctx.send("❌ Need at least 2 players.")
        v = BombView(users)
        v.message = await ctx.send(embed=v.embed(), view=v)
        await asyncio.sleep(random.uniform(12, 30))
        for c in v.children:
            c.disabled = True
        v.stop()
        await v.message.edit(embed=gem("💥 BOOM!", f"{v.holder.mention} was holding the bomb. 💀\n\nPasses made: **{v.passes}**"), view=v)
    finally:
        G_CHAN.discard(ctx.channel.id)


@arcade("wordchain", "Word chain: start with the last letter (60s)", "group", ("chain",))
async def wordchain_cmd(ctx):
    if ctx.channel.id in G_CHAN:
        return await ctx.send("❌ A game is already running in this channel.")
    G_CHAN.add(ctx.channel.id)
    try:
        last = random.choice(["planet", "garden", "tiger", "rocket", "market", "island"])
        used, score, last_by = {last}, defaultdict(int), None
        await ctx.send(embed=gem("🔗 WORD CHAIN", f"Start: **{last}**\nType a word that begins with **{last[-1].upper()}**. 3+ letters, no repeats, "
                                                  "and not twice in a row. You have **60 seconds**!", "✅ accepted · ❌ rejected"))
        end = time.monotonic() + 60
        while True:
            left = end - time.monotonic()
            if left <= 0:
                break
            try:
                m = await bot.wait_for("message", timeout=left, check=lambda m: (
                    not m.author.bot and m.channel.id == ctx.channel.id and m.content.strip().isalpha() and " " not in m.content.strip()))
            except asyncio.TimeoutError:
                break
            w = m.content.strip().lower()
            ok = len(w) >= 3 and w[0] == last[-1] and w not in used and m.author.id != last_by
            try:
                await m.add_reaction("✅" if ok else "❌")
            except discord.HTTPException:
                pass
            if ok:
                used.add(w)
                last, last_by = w, m.author.id
                score[m.author.id] += 1
                await ctx.send(f"➡️ Next letter: **{w[-1].upper()}**", delete_after=6)
        if not score:
            return await ctx.send("⌛ Time's up — nobody played.")
        board = sorted(score.items(), key=lambda x: -x[1])[:5]
        medals = ["🥇", "🥈", "🥉", "4️⃣", "5️⃣"]
        await ctx.send(embed=gem("🔗 WORD CHAIN RESULT", "\n".join(f"{medals[k]} <@{u}> — **{s}** word(s)" for k, (u, s) in enumerate(board))
                                 + f"\n\nChain length: **{len(used) - 1}**"))
    finally:
        G_CHAN.discard(ctx.channel.id)


TRUTHS = ["What's your most embarrassing moment?", "What's the last lie you told?", "What's a habit you secretly hate?",
          "Who was your first crush?", "What's the weirdest thing you've ever eaten?", "What's your biggest fear?",
          "What's the longest you've gone without sleep?", "What's a skill you wish you had?",
          "What's the worst gift you've received?", "What app do you waste the most time on?"]
DARES = ["Type your next 3 messages using only emojis.", "Change your nickname to something silly for 10 minutes.",
         "Send the 5th photo in your gallery (keep it safe!).", "Talk like a pirate for the next 5 minutes.",
         "Say a tongue twister 3 times fast in voice or text.", "Write a two-line poem about the person above you.",
         "Compliment the last 3 people who spoke.", "Do your best impression of the server owner.",
         "Describe your day using only movie titles.", "End your next 5 messages with 'nya~'."]


class TDView(discord.ui.View):
    def __init__(self):
        super().__init__(timeout=180)
        self.message = None
        self.add_item(GameButton("truth", label="Truth", emoji="🤔", row=0))
        self.add_item(GameButton("dare", label="Dare", emoji="😈", row=0))
        self.add_item(GameButton("rand", label="Random", emoji="🎲", row=0))

    async def on_pick(self, i, button):
        k = random.choice(["truth", "dare"]) if button.value == "rand" else button.value
        text = random.choice(TRUTHS if k == "truth" else DARES)
        icon = "🤔 TRUTH" if k == "truth" else "😈 DARE"
        await i.response.edit_message(embed=gem("🎭 TRUTH OR DARE", f"{i.user.mention} got **{icon}**:\n\n**{text}**"), view=self)

    async def on_timeout(self):
        for c in self.children:
            c.disabled = True
        try:
            await self.message.edit(view=self)
        except (discord.HTTPException, AttributeError):
            pass


@arcade("truthdare", "Truth or Dare for the whole channel", "group", ("tod",))
async def truthdare_cmd(ctx):
    v = TDView()
    v.message = await ctx.send(embed=gem("🎭 TRUTH OR DARE", "Anyone can press a button!"), view=v)


class CardDuelGame(DuelView):
    def __init__(self, a, b):
        super().__init__(a, b, timeout=60)
        self.scores, self.cards, self.round = [0, 0], [None, None], 1
        self.log = "Draw a card each round. Highest card wins, first to **3** wins (Ace is high)."
        self.add_item(GameButton("draw", label="Draw", emoji="🃏"))

    def render(self, final=None):
        a, b = self.players
        return gem("🃏 CARD DUEL", f"**{a.display_name}** {self.scores[0]} — {self.scores[1]} **{b.display_name}**\n\n{self.log}",
                   final or f"Round {self.round} · {self.players[self.turn].display_name}, draw!")

    async def on_pick(self, i, button):
        c = (random.randint(2, 14), random.choice(CARD_SUITS))
        self.cards[self.turn] = c
        show = lambda x: f"{ {11: 'J', 12: 'Q', 13: 'K', 14: 'A'}.get(x[0], x[0]) }{x[1]}"
        if self.turn == 0:
            self.log = f"{self.players[0].display_name} drew **{show(c)}**"
            self.turn = 1
            return await i.response.edit_message(embed=self.render(), view=self)
        a, b = self.cards
        head = f"{self.players[0].display_name}: **{show(a)}**  vs  {self.players[1].display_name}: **{show(b)}**"
        if a[0] == b[0]:
            self.log = f"{head}\n🤝 Tie, replay the round!"
        else:
            w = 0 if a[0] > b[0] else 1
            self.scores[w] += 1
            self.round += 1
            self.log = f"{head}\n🏆 {self.players[w].display_name} takes the round!"
        self.cards, self.turn = [None, None], 0
        if 3 in self.scores:
            return await i.response.edit_message(embed=self.end(f"🏆 {self.players[self.scores.index(3)].display_name} wins!"), view=self)
        await i.response.edit_message(embed=self.render(), view=self)


async def _cd_start(i, a, b):
    g = CardDuelGame(a, b)
    g.message = i.message
    await i.response.edit_message(content=None, embed=g.render(), view=g)


@arcade("cardduel", "High-card duel: first to 3 rounds (2p)", "duel", ("cd",), "@user")
async def cardduel_cmd(ctx, opponent: discord.Member):
    await challenge(ctx, opponent, "🃏 CARD DUEL", "Take turns drawing a card. Highest card wins the round, first to 3 wins.", _cd_start)


# ================================================================ SPECIAL · TURBO RUSH car race
CAR_LEN = 16
CAR_ICONS = ["🏎️", "🚗", "🚙", "🚕", "🚓", "🚐"]
CAR_BOT_NAMES = ["Turbo Tim", "Drift Queen", "Rocket Ron", "Nitro Nina", "Slick Sam"]
CAR_HAZARDS = [("☀️", "Clear skies", "clear"), ("🌧️", "Heavy rain", "rain"), ("🛢️", "Oil slick", "oil"),
               ("🚧", "Roadworks", "work"), ("💨", "Tailwind", "wind")]
CAR_ACTIVE: set = set()


class Racer:
    def __init__(self, name, icon, user=None):
        self.name, self.icon, self.user = name, icon, user
        self.pos, self.nitro, self.choice, self.log = 0, 2, None, ""

    @property
    def uid(self):
        return self.user.id if self.user else None


def car_resolve(r: "Racer", haz: str) -> str:
    c = r.choice or "drive"
    if c == "nitro" and r.nitro <= 0:
        c = "drive"
        pre = "⚠️ no nitro left, "
    else:
        pre = ""
    if c == "nitro":
        r.nitro -= 1
        risk = 0.6 if haz in ("rain", "oil") else 0.12
        if random.random() < risk:
            return "💥 **NITRO spin-out!** +0"
        gain = 5 + (1 if haz == "wind" else 0)
        r.pos += gain
        return f"⚡ NITRO **+{gain}**"
    if c == "drift":
        r.nitro = min(3, r.nitro + 1)
        r.pos += 1
        return "🛡️ drift **+1** · nitro recharged"
    # drive
    if haz == "oil" and random.random() < 0.55:
        return pre + "🛢️ slid on oil **+0**"
    gain = {"work": 1, "wind": 3}.get(haz, random.choice((2, 2, 3)))
    r.pos += gain
    return pre + f"🚗 drive **+{gain}**"


def car_board(racers, rnd, haz=None, note=None, final=None) -> discord.Embed:
    lines = []
    for r in sorted(racers, key=lambda x: -x.pos):
        p = min(r.pos, CAR_LEN)
        lines.append(f"{r.icon} **{r.name}**  ⚡{r.nitro}\n`{'▰' * p}{'▱' * (CAR_LEN - p)}` 🏁 {p}/{CAR_LEN}"
                     + (f"\n└ {r.log}" if r.log else ""))
    head = ""
    if haz:
        head = f"{haz[0]} **{haz[1]}** ahead!\n\n"
    e = gem(f"🏎️ TURBO RUSH · Lap {rnd}" if not final else "🏁 TURBO RUSH · RESULT", head + "\n\n".join(lines) + (f"\n\n{note}" if note else ""),
            None if final else "🚗 Drive +2 safe · ⚡ Nitro +5 (risky in rain/oil) · 🛡️ Drift +1 & recharge")
    return e


class CarRoundView(discord.ui.View):
    def __init__(self, humans):
        super().__init__(timeout=9)
        self.humans, self.message = {h.uid: h for h in humans}, None
        for k, (lab, emo, val) in enumerate([("Drive", "🚗", "drive"), ("Nitro", "⚡", "nitro"), ("Drift", "🛡️", "drift")]):
            self.add_item(GameButton(val, label=lab, emoji=emo, row=0))

    async def interaction_check(self, i):
        if i.user.id not in self.humans:
            await i.response.send_message("You're not in this race. Start your own with the car race command!", ephemeral=True)
            return False
        return True

    async def on_pick(self, i, button):
        r = self.humans[i.user.id]
        r.choice = button.value
        extra = f" (⚡ {r.nitro} left)" if button.value == "nitro" else ""
        await i.response.send_message(f"🔒 Locked in: **{button.label}**{extra}", ephemeral=True)
        if all(h.choice for h in self.humans.values()):
            self.stop()


class CarLobby(discord.ui.View):
    def __init__(self, host):
        super().__init__(timeout=40)
        self.host, self.users, self.started, self.message = host, {host.id: host}, False, None
        self.add_item(GameButton("join", label="Join", emoji="🏎️", row=0))
        self.add_item(GameButton("start", label="Start now", emoji="🚦", row=0))

    def embed(self):
        names = "\n".join(f"{CAR_ICONS[k % 6]} {u.display_name}" for k, u in enumerate(self.users.values()))
        return gem("🏎️ TURBO RUSH", f"**{self.host.display_name}** opened a race!\nPress **Join** (up to 6 racers). Bots fill empty seats.\n\n{names}",
                   "Starts in 40s, or when the host presses Start")

    async def on_pick(self, i, button):
        if button.value == "start":
            if i.user.id != self.host.id:
                return await i.response.send_message("Only the host can start.", ephemeral=True)
            self.started = True
            await i.response.defer()
            return self.stop()
        if len(self.users) >= 6 and i.user.id not in self.users:
            return await i.response.send_message("The grid is full (6).", ephemeral=True)
        self.users[i.user.id] = i.user
        await i.response.edit_message(embed=self.embed(), view=self)


@arcade("carrace", "🏎 SPECIAL: Turbo Rush, a multiplayer car race with nitro, drift and weather", "race", ("race", "turbo", "cars"))
async def carrace_cmd(ctx):
    if ctx.channel.id in CAR_ACTIVE:
        return await ctx.send("❌ A race is already running in this channel.")
    CAR_ACTIVE.add(ctx.channel.id)
    try:
        lobby = CarLobby(ctx.author)
        lobby.message = await ctx.send(embed=lobby.embed(), view=lobby)
        await lobby.wait()
        for c in lobby.children:
            c.disabled = True
        racers = [Racer(u.display_name[:16], CAR_ICONS[k % 6], u) for k, u in enumerate(lobby.users.values())]
        names = random.sample(CAR_BOT_NAMES, len(CAR_BOT_NAMES))
        while len(racers) < max(3, min(len(racers) + 1, 4)):
            k = len(racers)
            racers.append(Racer(names.pop(), CAR_ICONS[k % 6]))
        humans = [r for r in racers if r.user]
        msg = lobby.message
        await msg.edit(embed=gem("🚦 TURBO RUSH", "Engines on…\n**3…**"), view=None)
        for n in ("2…", "1…", "🏁 **GO!**"):
            await asyncio.sleep(0.8)
            await msg.edit(embed=gem("🚦 TURBO RUSH", f"Engines on…\n**{n}**"))
        for rnd in range(1, 21):
            haz = random.choice(CAR_HAZARDS)
            for r in racers:
                r.choice, r.log = None, ""
                if not r.user:  # bots
                    r.choice = random.choices(["drive", "nitro", "drift"], weights=[5, 2 if haz[2] not in ("rain", "oil") else 0.4, 2])[0] if r.nitro else random.choice(["drive", "drift"])
            view = CarRoundView(humans)
            view.message = msg
            await msg.edit(embed=car_board(racers, rnd, haz, "⏱️ **9 seconds** to choose!"), view=view)
            await view.wait()
            for c in view.children:
                c.disabled = True
            for r in racers:
                r.log = car_resolve(r, haz[2])
            done = [r for r in racers if r.pos >= CAR_LEN]
            await msg.edit(embed=car_board(racers, rnd, haz), view=view)
            if done:
                break
            await asyncio.sleep(1.2)
        ranked = sorted(racers, key=lambda r: -r.pos)
        medals = ["🥇", "🥈", "🥉", "4️⃣", "5️⃣", "6️⃣"]
        podium = "\n".join(f"{medals[k]} {r.icon} **{r.name}** · {min(r.pos, CAR_LEN)}/{CAR_LEN}" for k, r in enumerate(ranked))
        w = ranked[0]
        await msg.edit(embed=gem("🏁 TURBO RUSH · RESULT", f"🏆 **{w.name}** wins the race!\n\n{podium}", "Run the car race command again for a rematch"), view=None)
    finally:
        CAR_ACTIVE.discard(ctx.channel.id)


# ================================================================ /play + games menu
CLASSIC_GAMES = [(c.split()[0], d) for c, d in GAME_LIST]   # (command, description) of the original 21


def _all_games() -> dict:
    out = {n: (d, "classic") for n, d in CLASSIC_GAMES}
    out.update({n: (d, c) for n, (d, c, _a) in ARCADE.items()})
    return out


@bot.hybrid_command(name="play", description="Launch any of the 100 games")
@commands.guild_only()
@app_commands.describe(game="Which game", opponent="Opponent for duels", text="Extra text (8ball question, pick options, flip call…)")
async def play_cmd(ctx, game: str, opponent: Optional[discord.Member] = None, *, text: Optional[str] = None):
    name = game.lower().strip().removeprefix(px(ctx))
    cmd = bot.get_command(name)
    if cmd is None or cmd.hidden or name not in _all_games():
        return await ctx.send(f"❌ Unknown game `{game[:30]}`. Use the games menu to browse all 100.")
    params = cmd.clean_params
    kw = {}
    for pn, pr in params.items():
        ann = pr.annotation
        if ann in (discord.Member, Optional[discord.Member]) and opponent:
            kw[pn] = opponent
        elif ann in (str, Optional[str]) and text:
            kw[pn] = text
    try:
        await ctx.invoke(cmd, **kw)
    except TypeError:
        await ctx.send(f"❌ `{name}` needs: `{p_usage(ctx, cmd)}`")


def p_usage(ctx, cmd) -> str:
    return f"{px(ctx)}{cmd.qualified_name} {cmd.signature}".strip()


@play_cmd.autocomplete("game")
async def play_auto(interaction: discord.Interaction, current: str):
    cur = current.lower()
    names = [n for n in _all_games() if cur in n]
    return [app_commands.Choice(name=n, value=n) for n in sorted(names)[:25]]


class GamesView(discord.ui.View):
    def __init__(self, author_id: int, p: str):
        super().__init__(timeout=180)
        self.author_id, self.p, self.message, self.cat = author_id, p, None, None
        keys = list(ARCADE_CATS)
        for k, key in enumerate(keys):
            emo, lab = ARCADE_CATS[key]
            b = discord.ui.Button(label=lab, emoji=emo, style=discord.ButtonStyle.secondary, row=k // 4)
            b.callback = self._mk(key)
            self.add_item(b)
        home = discord.ui.Button(label="Home", emoji="🏠", style=discord.ButtonStyle.primary, row=2)
        home.callback = self._home
        self.add_item(home)

    def home(self) -> discord.Embed:
        games = _all_games()
        counts = {k: sum(1 for _, c in games.values() if c == k) for k in ARCADE_CATS}
        lines = "\n".join(f"{ARCADE_CATS[k][0]} **{ARCADE_CATS[k][1]}** · {counts[k]}" for k in ARCADE_CATS)
        return gem("🎮 ARCADE", f"**{len(games)} games** · tap a category\n\n{lines}",
                   f"{self.p}play <game> or {self.p}<game> · duels need @user")

    def page(self, key: str) -> discord.Embed:
        games = _all_games()
        rows = [(n, d) for n, (d, c) in games.items() if c == key]
        usage = {n: a for n, (_, c, a) in ARCADE.items()}
        text = "\n".join(f"`{self.p}{n}{(' ' + usage[n]) if usage.get(n) else ''}` {d.split(' (')[0][:46]}" for n, d in rows)
        emo, lab = ARCADE_CATS[key]
        return gem(f"{emo} {lab.upper()} · {len(rows)}", text[:4000], "Tap another category · Home to go back")

    async def _home(self, i: discord.Interaction):
        await i.response.edit_message(embed=self.home(), view=self)

    def _mk(self, key):
        async def cb(i: discord.Interaction):
            await i.response.edit_message(embed=self.page(key), view=self)
        return cb

    async def interaction_check(self, i):
        if i.user.id != self.author_id:
            await i.response.send_message("That menu isn't yours. Run the games command yourself.", ephemeral=True)
            return False
        return True

    async def on_timeout(self):
        for c in self.children:
            c.disabled = True
        try:
            await self.message.edit(view=self)
        except (discord.HTTPException, AttributeError):
            pass


@bot.hybrid_command(name="games", aliases=["arcade"], description="Browse all 100 games")
@commands.guild_only()
async def games_cmd(ctx):
    v = GamesView(ctx.author.id, px(ctx))
    v.message = await ctx.send(embed=v.home(), view=v)


# ---------------- futuristic announcements ----------------
# Sci-fi broadcast embeds with a control panel (₹announce), reward buttons and a dashboard page (Announcements).
ANN_TYPES = {
    "update": ("UPDATE", "🟦", 0x00E5FF),
    "alert": ("ALERT", "🟥", 0xFF4D7A),
    "event": ("EVENT", "🟪", 0xB44CFF),
    "maintenance": ("MAINTENANCE", "🟨", 0xFFC24A),
}
ANN_PINGS = ("none", "role", "everyone")
ANN_PING_LABELS = {"none": "Ping: off", "role": "Ping: role", "everyone": "Ping: @everyone"}
ANN_BAR = "▰" * 18


def ann_cfg(guild_id: int) -> dict:
    a = gcfg(guild_id).setdefault("announce", {})
    a.setdefault("channel", None)   # where broadcasts are posted (None = the channel the command ran in)
    a.setdefault("role", None)      # role used by the "role" ping option
    a.setdefault("count", 0)        # broadcasts sent so far (drives the BROADCAST #0001 id)
    a.setdefault("history", [])     # newest-first: {n, t, title, kind, by}
    return a


def ann_embed(kind: str, title: str, body: str, number: int, by_name: str, by_icon=None, fields=()) -> discord.Embed:
    label, icon, color = ANN_TYPES[kind]
    name = (bot.user.name if bot.user else "SENTINEL").upper()
    e = discord.Embed(
        title=f"{icon}  {title}"[:256],
        description=f"```yaml\nBROADCAST: #{number:04d}\nTYPE: {label}\nSTATUS: LIVE\n```\n{body}\n\n`{ANN_BAR}`"[:4000],
        color=discord.Color(color),
        timestamp=discord.utils.utcnow(),
    )
    e.set_author(name=f"◤ {name} // SYSTEM BROADCAST ◢")
    for n, v, inline in fields:
        e.add_field(name=n, value=v, inline=inline)
    e.set_footer(text=f"Transmitted by {by_name}", icon_url=by_icon)
    return e


async def ann_send(guild: discord.Guild, *, kind: str, title: str, body: str, ping: str = "none", by_name: str,
                   by_icon=None, rewards: bool = False, fields=(), fallback=None):
    """Post a broadcast. Used by the ₹announce panel and the dashboard. Returns (channel, number).
    Raises ValueError (no channel), discord.Forbidden / discord.HTTPException (Discord refused)."""
    a = ann_cfg(guild.id)
    ch = guild.get_channel(a["channel"]) if a["channel"] else None
    ch = ch or fallback
    if ch is None:
        raise ValueError("Set a broadcast channel first.")
    n = a["count"] + 1
    content, mentions = None, discord.AllowedMentions.none()
    if ping == "everyone":
        content, mentions = "@everyone", discord.AllowedMentions(everyone=True)
    elif ping == "role" and a["role"]:
        content, mentions = f"<@&{a['role']}>", discord.AllowedMentions(roles=[discord.Object(id=a["role"])])
    await ch.send(content=content, embed=ann_embed(kind, title, body, n, by_name, by_icon, fields),
                  view=RewardsView() if rewards else None, allowed_mentions=mentions)
    a["count"] = n
    a["history"].insert(0, {"n": n, "t": time.time(), "title": title[:80], "kind": kind, "by": by_name})
    del a["history"][20:]
    save_config()
    return ch, n


async def ann_launch(guild: discord.Guild, *, ping: str = "everyone", by_name: str, by_icon=None, fallback=None):
    """The Nuke Guard 007 launch broadcast, with the reward buttons attached."""
    fields = (
        ("🎮 GAMES", f"**21 games** now online in **{guild.name}**", False),
        ("🔹 5 INVITES", "Bot set up in **your server**", True),
        ("👑 25 INVITES", "**Custom build bot** for you", True),
        ("🛒 CREDIT SHOP", "Bots arriving **soon** 👀", False),
    )
    return await ann_send(
        guild, kind="update", title="NUKE GUARD 007 IS ONLINE",
        body="A new generation of protection and games just went live. 🤠\nTap the buttons below to explore the rewards.",
        ping=ping, by_name=by_name, by_icon=by_icon, rewards=True, fields=fields, fallback=fallback)


class RewardsView(discord.ui.View):
    """Persistent reward buttons (registered in setup_hook so they survive restarts)."""

    def __init__(self):
        super().__init__(timeout=None)

    @discord.ui.button(label="5 Invites", emoji="🔹", style=discord.ButtonStyle.primary, custom_id="ann:r5", row=0)
    async def r5(self, interaction: discord.Interaction, button: discord.ui.Button):
        e = discord.Embed(
            title="🔹 5 INVITES REWARD", color=SCI_CYAN,
            description=("Invite **5 people** and **Nuke Guard** gets set up in **your server**.\n\n"
                         "• Anti-nuke + anti-raid protection\n• Full setup done for you\n"
                         "• Logs, quarantine & spam protection\n\n**Claim:** reach 5 invites, then open a ticket."))
        await interaction.response.send_message(embed=e, ephemeral=True)

    @discord.ui.button(label="25 Invites", emoji="👑", style=discord.ButtonStyle.success, custom_id="ann:r25", row=0)
    async def r25(self, interaction: discord.Interaction, button: discord.ui.Button):
        e = discord.Embed(
            title="👑 25 INVITES REWARD", color=SCI_AMBER,
            description=("Invite **25 people** and get a **custom build bot** made for you.\n\n"
                         "• Your own name & branding\n• Features picked by you\n"
                         "• Built and delivered by the team\n\n**Claim:** reach 25 invites, then open a ticket."))
        await interaction.response.send_message(embed=e, ephemeral=True)

    @discord.ui.button(label="21 Games", emoji="🎮", style=discord.ButtonStyle.secondary, custom_id="ann:games", row=1)
    async def games_btn(self, interaction: discord.Interaction, button: discord.ui.Button):
        await interaction.response.send_message(
            f"🎮 All **21 games** are online. Type `{px(interaction.guild)}games` to see them all.", ephemeral=True)

    @discord.ui.button(label="Credit Shop", emoji="🛒", style=discord.ButtonStyle.secondary, custom_id="ann:shop", row=1)
    async def shop_btn(self, interaction: discord.Interaction, button: discord.ui.Button):
        await interaction.response.send_message(
            "🛒 Bots are being added to the **credit shop** soon. Keep your credits ready! 👀", ephemeral=True)

    @discord.ui.button(label="My Invites", emoji="📨", style=discord.ButtonStyle.secondary, custom_id="ann:mine", row=2)
    async def mine_btn(self, interaction: discord.Interaction, button: discord.ui.Button):
        if inv_cfg(interaction.guild.id)["enabled"]:
            total = inv_stats(interaction.guild.id, interaction.user.id)["real"]
        else:
            try:
                invs = await interaction.guild.invites()
            except discord.Forbidden:
                return await interaction.response.send_message("I need **Manage Server** to count invites.", ephemeral=True)
            total = sum(v.uses or 0 for v in invs if v.inviter and v.inviter.id == interaction.user.id)

        def bar(n, goal):
            f = min(n, goal) * 10 // goal
            return "🟩" * f + "⬛" * (10 - f)

        e = discord.Embed(title="📨 YOUR INVITES", color=SCI_CYAN)
        e.add_field(name=f"🔹 5-invite reward ({min(total, 5)}/5)", value=bar(total, 5), inline=False)
        e.add_field(name=f"👑 25-invite reward ({min(total, 25)}/25)", value=bar(total, 25), inline=False)
        e.set_footer(text=f"Total invites: {total}")
        await interaction.response.send_message(embed=e, ephemeral=True)


class AnnConfirm(discord.ui.View):
    def __init__(self, panel: "AnnPanel", kind: str, title: str, body: str):
        super().__init__(timeout=300)
        self.panel, self.kind, self.title_, self.body = panel, kind, title, body

    @discord.ui.button(label="Transmit", emoji="📡", style=discord.ButtonStyle.success)
    async def send(self, interaction: discord.Interaction, button: discord.ui.Button):
        try:
            ch, n = await ann_send(interaction.guild, kind=self.kind, title=self.title_, body=self.body,
                                   ping=self.panel.ping, by_name=interaction.user.display_name,
                                   by_icon=interaction.user.display_avatar.url, rewards=self.panel.rewards,
                                   fallback=interaction.channel)
        except (discord.Forbidden, discord.HTTPException, ValueError) as ex:
            msg = str(ex) if isinstance(ex, ValueError) else "I can't post in that channel."
            return await interaction.response.edit_message(content=f"❌ {msg}", embed=None, view=None)
        await interaction.response.edit_message(content=f"✅ Broadcast **#{n:04d}** transmitted to {ch.mention}.",
                                                embed=None, view=None)

    @discord.ui.button(label="Cancel", emoji="✖️", style=discord.ButtonStyle.danger)
    async def cancel(self, interaction: discord.Interaction, button: discord.ui.Button):
        await interaction.response.edit_message(content="Broadcast cancelled.", embed=None, view=None)


class AnnModal(discord.ui.Modal, title="Compose Broadcast"):
    head = discord.ui.TextInput(label="Title", max_length=80, placeholder="Big update incoming")
    body = discord.ui.TextInput(label="Message", style=discord.TextStyle.paragraph, max_length=1800,
                                placeholder="Write your announcement here...")

    def __init__(self, panel: "AnnPanel"):
        super().__init__()
        self.panel = panel

    async def on_submit(self, interaction: discord.Interaction):
        n = ann_cfg(interaction.guild.id)["count"] + 1
        preview = ann_embed(self.panel.kind, str(self.head), str(self.body), n, interaction.user.display_name,
                            interaction.user.display_avatar.url)
        await interaction.response.send_message(
            "👀 **Preview.** Transmit it?", embed=preview,
            view=AnnConfirm(self.panel, self.panel.kind, str(self.head), str(self.body)), ephemeral=True)


class AnnPanel(discord.ui.View):
    def __init__(self, ctx):
        super().__init__(timeout=300)
        self.ctx, self.kind, self.ping, self.rewards = ctx, "update", "none", False

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id != self.ctx.author.id:
            await interaction.response.send_message("This panel isn't yours.", ephemeral=True)
            return False
        return True

    def embed(self) -> discord.Embed:
        label, icon, color = ANN_TYPES[self.kind]
        a = ann_cfg(self.ctx.guild.id)
        ch = f"<#{a['channel']}>" if a["channel"] else "this channel"
        return discord.Embed(
            title="◤ BROADCAST CONTROL PANEL ◢", color=discord.Color(color),
            description=(f"```yaml\nTYPE: {label}\nPING: {self.ping.upper()}\nREWARD BUTTONS: {'ON' if self.rewards else 'OFF'}\n"
                         f"TOTAL SENT: {a['count']}\n```Target: {ch}\nPick a type, set the ping, then press **Compose**."))

    @discord.ui.select(placeholder="Broadcast type", options=[
        discord.SelectOption(label="Update", value="update", emoji="🟦"),
        discord.SelectOption(label="Alert", value="alert", emoji="🟥"),
        discord.SelectOption(label="Event", value="event", emoji="🟪"),
        discord.SelectOption(label="Maintenance", value="maintenance", emoji="🟨"),
    ])
    async def pick(self, interaction: discord.Interaction, select: discord.ui.Select):
        self.kind = select.values[0]
        await interaction.response.edit_message(embed=self.embed(), view=self)

    @discord.ui.button(label="Ping: off", emoji="🔔", style=discord.ButtonStyle.secondary)
    async def ping_btn(self, interaction: discord.Interaction, button: discord.ui.Button):
        self.ping = ANN_PINGS[(ANN_PINGS.index(self.ping) + 1) % len(ANN_PINGS)]
        if self.ping == "role" and not ann_cfg(interaction.guild.id)["role"]:
            self.ping = "everyone"  # no ping role set yet, skip that step
        button.label = ANN_PING_LABELS[self.ping]
        await interaction.response.edit_message(embed=self.embed(), view=self)

    @discord.ui.button(label="Reward buttons: off", emoji="🎁", style=discord.ButtonStyle.secondary)
    async def rewards_btn(self, interaction: discord.Interaction, button: discord.ui.Button):
        self.rewards = not self.rewards
        button.label = f"Reward buttons: {'on' if self.rewards else 'off'}"
        await interaction.response.edit_message(embed=self.embed(), view=self)

    @discord.ui.button(label="Compose", emoji="✍️", style=discord.ButtonStyle.primary, row=2)
    async def compose(self, interaction: discord.Interaction, button: discord.ui.Button):
        await interaction.response.send_modal(AnnModal(self))


@bot.group(name="announce", aliases=["broadcast"], invoke_without_command=True,
           help="Open the broadcast control panel.  ₹announce")
@commands.guild_only()
@owner_perms(manage_guild=True)
async def announce(ctx):
    panel = AnnPanel(ctx)
    await ctx.send(embed=panel.embed(), view=panel)


@announce.command(name="channel", help="Where broadcasts are posted.  ₹announce channel #channel")
async def announce_channel(ctx, channel: discord.TextChannel):
    ann_cfg(ctx.guild.id)["channel"] = channel.id
    save_config()
    await ctx.send(f"✅ Broadcasts will be transmitted to {channel.mention}.")


@announce.command(name="role", help="Role used by the role ping option.  ₹announce role @role")
async def announce_role(ctx, role: discord.Role):
    ann_cfg(ctx.guild.id)["role"] = role.id
    save_config()
    await ctx.send(f"✅ Role ping set to **{role.name}**.")


@announce.command(name="launch", aliases=["007"], help="Post the Nuke Guard 007 launch broadcast with reward buttons.  ₹announce launch")
async def announce_launch(ctx):
    try:
        await ann_launch(ctx.guild, by_name=ctx.author.display_name, by_icon=ctx.author.display_avatar.url,
                         fallback=ctx.channel)
    except discord.Forbidden:
        return await ctx.send("❌ I can't post in the broadcast channel.")
    except (discord.HTTPException, ValueError) as ex:
        return await ctx.send(f"❌ {ex}")
    try:
        await ctx.message.delete()
    except discord.HTTPException:
        pass


# ---------------- invite tracking ----------------
# Works out which invite each new member used, so invites are counted per person (joins, leaves, fake accounts, bonus).
# Needs the bot to have Manage Server. Powers ₹invites, ₹invitetop, the reward milestones and the dashboard Invites page.
INVITE_MILESTONES = (
    (5, "🔹", "Nuke Guard set up in your server"),
    (25, "👑", "A custom build bot made for you"),
)
INVITE_MIN_ACCOUNT_DAYS = 7     # accounts younger than this when they join count as "fake" (not credited)
inv_cache = {}                  # guild_id -> {code: (uses, inviter_id, max_uses)}
inv_locks = defaultdict(asyncio.Lock)
_inv_save_task = None


def inv_cfg(guild_id: int) -> dict:
    t = gcfg(guild_id).setdefault("invtrack", {})
    t.setdefault("enabled", True)
    t.setdefault("by", {})         # member_id -> [inviter_id (0 = unknown), left (0/1), fake (0/1)]
    t.setdefault("bonus", {})      # inviter_id -> manual +/- adjustment
    t.setdefault("rewarded", {})   # inviter_id -> milestones already announced
    t.setdefault("feed", [])       # newest-first: {t, uid, goal}
    return t


def inv_save_soon() -> None:
    """Debounced save, so a burst of joins doesn't write the config over and over."""
    global _inv_save_task
    if _inv_save_task and not _inv_save_task.done():
        return

    async def _go():
        await asyncio.sleep(5)
        save_config()
    _inv_save_task = asyncio.get_running_loop().create_task(_go())


def inv_table(guild_id: int) -> dict:
    """inviter_id -> [joins, left, fake, real]"""
    rows = {}
    for inv, left, fake in inv_cfg(guild_id)["by"].values():
        if not inv:
            continue
        r = rows.setdefault(inv, [0, 0, 0, 0])
        r[0] += 1
        r[1] += left
        r[2] += fake
        if not left and not fake:
            r[3] += 1
    return rows


def inv_stats(guild_id: int, uid: int) -> dict:
    j, l, f, real = inv_table(guild_id).get(uid, [0, 0, 0, 0])
    b = inv_cfg(guild_id)["bonus"].get(str(uid), 0)
    return {"joins": j, "left": l, "fake": f, "bonus": b, "real": max(0, real + b)}


def inv_leaderboard(guild_id: int, limit: int = 10) -> list:
    t = inv_cfg(guild_id)
    ids = set(inv_table(guild_id)) | {int(u) for u in t["bonus"]}
    rows = [{"uid": u, **inv_stats(guild_id, u)} for u in ids]
    rows = [r for r in rows if r["real"] or r["joins"]]
    rows.sort(key=lambda r: (-r["real"], -r["joins"]))
    return rows[:limit]


def inv_bar(n: int, goal: int) -> str:
    f = min(n, goal) * 10 // goal
    return "🟩" * f + "⬛" * (10 - f)


async def inv_snapshot(guild: discord.Guild):
    try:
        invs = await guild.invites()
    except (discord.Forbidden, discord.HTTPException):
        return None
    return {i.code: (i.uses or 0, i.inviter.id if i.inviter else 0, i.max_uses or 0) for i in invs}


async def inv_refresh(guild: discord.Guild) -> bool:
    snap = await inv_snapshot(guild)
    if snap is None:
        return False
    inv_cache[guild.id] = snap
    return True


async def inv_check_milestones(guild: discord.Guild, uid: int) -> None:
    t = inv_cfg(guild.id)
    real = inv_stats(guild.id, uid)["real"]
    done = t["rewarded"].setdefault(str(uid), [])
    for goal, icon, text in INVITE_MILESTONES:
        if real < goal or goal in done:
            continue
        done.append(goal)
        t["feed"].insert(0, {"t": time.time(), "uid": uid, "goal": goal})
        del t["feed"][30:]
        save_config()
        ch = guild.get_channel(ann_cfg(guild.id)["channel"] or 0) or get_log_channel(guild)
        if ch is None:
            continue
        e = discord.Embed(
            title="🎁 REWARD UNLOCKED", color=SCI_GREEN,
            description=(f"<@{uid}> reached **{goal} invites**.\n\n{icon} **Reward:** {text}\n"
                         f"Open a ticket or message staff to claim it."))
        e.set_footer(text=f"{(bot.user.name if bot.user else 'SENTINEL').upper()} // INVITE TRACKER")
        try:
            await ch.send(embed=e, allowed_mentions=discord.AllowedMentions(users=[discord.Object(id=uid)]))
        except discord.HTTPException:
            pass


@bot.listen("on_ready")
async def inv_on_ready():
    for g in bot.guilds:
        if inv_cfg(g.id)["enabled"] and not await inv_refresh(g):
            logging.info("Invite tracking: no Manage Server in %s", g.id)


@bot.listen("on_guild_join")
async def inv_on_guild_join(guild: discord.Guild):
    await inv_refresh(guild)


@bot.listen("on_invite_create")
async def inv_on_create(invite: discord.Invite):
    if invite.guild and invite.guild.id in inv_cache:
        inv_cache[invite.guild.id][invite.code] = (invite.uses or 0, invite.inviter.id if invite.inviter else 0,
                                                    invite.max_uses or 0)


@bot.listen("on_member_join")
async def inv_on_join(member: discord.Member):
    if member.bot:
        return
    guild = member.guild
    t = inv_cfg(guild.id)
    if not t["enabled"]:
        return
    async with inv_locks[guild.id]:
        old = inv_cache.get(guild.id)
        new = await inv_snapshot(guild)
        if new is None:
            return
        inv_cache[guild.id] = new
        key = str(member.id)
        if key in t["by"]:   # rejoin: same inviter keeps the credit, no double counting
            t["by"][key][1] = 0
            inv_save_soon()
            return
        inviter = 0
        if old is not None:   # the first snapshot after a restart can't say who used what
            used = [c for c, (u, _, _m) in new.items() if u > old.get(c, (0, 0, 0))[0]]
            gone = [c for c, (u, _, m) in old.items() if c not in new and m and u + 1 >= m]  # last use of a limited invite
            pick = used[0] if len(used) == 1 else (gone[0] if not used and len(gone) == 1 else None)
            if pick:
                inviter = (new.get(pick) or old.get(pick))[1]
        fake = 1 if (discord.utils.utcnow() - member.created_at).days < INVITE_MIN_ACCOUNT_DAYS else 0
        t["by"][key] = [inviter, 0, fake]
        inv_save_soon()
    if inviter and not fake:
        await inv_check_milestones(guild, inviter)


@bot.listen("on_member_remove")
async def inv_on_remove(member: discord.Member):
    rec = inv_cfg(member.guild.id)["by"].get(str(member.id))
    if rec and not rec[1]:
        rec[1] = 1
        inv_save_soon()


@bot.command(name="invites", aliases=["inv"], help="Show invite stats.  ₹invites [@user]")
@commands.guild_only()
async def invites_cmd(ctx, member: Optional[discord.Member] = None):
    member = member or ctx.author
    t = inv_cfg(ctx.guild.id)
    if not t["enabled"]:
        return await ctx.send("⚠️ Invite tracking is switched off in this server.")
    st = inv_stats(ctx.guild.id, member.id)
    e = discord.Embed(title="📨 INVITE REPORT", color=SCI_CYAN,
                      description=f"{member.mention}\n```yaml\nREAL INVITES: {st['real']}\n```")
    e.add_field(name="Joins", value=str(st["joins"]), inline=True)
    e.add_field(name="Left", value=str(st["left"]), inline=True)
    e.add_field(name="Fake", value=str(st["fake"]), inline=True)
    if st["bonus"]:
        e.add_field(name="Bonus", value=f"{st['bonus']:+d}", inline=True)
    for goal, icon, text in INVITE_MILESTONES:
        e.add_field(name=f"{icon} {goal} invites ({min(st['real'], goal)}/{goal})",
                    value=inv_bar(st["real"], goal) + (f"\n{text}" if st["real"] >= goal else ""), inline=False)
    rec = t["by"].get(str(member.id))
    e.set_footer(text="Invited by: " + (f"{ctx.guild.get_member(rec[0]).display_name}" if rec and rec[0] and ctx.guild.get_member(rec[0])
                                         else ("unknown" if rec else "not tracked")))
    await ctx.send(embed=e)


@bot.command(name="invitetop", aliases=["inviteboard", "ilb"], help="Top inviters.  ₹invitetop")
@commands.guild_only()
async def invitetop_cmd(ctx):
    if not inv_cfg(ctx.guild.id)["enabled"]:
        return await ctx.send("⚠️ Invite tracking is switched off in this server.")
    rows = inv_leaderboard(ctx.guild.id, 10)
    if not rows:
        return await ctx.send("⚠️ No invites tracked yet. Counting starts from the moment tracking is on.")
    medals = ["🥇", "🥈", "🥉"]
    lines = [f"{medals[i] if i < 3 else f'`{i + 1}.`'} <@{r['uid']}> **{r['real']}** "
             f"· {r['joins']} joined, {r['left']} left, {r['fake']} fake" for i, r in enumerate(rows)]
    e = discord.Embed(title="🏆 INVITE LEADERBOARD", description="\n".join(lines), color=SCI_AMBER)
    await ctx.send(embed=e)


@bot.command(name="inviter", help="Who invited someone.  ₹inviter [@user]")
@commands.guild_only()
async def inviter_cmd(ctx, member: Optional[discord.Member] = None):
    member = member or ctx.author
    rec = inv_cfg(ctx.guild.id)["by"].get(str(member.id))
    if not rec:
        return await ctx.send(f"⚠️ I have no invite record for **{member.display_name}** (they joined before tracking started).")
    if not rec[0]:
        return await ctx.send(f"⚠️ **{member.display_name}** joined with an invite I couldn't identify (vanity link or ambiguous).")
    await ctx.send(f"📨 **{member.display_name}** was invited by <@{rec[0]}>.")


@bot.command(name="invitetrack", help="Switch invite tracking on/off.  ₹invitetrack [on|off]")
@commands.guild_only()
@owner_perms(manage_guild=True)
async def invitetrack_cmd(ctx, state: Optional[str] = None):
    t = inv_cfg(ctx.guild.id)
    if state and state.lower() in ("on", "off"):
        t["enabled"] = state.lower() == "on"
        save_config()
        if t["enabled"] and not await inv_refresh(ctx.guild):
            return await ctx.send("⚠️ Tracking is on, but I need the **Manage Server** permission to see invites.")
    ok = await inv_refresh(ctx.guild) if t["enabled"] else False
    await ctx.send(f"{'✅' if t['enabled'] and ok else '⚠️'} Invite tracking is **{'on' if t['enabled'] else 'off'}**"
                   f"{'' if ok or not t['enabled'] else ' (missing Manage Server)'}. {len(t['by'])} member(s) tracked.")


@bot.command(name="invitebonus", help="Add or remove invites manually.  ₹invitebonus @user 5  (negative removes)")
@commands.guild_only()
@owner_perms(manage_guild=True)
async def invitebonus_cmd(ctx, member: discord.Member, amount: int):
    if not -1000 <= amount <= 1000:
        return await ctx.send("❌ Pick an amount between -1000 and 1000.")
    t = inv_cfg(ctx.guild.id)
    t["bonus"][str(member.id)] = t["bonus"].get(str(member.id), 0) + amount
    save_config()
    await ctx.send(f"✅ **{member.display_name}** now has **{inv_stats(ctx.guild.id, member.id)['real']}** invites.")
    await inv_check_milestones(ctx.guild, member.id)


# ---------------- message tracker ----------------
# Counts every message per channel AND per member, per day (UTC). Saved with the rest of the server config
# (so it goes to your data centre). Daily detail is kept for MSGTRACK_KEEP_DAYS; all-time totals are kept forever.
# Powers ₹messages (aliases ₹msgs, ₹msgcount) and ₹msgtrack on|off.
MSGTRACK_KEEP_DAYS = 35
MSG_PERIODS = {
    "daily": 1, "day": 1, "today": 1, "d": 1,
    "weekly": 7, "week": 7, "w": 7,
    "monthly": 30, "month": 30, "m": 30,
    "all": None, "alltime": None, "total": None,
}
_mt_save_task = None


def mt_cfg(guild_id: int) -> dict:
    t = gcfg(guild_id).setdefault("msgtrack", {})
    t.setdefault("enabled", True)
    t.setdefault("days", {})   # "YYYY-MM-DD" -> {channel_id: {user_id: count}}
    t.setdefault("all", {})    # channel_id -> {user_id: count}   (never pruned)
    t.setdefault("since", time.time())
    return t


def mt_save_soon() -> None:
    """Debounced save: a busy chat must not rewrite the config on every message."""
    global _mt_save_task
    if _mt_save_task and not _mt_save_task.done():
        return

    async def _go():
        await asyncio.sleep(60)
        save_config()
    _mt_save_task = asyncio.get_running_loop().create_task(_go())


@bot.listen("on_message")
async def mt_on_message(message: discord.Message):
    if message.guild is None or message.author.bot or message.webhook_id:
        return
    t = mt_cfg(message.guild.id)
    if not t["enabled"]:
        return
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    cid, uid = str(message.channel.id), str(message.author.id)
    if day not in t["days"]:   # first message of a new day: drop days we no longer need
        cutoff = (datetime.now(timezone.utc) - timedelta(days=MSGTRACK_KEEP_DAYS)).strftime("%Y-%m-%d")
        for d in [d for d in t["days"] if d < cutoff]:
            del t["days"][d]
    chan = t["days"].setdefault(day, {}).setdefault(cid, {})
    chan[uid] = chan.get(uid, 0) + 1
    allc = t["all"].setdefault(cid, {})
    allc[uid] = allc.get(uid, 0) + 1
    mt_save_soon()


def mt_collect(guild_id: int, days: Optional[int], cid: Optional[int], uid: Optional[int]):
    """Returns (total, {channel_id: n}, {user_id: n}) for the filter."""
    t = mt_cfg(guild_id)
    if days is None:
        sources = [t["all"]]
    else:
        today = datetime.now(timezone.utc)
        sources = [t["days"].get((today - timedelta(days=i)).strftime("%Y-%m-%d"), {}) for i in range(days)]
    by_c, by_u, total = defaultdict(int), defaultdict(int), 0
    for src in sources:
        for c, users in src.items():
            if cid and c != str(cid):
                continue
            for u, n in users.items():
                if uid and u != str(uid):
                    continue
                by_c[int(c)] += n
                by_u[int(u)] += n
                total += n
    return total, by_c, by_u


def mt_top(d: dict, limit: int = 10) -> list:
    return sorted(d.items(), key=lambda kv: -kv[1])[:limit]


@bot.command(name="messages", aliases=["msgs", "msgcount"],
             help="Message counts per channel / member.  ₹messages [daily|weekly|monthly|all] [#channel] [@user]")
@commands.guild_only()
async def messages_cmd(ctx, *, args: str = ""):
    days, label_key = 1, "daily"
    channel = member = None
    for tok in args.split():
        low = tok.lower()
        if low in MSG_PERIODS:
            days, label_key = MSG_PERIODS[low], low
            continue
        try:
            channel = await commands.GuildChannelConverter().convert(ctx, tok)
            continue
        except commands.BadArgument:
            pass
        try:
            member = await commands.MemberConverter().convert(ctx, tok)
            continue
        except commands.BadArgument:
            return await ctx.send(f"❌ I don't understand `{tok}`. Use: `{px(ctx)}messages daily|weekly|monthly|all [#channel] [@user]`.")
    t = mt_cfg(ctx.guild.id)
    total, by_c, by_u = mt_collect(ctx.guild.id, days, channel.id if channel else None, member.id if member else None)
    label = {1: "Today (UTC)", 7: "Last 7 days", 30: "Last 30 days", None: "All time"}[days]
    scope = [x.mention for x in (channel, member) if x] or ["whole server"]
    e = discord.Embed(title="📊 MESSAGE TRACKER", color=SCI_CYAN,
                      description=f"**{label}** · {' · '.join(scope)}\n```yaml\nMESSAGES: {total:,}\n```")
    if not channel and by_c:
        lines = []
        for i, (cid, n) in enumerate(mt_top(by_c), 1):
            ch = ctx.guild.get_channel_or_thread(cid)
            lines.append(f"`{i}.` {ch.mention if ch else f'#deleted-{cid}'} — **{n:,}**")
        e.add_field(name="By channel", value="\n".join(lines), inline=False)
    if not member and by_u:
        lines = [f"`{i}.` <@{uid}> — **{n:,}**" for i, (uid, n) in enumerate(mt_top(by_u), 1)]
        e.add_field(name="Top members", value="\n".join(lines), inline=False)
    if not t["enabled"]:
        e.set_footer(text="⚠ Tracking is switched OFF in this server")
    elif total == 0:
        e.set_footer(text="Nothing tracked for this filter yet · counting started "
                          + datetime.fromtimestamp(t["since"], timezone.utc).strftime("%Y-%m-%d"))
    else:
        e.set_footer(text="Counting since " + datetime.fromtimestamp(t["since"], timezone.utc).strftime("%Y-%m-%d"))
    await ctx.send(embed=e, allowed_mentions=discord.AllowedMentions.none())


@bot.command(name="msgtrack", help="Switch message tracking on/off.  ₹msgtrack [on|off]")
@commands.guild_only()
@owner_perms(manage_guild=True)
async def msgtrack_cmd(ctx, state: Optional[str] = None):
    t = mt_cfg(ctx.guild.id)
    if state and state.lower() in ("on", "off"):
        t["enabled"] = state.lower() == "on"
        save_config()
    chans = len(t["all"])
    await ctx.send(f"{'✅' if t['enabled'] else '⚠️'} Message tracking is **{'on' if t['enabled'] else 'off'}**. "
                   f"{chans} channel(s) tracked.")


# ---------------- error handling ----------------
@bot.event
async def on_command_error(ctx, error):
    if isinstance(error, commands.CommandNotFound):
        return
    if isinstance(error, SecurityOnly):
        return await ctx.send("❌ 🔐 Anti-raid, anti-nuke and auto-mod are for the **server owner** and the **bot owner** only. "
                              "Admins keep the utility and moderation commands.")
    if isinstance(error, commands.MissingPermissions):
        return await ctx.send("❌ You don't have permission for that.")
    if isinstance(error, commands.CheckFailure):
        return await ctx.send("❌ You can't use that here.")
    if isinstance(error, (commands.MemberNotFound, commands.RoleNotFound, commands.ChannelNotFound)):
        return await ctx.send("❌ I couldn't find that member/role/channel.")
    if isinstance(error, (commands.MissingRequiredArgument, commands.BadArgument)):
        return await ctx.send(f"❌ Check your arguments. See `{px(ctx)}help {ctx.command}`.")
    if isinstance(error, commands.CommandInvokeError) and isinstance(error.original, discord.Forbidden):
        return await ctx.send("❌ I'm missing permissions or my role is too low for that.")
    logging.exception("Command error", exc_info=error)


bot.run(os.environ["DISCORD_TOKEN"])
