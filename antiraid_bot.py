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
def to_py(obj) -> str:
    """Serialize plain data (dict/list/str/int/float/bool/None) as a Python literal."""
    return pprint.pformat(obj, width=100, sort_dicts=False)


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
DC_CATEGORY = "📦 Guild Data"
DC_GID_RE = re.compile(r"\[GID:(\d+)\]")
CFG_DC_FILE = "antiraid-config.py"

dc_guild_id = None
dc_chan_ids = {}              # guild_id -> channel id in the data centre
dc_msg_ids = {}               # (guild_id, filename) -> message id
dc_locks = defaultdict(asyncio.Lock)
dc_named = set()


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


async def dc_create_channel(gid: int):
    dc = dc_guild()
    g = bot.get_guild(gid)
    name = "global-data" if gid == 0 else dc_slug(g.name if g else "", gid)
    if any(c.name == name for c in dc.text_channels):
        name = f"{name[:90]}-{str(gid)[-4:]}"
    # a category holds 50 channels max: use the first one with room, else make a new one
    cats = sorted((c for c in dc.categories if c.name.startswith(DC_CATEGORY)), key=lambda c: c.name)
    category = next((c for c in cats if len(c.channels) < 50), None)
    kwargs = {}
    if category is None:
        base = cats[0] if cats else None
        ow = dict(base.overwrites) if base else {
            dc.default_role: discord.PermissionOverwrite(view_channel=False),
            dc.me: discord.PermissionOverwrite(view_channel=True, send_messages=True,
                                               read_message_history=True, attach_files=True,
                                               manage_messages=True),
        }
        category = await dc.create_category(
            DC_CATEGORY if not cats else f"{DC_CATEGORY} {len(cats) + 1}", overwrites=ow, reason="Data centre")
    kwargs["overwrites"] = dict(category.overwrites)
    ch = await dc.create_text_channel(
        name, category=category, topic=f"[GID:{gid}] Bot data for {'bot-wide (global blacklist)' if gid == 0 else (g.name if g else gid)}"[:1000],
        reason="Data centre: new guild", **kwargs)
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


async def dc_write(gid: int, filename: str, payload: str) -> bool:
    dc = dc_guild()
    if not dc or gid == dc_guild_id:
        return False
    async with dc_locks[gid]:
        ch = dc_find_channel(gid) or await dc_create_channel(gid)
        g = bot.get_guild(gid)
        if g and gid not in dc_named:  # keep the channel name in step with the guild name
            dc_named.add(gid)
            want = dc_slug(g.name, gid)
            if ch.name not in (want, f"{want[:90]}-{str(gid)[-4:]}"):
                try:
                    await ch.edit(name=want, topic=f"[GID:{gid}] Bot data for {g.name}"[:1000])
                except discord.HTTPException:
                    pass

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


cfg = load_config()


def gcfg(guild_id: int) -> dict:
    g = cfg.setdefault(str(guild_id), {})
    g.setdefault("log_channel", None)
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
    "INVITE_LIMIT": ("Invite messages before mute", 1, 20),
    "INVITE_WINDOW": ("Invite window (seconds)", 5, 300),
    "JOIN_LIMIT": ("Joins that count as a raid", 3, 100),
    "JOIN_WINDOW": ("Join window (seconds)", 3, 120),
    "MUTE_MINUTES": ("Auto-mute length (minutes)", 1, 40320),
    "NEW_ACCOUNT_DAYS": ("Flag accounts younger than (days)", 0, 90),
    "WARN_MUTE_AT": ("Warnings before auto-mute (0 = off)", 0, 20),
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


async def threat(guild, title, description, color=discord.Color.red(), user=None):
    """Post a threat/action log embed to the designated channel."""
    dashboard.record(guild.id, title, description)
    clean = lambda x: str(x).replace("*", "").replace("`", "")
    hist = gcfg(guild.id)["history"]
    hist.insert(0, {"t": int(time.time()), "title": clean(title)[:120], "text": clean(description)[:300]})
    del hist[200:]
    save_config()
    ch = get_log_channel(guild)
    if not ch:
        return
    embed = discord.Embed(
        title=title, description=description, color=color, timestamp=discord.utils.utcnow()
    )
    embed.set_author(name="◈ THREAT FEED")
    if user:
        embed.set_footer(text=f"User ID: {user.id}")
        embed.set_thumbnail(url=user.display_avatar.url)
    try:
        await ch.send(embed=embed, allowed_mentions=discord.AllowedMentions.none())
    except discord.HTTPException:
        pass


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


async def punish(member: discord.Member, reason: str, trigger: str = ""):
    """Mute, clear recent messages, and send a threat log."""
    if member.is_timed_out():
        await clear_user(member)
        return
    try:
        mins = lim(member.guild.id, "MUTE_MINUTES")
        await member.timeout(timedelta(minutes=mins), reason=f"Anti-raid: {reason}")
        muted = f"Muted for {mins}m"
    except discord.HTTPException:
        muted = "⚠️ Could NOT mute (check role position/permissions)"
    deleted = await clear_user(member)
    desc = f"**User:** {member.mention} (`{member}`)\n**Action:** {muted}\n**Cleared:** {deleted} message(s)"
    if trigger:
        desc += f"\n**Trigger:** {trigger[:300]}"
    await threat(member.guild, f"🛡️ Threat: {reason}", desc, user=member)

    dq = punished[member.guild.id]
    dq.append((time.time(), member.id))
    prune(dq, RAID_PUNISH_WINDOW, key=lambda x: x[0])
    users = {uid for _, uid in dq}
    if len(users) >= RAID_PUNISH_LIMIT:
        asyncio.create_task(trigger_raid(
            member.guild,
            f"**{len(users)} users** were auto-punished within {RAID_PUNISH_WINDOW}s (coordinated spam).",
        ))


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
    await threat(guild, "🚨 RAID DETECTED — locking down", details, color=discord.Color.dark_red())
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
            await punish(member, "Invite spam", message.content)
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
        await punish(member, reason, message.content)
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
        try:
            await member.timeout(timedelta(minutes=WARN_MUTE_MINUTES), reason=f"{len(w)} warnings")
            extra = f" Auto-muted for {WARN_MUTE_MINUTES}m ({len(w)} warnings)."
        except discord.HTTPException:
            extra = " ⚠️ Auto-mute failed (check role position)."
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
    await threat(guild, "🛡️ Nuke Guard", message, color=discord.Color.dark_red())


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
            ("warn @user [reason]", f"warn · auto-mute at {WARN_MUTE_AT}"),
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
            ("blackout @user", "Blackout Duel: hidden 4x4 grid with bombs, steals, shields and scanners (alias: bo)"),
        ]),
        ("👑", "Owner", [
            ("/set data centre", "bot owner: make this server the data centre"),
            ("gblacklist [add|remove] @user|id", "bot owner: global ban on sight"),
            ("dashaccess [grant|revoke] @user section:level", "server/bot owner: delegate dashboard sections"),
        ]),
    ]


SECURE_MODULES = {"Anti-Raid", "Auto-Mod", "Security Anti-Nuke"}


def _help_line(p: str, usage: str, desc: str) -> str:
    cmd = usage if usage.startswith("/") else f"{p}{usage}"
    return f"▸ `{cmd}` ⟶ {desc}"


def help_embed(idx: int, p: str) -> discord.Embed:
    pages = help_pages(p)
    emoji, title, rows = pages[idx]
    name = (bot.user.name if bot.user else "Help").upper()
    total = sum(len(r) for _, _, r in pages)
    if idx == 0:
        mods = "\n".join(f"[{i:02d}] {t.upper().ljust(14, '·')} {len(r):>2}" for i, (e_, t, r) in enumerate(pages))
        e = discord.Embed(
            title=f"◤ {name} // COMMAND MATRIX ◢",
            description=(f"```\n> SYSTEM ONLINE\n> PREFIX   : {p}  (slash commands too)\n"
                         f"> MODULES  : {len(pages)}\n> COMMANDS : {total}\n```"
                         f"**◈ MODULES**\n```\n{mods}\n```"
                         f"Use the selector or **PREV / NEXT** to switch modules.\n"
                         f"Scan for a command: `{p}help mute someone`"),
            color=SCI_CYAN,
        )
        e.add_field(name="◈ MODULE 00 // CORE", value="\n".join(_help_line(p, u, d) for u, d in rows), inline=False)
    else:
        lock = "🔐 **Server owner & bot owner only**\n" if title in SECURE_MODULES else ""
        e = discord.Embed(
            title=f"◈ MODULE {idx:02d} // {title.upper()}",
            description=lock + "\n".join(_help_line(p, u, d) for u, d in rows),
            color=SCI_CYAN,
        )
    e.set_footer(text=f"{name} // MODULE {idx:02d}/{len(pages) - 1:02d} · {len(rows)} COMMANDS")
    return e


class HelpView(discord.ui.View):
    def __init__(self, author_id: int, prefix: str):
        super().__init__(timeout=180)
        self.author_id = author_id
        self.prefix = prefix
        self.idx = 0
        self.message = None
        pages = help_pages(prefix)
        self.select = discord.ui.Select(
            placeholder="⟡ SELECT MODULE…",
            options=[discord.SelectOption(label=t, value=str(i), emoji=e, description=("🔐 owners only · " if t in SECURE_MODULES else "") + f"{len(r)} commands")
                     for i, (e, t, r) in enumerate(pages)],
            row=0,
        )
        self.select.callback = self.on_select
        self.add_item(self.select)

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id != self.author_id:
            await interaction.response.send_message("That menu isn't yours — run the help command yourself.",
                                                    ephemeral=True)
            return False
        return True

    async def _go(self, interaction: discord.Interaction, idx: int):
        self.idx = idx % len(help_pages(self.prefix))
        await interaction.response.edit_message(embed=help_embed(self.idx, self.prefix), view=self)

    async def on_select(self, interaction: discord.Interaction):
        await self._go(interaction, int(self.select.values[0]))

    @discord.ui.button(label="PREV", emoji="◀️", style=discord.ButtonStyle.secondary, row=1)
    async def prev_btn(self, interaction: discord.Interaction, button: discord.ui.Button):
        await self._go(interaction, self.idx - 1)

    @discord.ui.button(label="⌂ HOME", style=discord.ButtonStyle.primary, row=1)
    async def home_btn(self, interaction: discord.Interaction, button: discord.ui.Button):
        await self._go(interaction, 0)

    @discord.ui.button(label="NEXT", emoji="▶️", style=discord.ButtonStyle.secondary, row=1)
    async def next_btn(self, interaction: discord.Interaction, button: discord.ui.Button):
        await self._go(interaction, self.idx + 1)

    async def on_timeout(self):
        for item in self.children:
            item.disabled = True
        if self.message:
            try:
                await self.message.edit(view=self)
            except discord.HTTPException:
                pass


HELP_STOP = {"how", "do", "i", "to", "a", "an", "the", "someone", "me", "can", "you", "my", "is", "of", "on"}


@bot.hybrid_command(name="help", description="Browse every command, or search (help mute someone)")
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
        terms = [t for t in re.findall(r"\w+", q) if t not in HELP_STOP]
        scored = []
        for emoji, title, rows in help_pages(p):
            for usage, desc in rows:
                hay = f"{usage} {desc} {title}".lower()
                score = sum(1 for t in terms if t in hay or (len(t) > 3 and t[:4] in hay))
                if score:
                    scored.append((score, _help_line(p, usage, desc)))
        scored.sort(key=lambda x: -x[0])
        if not scored:
            return await ctx.send(f"⚠️ NO SIGNAL for **{query[:80]}**. Try `{p}help` to browse every module.")
        return await ctx.send(embed=discord.Embed(
            title=f"◈ SCAN RESULTS // “{query[:60]}”",
            description="\n".join(line for _, line in scored[:6]), color=SCI_CYAN))
    view = HelpView(ctx.author.id, p)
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
    ("Blackout Duel + owner fixes", [
        "New game: `blackout @user` (alias `bo`), a two-player duel on a hidden 4x4 grid of bombs, charges, thieves, shields and scanners.",
        "The bot owner and server owner can now receive any role without Nuke Guard reverting it.",
        "The bot owner passes every command permission check and the role hierarchy checks.",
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
    e.add_field(name="Punishment", value=f"Mute {lim(gid, 'MUTE_MINUTES')}m + clear last {CLEAR_HISTORY_SECONDS // 60}m of messages")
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
    try:
        await bl_enforce(guild)
    except Exception:
        logging.exception("Blacklist scan failed for new guild %s", guild.id)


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
async def setup_data_centre(guild: discord.Guild):
    """Turn `guild` into the data centre and copy every server's data into it. Returns (ok, failed)."""
    global dc_guild_id
    prev = dc_guild()
    ow = {
        guild.default_role: discord.PermissionOverwrite(view_channel=False),
        guild.me: discord.PermissionOverwrite(view_channel=True, send_messages=True, read_message_history=True,
                                              attach_files=True, manage_messages=True),
    }
    cat = next((c for c in guild.categories if c.name.startswith(DC_CATEGORY)), None)
    if not cat:
        cat = await guild.create_category(DC_CATEGORY, overwrites=ow, reason="Data centre setup")
    info = next((c for c in guild.text_channels if c.topic and DC_MARKER in c.topic), None)
    if not info:
        info = await guild.create_text_channel(
            "data-centre-info", category=cat, reason="Data centre setup",
            topic=f"{DC_MARKER} The bot stores each server's data in its own channel here. Do not delete.")
        await info.send("📦 **Data centre.** Each server the bot is in gets its own channel here "
                        "(named after the server). Don't rename, delete or share these channels — they hold "
                        "moderation data, whitelists and backups.")
    if prev and prev.id != guild.id:  # retire the old marker so discovery finds only the new one
        for c in prev.text_channels:
            if c.topic and DC_MARKER in c.topic:
                try:
                    await c.edit(topic=c.topic.replace(DC_MARKER, "").strip() or None)
                except discord.HTTPException:
                    pass
    dc_guild_id = guild.id
    dc_chan_ids.clear()
    dc_msg_ids.clear()
    dc_named.clear()
    saved_cache.clear()
    ok = failed = 0
    for g in list(bot.guilds):
        if g.id == guild.id:
            continue
        try:
            await _load(g.id)       # pulls data from the old storage if needed
            gcfg(g.id)
            async with _locks[g.id]:
                await _save(g.id)
            payload = to_py(cfg[str(g.id)])
            await dc_write(g.id, CFG_DC_FILE, payload)
            saved_cache[str(g.id)] = payload
            ok += 1
        except Exception:
            logging.exception("Data centre copy failed for guild %s", g.id)
            failed += 1
    return ok, failed


async def _data_centre_flow(guild: discord.Guild) -> str:
    me = guild.me.guild_permissions
    if not (me.administrator or (me.manage_channels and me.manage_roles)):
        return "❌ I need **Administrator** (or Manage Channels + Manage Roles) in this server first."
    try:
        ok, failed = await setup_data_centre(guild)
    except discord.HTTPException as e:
        return f"❌ Setup failed: {e}"
    extra = f"\n⚠️ {failed} server(s) failed — check the logs and run this again." if failed else ""
    return (f"✅ **{guild.name}** is now the data centre. {ok} server(s) have their own channel here "
            f"(new servers get one automatically).{extra}\nKeep this server private — only you should be in it.")


setgroup = app_commands.Group(name="set", description="Bot-owner settings", guild_only=True)
dataset = app_commands.Group(name="data", description="Data storage", parent=setgroup)


@dataset.command(name="centre", description="Make THIS server the bot's data centre (bot owner only)")
async def set_data_centre(interaction: discord.Interaction):
    if not is_bot_owner(interaction.user):
        return await reply(interaction, "Only the bot owner can use this.")
    await interaction.response.defer(ephemeral=True)
    await interaction.followup.send(await _data_centre_flow(interaction.guild), ephemeral=True)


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
    async with ctx.typing():
        await ctx.send(await _data_centre_flow(ctx.guild))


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
    if ctx.author.id in BO_ACTIVE or opponent.id in BO_ACTIVE:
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
