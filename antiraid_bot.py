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
import os
import re
import asyncio
import json
import time
import logging
from collections import defaultdict, deque
from datetime import timedelta
from typing import Optional

import discord
from aiohttp import web
from discord import app_commands
from discord.ext import commands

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
MENTION_LIMIT = 5             # users + roles mentioned in ONE message = mass ping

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

QUARANTINE_ROLE_NAME = "Quarantined"

FALLBACK_LOG_CHANNEL = "mod-log"  # used until ₹setlog is run
CONFIG_FILE = "config.json"       # local fallback when STORAGE_CHANNEL_ID is not set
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
bot = commands.Bot(command_prefix=PREFIX, intents=intents, help_command=None, case_insensitive=True)

recent_msgs = defaultdict(deque)   # user_id -> deque[(ts, message)]
invite_hits = defaultdict(deque)   # user_id -> deque[ts]
joins = defaultdict(deque)         # guild_id -> deque[ts]
punished = defaultdict(deque)   # guild_id -> deque[(ts, user_id)]
lockdown_busy = set()           # guild_ids currently being locked down


# ---------------- persistent config ----------------
def load_config() -> dict:
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


storage_channel = None
storage_msgs = {}     # guild_id -> id of the bot's storage message for that guild
saved_cache = {}      # guild_id -> last JSON written (skip unchanged writes)
save_task = None
save_dirty = False


async def _write_storage():
    """Write each server's settings to its own message (a JSON attachment) in the storage channel."""
    global save_dirty
    while save_dirty:
        await asyncio.sleep(1)  # batch bursts of changes (e.g. during a lockdown)
        save_dirty = False
        for gid, data in list(cfg.items()):
            payload = json.dumps(data, indent=1)
            if saved_cache.get(gid) == payload:
                continue

            def make_file():
                return discord.File(io.BytesIO(payload.encode("utf-8")), filename=f"{gid}.json")

            try:
                mid = storage_msgs.get(gid)
                if mid:
                    try:
                        await storage_channel.get_partial_message(mid).edit(
                            content=f"guild:{gid}", attachments=[make_file()]
                        )
                    except discord.NotFound:
                        mid = None  # message was deleted: recreate it
                if not mid:
                    msg = await storage_channel.send(content=f"guild:{gid}", file=make_file())
                    storage_msgs[gid] = msg.id
                saved_cache[gid] = payload
            except discord.HTTPException:
                logging.exception("Storage save failed for guild %s (will retry on next change)", gid)


def save_config():
    """Persist settings: storage channel if STORAGE_CHANNEL_ID is set, otherwise config.json."""
    global save_task, save_dirty
    if storage_channel:
        save_dirty = True
        if save_task is None or save_task.done():
            save_task = asyncio.get_running_loop().create_task(_write_storage())
    else:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)


async def init_storage():
    """Load saved settings from the storage channel (fails loudly if it can't be reached)."""
    global storage_channel
    if not STORAGE_CHANNEL_ID:
        logging.warning("STORAGE_CHANNEL_ID not set - using local config.json (lost on hosts with a wiped disk)")
        return
    storage_channel = await bot.fetch_channel(int(STORAGE_CHANNEL_ID))
    loaded = 0
    async for m in storage_channel.history(limit=None, oldest_first=True):
        if m.author.id != bot.user.id or not m.content.startswith("guild:") or not m.attachments:
            continue
        gid = m.content[len("guild:"):].strip()
        try:
            data = json.loads((await m.attachments[0].read()).decode("utf-8"))
        except Exception:
            logging.exception("Could not read storage message %s", m.id)
            continue
        cfg[gid] = data
        storage_msgs[gid] = m.id
        saved_cache[gid] = json.dumps(data, indent=1)
        loaded += 1
    logging.info("Loaded settings for %s server(s) from the storage channel", loaded)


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
    return g


def is_enabled(guild: discord.Guild) -> bool:
    return gcfg(guild.id)["enabled"]


# ---------------- helpers ----------------
def is_staff(member: discord.Member) -> bool:
    p = member.guild_permissions
    return p.administrator or p.manage_messages or p.manage_guild


def is_exempt(member: discord.Member) -> bool:
    return is_staff(member) or member.id in gcfg(member.guild.id)["trusted"]


def get_log_channel(guild: discord.Guild):
    cid = gcfg(guild.id).get("log_channel")
    ch = guild.get_channel(cid) if cid else None
    if not ch and os.environ.get("LOG_CHANNEL_ID", "").isdigit():
        ch = guild.get_channel(int(os.environ["LOG_CHANNEL_ID"]))
    return ch or discord.utils.get(guild.text_channels, name=FALLBACK_LOG_CHANNEL)


async def threat(guild, title, description, color=discord.Color.red(), user=None):
    """Post a threat/action log embed to the designated channel."""
    ch = get_log_channel(guild)
    if not ch:
        return
    embed = discord.Embed(
        title=title, description=description, color=color, timestamp=discord.utils.utcnow()
    )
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
    dq = recent_msgs[member.id]
    prune(dq, CLEAR_HISTORY_SECONDS, key=lambda x: x[0])
    deleted = 0
    for _, msg in list(dq):
        try:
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
        await member.timeout(timedelta(minutes=MUTE_MINUTES), reason=f"Anti-raid: {reason}")
        muted = f"Muted for {MUTE_MINUTES}m"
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


def spam_reason(message: discord.Message, history: deque, now: float):
    if len(message.mentions) + len(message.role_mentions) >= MENTION_LIMIT:
        return "Mass mention"
    fast = sum(1 for ts, _ in history if ts >= now - FLOOD_WINDOW)
    if fast >= FLOOD_LIMIT:
        return "Message flooding"
    text = message.content.strip().lower()
    if text:
        dupes = sum(
            1 for ts, m in history
            if ts >= now - DUP_WINDOW and m.content.strip().lower() == text
        )
        if dupes >= DUP_LIMIT:
            return "Duplicate spam"
    return None


def can_act(ctx: commands.Context, target: discord.Member) -> str | None:
    """Return an error string if the invoker/bot may not act on target, else None."""
    if target == ctx.guild.owner:
        return "You can't do that to the server owner."
    if target == ctx.author:
        return "You can't do that to yourself."
    if ctx.author != ctx.guild.owner and target.top_role >= ctx.author.top_role:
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
    runner = web.AppRunner(app)
    await runner.setup()
    port = int(os.environ.get("PORT", 10000))
    await web.TCPSite(runner, "0.0.0.0", port).start()
    logging.info("Health server listening on port %s", port)


async def setup_hook():
    await init_storage()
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
        f"(or `{PREFIX}antiraid unlock`).",
        color=discord.Color.dark_red(),
    )


# ---------------- auto-moderation ----------------
@bot.event
async def on_ready():
    logging.info("Logged in as %s (%s)", bot.user, bot.user.id)
    if not BOT_OWNER_ID:
        logging.warning("BOT_OWNER_ID not set - only server owners can manage /antinuke and /whitelist")
    for guild in bot.guilds:  # preload Nuke Guard data
        await _load(guild.id)


@bot.event
async def on_message(message: discord.Message):
    if message.author.bot or not message.guild:
        return
    member = message.author
    if (not isinstance(member, discord.Member)
            or not is_enabled(message.guild)
            or is_exempt(member)):
        await bot.process_commands(message)
        return

    now = time.time()
    history = recent_msgs[member.id]
    history.append((now, message))
    prune(history, CLEAR_HISTORY_SECONDS, key=lambda x: x[0])

    # Invite spam
    codes = {c.lower() for c in INVITE_RE.findall(message.content)}
    bad = codes - {c.lower() for c in ALLOWED_INVITE_CODES}
    if bad:
        try:
            await message.delete()
        except discord.HTTPException:
            pass
        hits = invite_hits[member.id]
        hits.append(now)
        prune(hits, INVITE_WINDOW)
        if len(hits) >= INVITE_LIMIT:
            hits.clear()
            await punish(member, "Invite spam", message.content)
        return

    # Flooding / duplicates / mass mentions
    reason = spam_reason(message, history, now)
    if reason:
        await punish(member, reason, message.content)
        return

    await bot.process_commands(message)


@bot.event
async def on_member_join(member: discord.Member):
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
    if not is_enabled(member.guild):
        return
    now = time.time()
    dq = joins[member.guild.id]
    dq.append(now)
    prune(dq, JOIN_WINDOW)

    if len(dq) >= JOIN_LIMIT:
        asyncio.create_task(trigger_raid(member.guild, f"**{len(dq)} joins in {JOIN_WINDOW}s.**"))

    age_days = (discord.utils.utcnow() - member.created_at).days
    if age_days < NEW_ACCOUNT_DAYS:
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
@commands.has_permissions(manage_guild=True)
async def antiraid(ctx):
    g = gcfg(ctx.guild.id)
    state = "🟢 ENABLED" if g["enabled"] else "🔴 DISABLED"
    lock = f"🔒 {len(g['locked'])} channel(s) locked" if g["locked"] else "🔓 No lockdown active"
    log_ch = get_log_channel(ctx.guild)
    await ctx.send(
        f"**Anti-raid:** {state}\n{lock}\n**Log channel:** {log_ch.mention if log_ch else 'not set (use ₹setlog)'}"
    )


@antiraid.command(name="enable", description="Turn anti-raid protection ON")
@commands.guild_only()
@commands.has_permissions(manage_guild=True)
async def antiraid_enable(ctx):
    gcfg(ctx.guild.id)["enabled"] = True
    save_config()
    await ctx.send("🟢 Anti-raid **enabled**. Spam protection and raid lockdown are now active.")
    await threat(ctx.guild, "🟢 Anti-raid enabled", f"By {ctx.author.mention}.", color=discord.Color.green())


@antiraid.command(name="disable", description="Turn anti-raid protection OFF (also lifts any lockdown)")
@commands.guild_only()
@commands.has_permissions(manage_guild=True)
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
@commands.has_permissions(manage_guild=True)
async def antiraid_lockdown(ctx):
    await ctx.defer()
    count = await lockdown_guild(ctx.guild, f"Manual lockdown by {ctx.author}")
    await ctx.send(f"🔒 Lockdown active — {count} channel(s) locked.")
    await threat(ctx.guild, "🔒 Manual lockdown", f"By {ctx.author.mention}. **{count}** channel(s) locked.",
                 color=discord.Color.dark_red())


@antiraid.command(name="unlock", description="Lift the lockdown and restore channel permissions")
@commands.guild_only()
@commands.has_permissions(manage_guild=True)
async def antiraid_unlock(ctx):
    await ctx.defer()
    if not gcfg(ctx.guild.id)["locked"]:
        return await ctx.send("🔓 No lockdown is active (or its saved state was lost after a restart — "
                              f"use `{PREFIX}unlock` in each channel).")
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


# ---------------- manual moderation commands ----------------
@bot.command(help="Set the threat-log channel.  ₹setlog #channel")
@commands.has_permissions(manage_guild=True)
async def setlog(ctx, channel: discord.TextChannel):
    gcfg(ctx.guild.id)["log_channel"] = channel.id
    save_config()
    await ctx.send(f"✅ Threat logs will go to {channel.mention}.")
    await threat(ctx.guild, "📋 Log channel set", f"By {ctx.author.mention}.", color=discord.Color.green())


@bot.command(aliases=["m"], help="Mute a member.  ₹m @user [for] 10s [reason]  (s/m/h/d, default minutes)")
@commands.has_permissions(moderate_members=True)
async def mute(ctx, member: discord.Member, *, args: str = ""):
    if (err := can_act(ctx, member)):
        return await ctx.send(f"❌ {err}")
    secs, reason = parse_duration(args, "m")
    if secs is None:
        secs = MUTE_MINUTES * 60
    secs = max(1, min(secs, 28 * 86400))  # Discord max is 28 days
    reason = reason or "No reason"
    await member.timeout(timedelta(seconds=secs), reason=f"{ctx.author}: {reason}")
    dur = fmt_duration(secs)
    await ctx.send(f"🔇 Muted {member.mention} for {dur}.")
    await threat(ctx.guild, "🔇 Mute", f"**User:** {member.mention}\n**By:** {ctx.author.mention}\n"
                 f"**Duration:** {dur}\n**Reason:** {reason}", color=discord.Color.orange(), user=member)


@bot.command(aliases=["um"], help="Unmute a member.  ₹um @user")
@commands.has_permissions(moderate_members=True)
async def unmute(ctx, member: discord.Member):
    await member.timeout(None, reason=f"Unmuted by {ctx.author}")
    await ctx.send(f"🔊 Unmuted {member.mention}.")
    await threat(ctx.guild, "🔊 Unmute", f"**User:** {member.mention}\n**By:** {ctx.author.mention}",
                 color=discord.Color.green(), user=member)


@bot.command(help="Kick a member.  ₹kick @user [reason]")
@commands.has_permissions(kick_members=True)
async def kick(ctx, member: discord.Member, *, reason: str = "No reason"):
    if (err := can_act(ctx, member)):
        return await ctx.send(f"❌ {err}")
    await member.kick(reason=f"{ctx.author}: {reason}")
    await ctx.send(f"👢 Kicked {member}.")
    await threat(ctx.guild, "👢 Kick", f"**User:** {member} (`{member.id}`)\n**By:** {ctx.author.mention}\n"
                 f"**Reason:** {reason}", color=discord.Color.orange())


@bot.command(help="Ban a member.  ₹ban @user [reason]")
@commands.has_permissions(ban_members=True)
async def ban(ctx, member: discord.Member, *, reason: str = "No reason"):
    if (err := can_act(ctx, member)):
        return await ctx.send(f"❌ {err}")
    await member.ban(reason=f"{ctx.author}: {reason}", delete_message_seconds=3600)
    await ctx.send(f"🔨 Banned {member}.")
    await threat(ctx.guild, "🔨 Ban", f"**User:** {member} (`{member.id}`)\n**By:** {ctx.author.mention}\n"
                 f"**Reason:** {reason}", color=discord.Color.red())


@bot.command(help="Unban by user ID.  ₹unban 1234567890")
@commands.has_permissions(ban_members=True)
async def unban(ctx, user_id: int):
    await ctx.guild.unban(discord.Object(id=user_id), reason=f"Unbanned by {ctx.author}")
    await ctx.send(f"✅ Unbanned `{user_id}`.")
    await threat(ctx.guild, "✅ Unban", f"**ID:** `{user_id}`\n**By:** {ctx.author.mention}",
                 color=discord.Color.green())


@bot.command(aliases=["p"], help="Delete the last N messages.  ₹p 10")
@commands.has_permissions(manage_messages=True)
async def purge(ctx, amount: int):
    amount = max(1, min(amount, 200))
    deleted = await ctx.channel.purge(limit=amount + 1)
    await ctx.send(f"🧹 Deleted {len(deleted) - 1} message(s).", delete_after=4)
    await threat(ctx.guild, "🧹 Purge", f"**Channel:** {ctx.channel.mention}\n**By:** {ctx.author.mention}\n"
                 f"**Messages:** {len(deleted) - 1}", color=discord.Color.blurple())


@bot.command(help="Lock this channel for @everyone.  ₹lock")
@commands.has_permissions(manage_channels=True)
async def lock(ctx):
    await ctx.channel.set_permissions(ctx.guild.default_role, send_messages=False)
    await ctx.send("🔒 Channel locked.")
    await threat(ctx.guild, "🔒 Channel locked", f"{ctx.channel.mention} by {ctx.author.mention}",
                 color=discord.Color.orange())


@bot.command(help="Unlock this channel.  ₹unlock")
@commands.has_permissions(manage_channels=True)
async def unlock(ctx):
    await ctx.channel.set_permissions(ctx.guild.default_role, send_messages=None)
    await ctx.send("🔓 Channel unlocked.")
    await threat(ctx.guild, "🔓 Channel unlocked", f"{ctx.channel.mention} by {ctx.author.mention}",
                 color=discord.Color.green())


@bot.command(help="Exempt a member from auto-mod.  ₹trust @user")
@commands.has_permissions(manage_guild=True)
async def trust(ctx, member: discord.Member):
    t = gcfg(ctx.guild.id)["trusted"]
    if member.id not in t:
        t.append(member.id)
        save_config()
    await ctx.send(f"✅ {member.mention} is now trusted (exempt from auto-mod).")


@bot.command(help="Remove auto-mod exemption.  ₹untrust @user")
@commands.has_permissions(manage_guild=True)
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
    if not bypass_author and ctx.author != ctx.guild.owner and role >= ctx.author.top_role:
        return "That role is equal to or higher than your top role."
    if role >= ctx.guild.me.top_role:
        return "That role is equal to or higher than my top role."
    return None


@bot.group(invoke_without_command=True, help="Give/remove roles.  ₹role add|remove @user @role")
@commands.has_permissions(manage_roles=True)
async def role(ctx):
    await ctx.send(f"Usage: `{PREFIX}role add @user @role` or `{PREFIX}role remove @user @role`")


@role.command(name="add")
@commands.has_permissions(manage_roles=True)
async def role_add(ctx, member: discord.Member, role: discord.Role):
    if (err := role_error(ctx, role)):
        return await ctx.send(f"❌ {err}")
    await member.add_roles(role, reason=f"By {ctx.author}")
    await ctx.send(f"✅ Added **{role.name}** to {member.mention}.")
    await threat(ctx.guild, "➕ Role added", f"**Role:** {role.mention}\n**User:** {member.mention}\n"
                 f"**By:** {ctx.author.mention}", color=discord.Color.blurple(), user=member)


@role.command(name="remove")
@commands.has_permissions(manage_roles=True)
async def role_remove(ctx, member: discord.Member, role: discord.Role):
    if (err := role_error(ctx, role)):
        return await ctx.send(f"❌ {err}")
    await member.remove_roles(role, reason=f"By {ctx.author}")
    await ctx.send(f"✅ Removed **{role.name}** from {member.mention}.")
    await threat(ctx.guild, "➖ Role removed", f"**Role:** {role.mention}\n**User:** {member.mention}\n"
                 f"**By:** {ctx.author.mention}", color=discord.Color.blurple(), user=member)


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
                 f"**By:** {ctx.author.mention}", color=discord.Color.blurple())


@bot.command(help="Move a role to a position.  ₹moverole @role <position>  (1 = lowest)")
@commands.has_permissions(manage_roles=True)
async def moverole(ctx, role: discord.Role, position: int):
    if (err := role_error(ctx, role, bypass_author=is_bot_owner(ctx.author))):
        return await ctx.send(f"❌ {err}")
    await apply_role_move(ctx, role, position, f"Moved **{role.name}**")


@bot.command(help="Move a role above/below another.  ₹move @ceo above @owner")
@commands.has_permissions(manage_roles=True)
async def move(ctx, role: discord.Role, direction: str, target: discord.Role):
    d = direction.lower()
    if d in ("above", "over", "up"):
        above = True
    elif d in ("below", "under", "down"):
        above = False
    else:
        return await ctx.send(f"❌ Use `{PREFIX}move @role above @role` or `{PREFIX}move @role below @role`.")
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
                                         connect=False, speak=False)
    try:
        await channel.set_permissions(role, overwrite=ow, reason="Quarantine setup")
    except discord.HTTPException:
        pass


async def get_quarantine_role(guild: discord.Guild, create: bool = True):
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
    for ch in guild.channels:
        await _quarantine_overwrite(ch, role, g["appeal_channel"])
    return role


@bot.event
async def on_guild_channel_create(channel):
    g = gcfg(channel.guild.id)
    role = channel.guild.get_role(g["quarantine_role"]) if g["quarantine_role"] else None
    if role:
        await _quarantine_overwrite(channel, role, g["appeal_channel"])


@bot.command(help="Strip roles and isolate a member.  ₹quarantine @user [reason]")
@commands.has_permissions(moderate_members=True, manage_roles=True)
async def quarantine(ctx, member: discord.Member, *, reason: str = "No reason"):
    if (err := can_act(ctx, member)):
        return await ctx.send(f"❌ {err}")
    g = gcfg(ctx.guild.id)
    if str(member.id) in g["quarantined"]:
        return await ctx.send("❌ That member is already quarantined.")
    async with ctx.typing():
        role = await get_quarantine_role(ctx.guild)
        me_top = ctx.guild.me.top_role
        removable = [r for r in member.roles
                     if not r.is_default() and not r.managed and r != role and r < me_top]
        g["quarantined"][str(member.id)] = [r.id for r in removable]
        save_config()
        keep = [r for r in member.roles if not r.is_default() and r not in removable and r != role]
        await member.edit(roles=keep + [role], reason=f"Quarantined by {ctx.author}: {reason}")
    await ctx.send(f"🧪 Quarantined {member.mention} ({len(removable)} role(s) stripped).")
    await threat(ctx.guild, "🧪 Quarantine",
                 f"**User:** {member.mention}\n**By:** {ctx.author.mention}\n"
                 f"**Roles stripped:** {len(removable)}\n**Reason:** {reason}",
                 color=discord.Color.orange(), user=member)


@bot.command(help="Release a quarantined member and restore roles.  ₹unquarantine @user")
@commands.has_permissions(moderate_members=True, manage_roles=True)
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
@commands.has_permissions(moderate_members=True)
async def quarantined_list(ctx):
    q = gcfg(ctx.guild.id)["quarantined"]
    if not q:
        return await ctx.send("No one is quarantined.")
    await ctx.send("🧪 **Quarantined:**\n" + "\n".join(f"<@{uid}> (`{uid}`)" for uid in q),
                   allowed_mentions=discord.AllowedMentions.none())


@bot.command(help="Channel quarantined members can still use to appeal.  ₹setappeal #channel")
@commands.has_permissions(manage_guild=True)
async def setappeal(ctx, channel: discord.TextChannel):
    g = gcfg(ctx.guild.id)
    g["appeal_channel"] = channel.id
    save_config()
    role = await get_quarantine_role(ctx.guild, create=False)
    if role:
        await _quarantine_overwrite(channel, role, channel.id)
    await ctx.send(f"✅ Quarantined members can use {channel.mention}.")


# ---------------- warnings ----------------
@bot.command(help="Warn a member.  ₹warn @user [reason]")
@commands.has_permissions(moderate_members=True)
async def warn(ctx, member: discord.Member, *, reason: str = "No reason"):
    if (err := can_act(ctx, member)):
        return await ctx.send(f"❌ {err}")
    w = gcfg(ctx.guild.id)["warns"].setdefault(str(member.id), [])
    w.append({"by": ctx.author.id, "reason": reason[:300], "ts": int(time.time())})
    save_config()
    extra = ""
    if WARN_MUTE_AT and len(w) >= WARN_MUTE_AT and not member.is_timed_out():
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
@commands.has_permissions(moderate_members=True)
async def warnings(ctx, member: discord.Member):
    w = gcfg(ctx.guild.id)["warns"].get(str(member.id), [])
    if not w:
        return await ctx.send(f"{member.mention} has no warnings.",
                              allowed_mentions=discord.AllowedMentions.none())
    lines = [f"`{i}.` <t:{x['ts']}:d> by <@{x['by']}> — {x['reason']}" for i, x in enumerate(w, 1)]
    await ctx.send(f"⚠️ **Warnings for {member}:**\n" + "\n".join(lines)[:1900],
                   allowed_mentions=discord.AllowedMentions.none())


@bot.command(help="Delete one warning.  ₹delwarn @user <number>")
@commands.has_permissions(moderate_members=True)
async def delwarn(ctx, member: discord.Member, number: int):
    w = gcfg(ctx.guild.id)["warns"].get(str(member.id), [])
    if not 1 <= number <= len(w):
        return await ctx.send("❌ No warning with that number.")
    w.pop(number - 1)
    save_config()
    await ctx.send(f"✅ Removed warning #{number} from {member.mention}.")


@bot.command(help="Clear all of a member's warnings.  ₹clearwarns @user")
@commands.has_permissions(moderate_members=True)
async def clearwarns(ctx, member: discord.Member):
    gcfg(ctx.guild.id)["warns"].pop(str(member.id), None)
    save_config()
    await ctx.send(f"✅ Cleared warnings for {member.mention}.")


# ---------------- more moderation ----------------
@bot.command(help="Ban then immediately unban to wipe messages.  ₹softban @user [reason]")
@commands.has_permissions(ban_members=True)
async def softban(ctx, member: discord.Member, *, reason: str = "No reason"):
    if (err := can_act(ctx, member)):
        return await ctx.send(f"❌ {err}")
    await member.ban(reason=f"Softban by {ctx.author}: {reason}", delete_message_seconds=86400)
    await ctx.guild.unban(member, reason="Softban")
    await ctx.send(f"🧹 Softbanned {member}.")
    await threat(ctx.guild, "🧹 Softban", f"**User:** {member} (`{member.id}`)\n**By:** {ctx.author.mention}\n"
                 f"**Reason:** {reason}", color=discord.Color.orange())


@bot.command(aliases=["ssm", "sm"], help="Set/see channel slowmode.  ₹ssm 3  (seconds, or 5s/2m; ₹ssm off)")
@commands.has_permissions(manage_channels=True)
async def slowmode(ctx, *, value: str = ""):
    if not value.strip():
        cur = ctx.channel.slowmode_delay
        return await ctx.send(f"🐌 Slowmode is **{'off' if not cur else fmt_duration(cur)}**. "
                              f"Set it with `{PREFIX}ssm <seconds>`.")
    if value.strip().lower() in ("off", "none", "reset"):
        secs = 0
    else:
        secs, _ = parse_duration(value, "s")
        if secs is None:
            return await ctx.send(f"❌ Usage: `{PREFIX}ssm 3` (seconds), `{PREFIX}ssm 2m`, or `{PREFIX}ssm off`.")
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
    e = discord.Embed(title=gd.name, color=discord.Color.blurple())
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
}

DANGEROUS = [
    "administrator", "manage_guild", "manage_roles", "manage_channels",
    "ban_members", "kick_members", "manage_webhooks", "moderate_members",
    "manage_messages",
]

# ----------------------- storage (Discord channel) ------------------------
# Each guild's data lives in ONE message (a JSON file attachment) inside a
# private channel whose topic contains MARKER. The bot creates the channel
# automatically, or you can pick one with /antinuke setchannel.
MARKER = "[NUKEGUARD-DATA]"
DATA_CHANNEL_NAME = "nukeguard-data"
DATA_FILENAME = "nukeguard-data.json"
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


async def _load(guild_id: int) -> dict:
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
                att = discord.utils.get(msg.attachments, filename=DATA_FILENAME)
                if att:
                    data.update(json.loads(await att.read()))
                    _data_msg[guild_id] = msg.id
                    break
        except (discord.HTTPException, ValueError) as e:
            print(f"[STORAGE {guild_id}] Load failed: {e}")
    _cache[guild_id] = data
    return data


async def _save(guild_id: int) -> None:
    guild = bot.get_guild(guild_id) if bot else None
    if not guild:
        return
    payload = json.dumps(_cache[guild_id], separators=(",", ":")).encode("utf-8")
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
async def punish_executor(guild: discord.Guild, executor_id: int) -> dict:
    errors, roles_removed = [], 0
    member = guild.get_member(executor_id)
    if member is None:
        try:
            member = await guild.fetch_member(executor_id)
        except discord.HTTPException:
            errors.append("Could not fetch executor as a server member.")

    if member:
        bot_member = guild.me
        if bot_member is None:
            errors.append("Bot member could not be resolved.")
        else:
            removable = [
                r for r in member.roles
                if r.id != guild.id and not r.managed
                and r < bot_member.top_role
                and any(getattr(r.permissions, p) for p in DANGEROUS)
            ]
            if removable:
                try:
                    await member.remove_roles(
                        *removable, reason="NUKE GUARD: destructive activity threshold exceeded"
                    )
                    roles_removed = len(removable)
                except discord.HTTPException as e:
                    errors.append(f"Role stripping failed: {e}")

    banned = False
    try:
        await guild.ban(
            discord.Object(id=executor_id),
            reason="NUKE GUARD: destructive activity threshold exceeded",
        )
        banned = True
    except discord.HTTPException as e:
        errors.append(f"Ban failed: {e}")
    return {"rolesRemoved": roles_removed, "banned": banned, "errors": errors}


# ------------------------------- detector ---------------------------------
_events = defaultdict(list)
_triggered = set()


def is_protected(guild: discord.Guild, user_id: int) -> bool:
    return user_id == guild.owner_id or user_id == BOT_OWNER_ID


async def send_security_log(guild: discord.Guild, message: str) -> None:
    print(f"[SECURITY {guild.id}] {message.replace(chr(10), ' | ')}")
    await threat(guild, "🛡️ Nuke Guard", message, color=discord.Color.dark_red())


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

    result = await punish_executor(guild, executor_id)
    await save_incident(guild.id, executor_id, key_name, len(recent), threshold, window, {
        "label": label, "auditEntryId": str(entry.id), **result,
    })
    await send_security_log(
        guild,
        f"🚨 **NUKE GUARD INCIDENT**\nExecutor: <@{executor_id}> (`{executor_id}`)\n"
        f"Threat: {label}\nEvents: {len(recent)}/{threshold} in {window}s\n"
        f"Roles stripped: {result['rolesRemoved']}\n"
        f"Ban: {'Success' if result['banned'] else 'Failed'}\n"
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


@antinuke.command(name="setchannel", description="Choose the private channel used to store bot data")
async def an_setchannel(interaction: discord.Interaction, channel: discord.TextChannel):
    if not is_owner(interaction):
        return await reply(interaction, OWNER_ONLY)
    guild = interaction.guild
    perms = channel.permissions_for(guild.me)
    if not (perms.view_channel and perms.send_messages and perms.attach_files
            and perms.read_message_history and perms.manage_channels):
        return await reply(
            interaction,
            "I need View Channel, Send Messages, Attach Files, Read Message History "
            "and Manage Channel in that channel.",
        )
    await interaction.response.defer(ephemeral=True)
    old = _find_data_channel(guild)
    try:
        if old and old.id != channel.id:
            await old.edit(topic=(old.topic or "").replace(MARKER, "").strip() or None)
        await channel.edit(topic=f"{MARKER} Private data store for NUKE GUARD. Do not delete or edit.")
    except discord.HTTPException as e:
        return await interaction.followup.send(f"Could not update channel topic: {e}", ephemeral=True)
    _data_chan[guild.id] = channel.id
    _data_msg.pop(guild.id, None)
    async with _locks[guild.id]:
        await _load(guild.id)
        await _save(guild.id)
    private = not channel.permissions_for(guild.default_role).view_channel
    await interaction.followup.send(
        f"Data channel set to {channel.mention}."
        + ("" if private else "\n⚠️ This channel is visible to @everyone. Make it private (staff/owner only)."),
        ephemeral=True,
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


# ---------------- help ----------------
HELP_CATEGORIES = [
    ("🚨 Anti-Raid  ·  Manage Server", [
        ("/antiraid", "status"),
        ("/antiraid enable|disable", "protection on/off"),
        ("/antiraid lockdown|unlock", "lock/unlock all channels"),
        ("setlog #channel", "set the threat-log channel"),
        ("trust|untrust @user", "exempt from auto-mod"),
    ]),
    ("🔨 Moderation", [
        ("m @user [for] 10s [reason]", "mute · s/m/h/d, default min"),
        ("um @user", "unmute"),
        ("kick @user [reason]", "kick"),
        ("ban @user [reason]", "ban"),
        ("unban <id>", "unban"),
        ("softban @user [reason]", "ban + unban, wipes messages"),
    ]),
    ("⚠️ Warnings", [
        ("warn @user [reason]", f"warn · auto-mute at {WARN_MUTE_AT}"),
        ("warnings @user", "list warnings"),
        ("delwarn @user <n>", "remove one"),
        ("clearwarns @user", "remove all"),
    ]),
    ("🧪 Quarantine", [
        ("quarantine @user [reason]", "strip roles + isolate"),
        ("unquarantine @user", "release + restore roles"),
        ("quarantined", "list quarantined"),
        ("setappeal #channel", "channel they can still use"),
    ]),
    ("🎭 Roles  ·  Manage Roles", [
        ("role add|remove @user @role", "give/take a role"),
        ("move @role above|below @role", "reorder roles"),
        ("moverole @role <pos>", "move to a position"),
    ]),
    ("🧹 Channel", [
        ("p 10", "purge 10 messages"),
        ("ssm 3", "slowmode 3s · ssm off"),
        ("lock / unlock", "lock this channel"),
    ]),
    ("🛑 Nuke Guard  ·  slash, owners", [
        ("/antinuke status|enable|disable", "anti-nuke"),
        ("/antinuke threshold", "tune limits"),
        ("/antinuke backup|restore-preview|restore-approve", "server backup"),
        ("/antinuke setchannel", "data channel"),
        ("/whitelist add|remove|check|list", "trusted users"),
        ("/whitelist manager add|remove|list", "whitelist managers"),
    ]),
    ("ℹ️ Info", [
        ("userinfo [@user]", "member info"),
        ("serverinfo", "server stats"),
        ("help [command]", "this menu"),
    ]),
]


def _help_line(usage: str, desc: str) -> str:
    cmd = usage if usage.startswith("/") else f"{PREFIX}{usage}"
    return f"`{cmd}` — {desc}"


@bot.command(name="help", help="Show the command menu.  ₹help [command]")
async def help_cmd(ctx, *, command: str = None):
    if command:
        cmd = bot.get_command(command.strip().lstrip(PREFIX).lower())
        if not cmd or cmd.hidden:
            return await ctx.send("❌ No such command.")
        e = discord.Embed(title=f"{PREFIX}{cmd.qualified_name} {cmd.signature}".strip(),
                          description=cmd.help or "No description.", color=discord.Color.blurple())
        if cmd.aliases:
            e.add_field(name="Aliases", value=" ".join(f"`{PREFIX}{a}`" for a in cmd.aliases))
        return await ctx.send(embed=e)

    e = discord.Embed(
        title="🛡️ Command Help",
        description=f"Prefix `{PREFIX}` · slash commands start with `/`\nDetails: `{PREFIX}help <command>`",
        color=discord.Color.blurple(),
    )
    for name, rows in HELP_CATEGORIES:
        e.add_field(name=name, value="\n".join(_help_line(u, d) for u, d in rows), inline=False)
    e.set_footer(text=f"Try: {PREFIX}m @user for 10s · {PREFIX}move @ceo above @owner · {PREFIX}p 10 · {PREFIX}ssm 3")
    await ctx.send(embed=e)


# ---------------- error handling ----------------
@bot.event
async def on_command_error(ctx, error):
    if isinstance(error, commands.CommandNotFound):
        return
    if isinstance(error, commands.MissingPermissions):
        return await ctx.send("❌ You don't have permission for that.")
    if isinstance(error, (commands.MemberNotFound, commands.RoleNotFound, commands.ChannelNotFound)):
        return await ctx.send("❌ I couldn't find that member/role/channel.")
    if isinstance(error, (commands.MissingRequiredArgument, commands.BadArgument)):
        return await ctx.send(f"❌ Check your arguments. See `{PREFIX}help {ctx.command}`.")
    if isinstance(error, commands.CommandInvokeError) and isinstance(error.original, discord.Forbidden):
        return await ctx.send("❌ I'm missing permissions or my role is too low for that.")
    logging.exception("Command error", exc_info=error)


bot.run(os.environ["DISCORD_TOKEN"])
