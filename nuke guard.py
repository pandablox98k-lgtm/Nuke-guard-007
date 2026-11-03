# Requires: pip install "discord.py>=2.4"
import base64
import os
import sys

_INVITE_CACHE = {}

from pathlib import Path
from typing import Optional

import asyncio
import io
import json
import math
import re
import time
from collections import defaultdict

import discord
from aiohttp import web  # installed with discord.py
from discord import app_commands

# Paste your Discord bot token between the quotation marks below.
# Keep this file private; never share your token in chat or screenshots.
TOKEN = "bot_token"

# Set BOT_OWNER_ID as an environment variable (your Discord user ID).
BOT_OWNER_ID = int(os.getenv("BOT_OWNER_ID", "0"))


def resolve_token() -> str:
    token = os.getenv("DISCORD_TOKEN") or TOKEN
    if not token or token == "bot_token":
        sys.exit("Set TOKEN in nuke_guard.py (or the DISCORD_TOKEN env var).")
    return token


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

# ----------------------- storage (private data hub) -----------------------
# All bot data lives in ONE private "hub" Discord server (env var DATA_GUILD_ID):
#   #data-store    one JSON file per protected server + one global file
# Threat logs are NOT sent to the hub: each protected server gets its own
# private #threat-logs channel (see send_threat_log).
# Without DATA_GUILD_ID the bot falls back to the old per-server data channel
# (legacy mode). Old per-server data is migrated into the hub automatically.
HUB_ID = int(os.getenv("DATA_GUILD_ID", "0"))
HUB_TAGS = {"data": "[NG-HUB:data]"}
THREAT_TAG = "[NUKEGUARD-THREATS]"

# Legacy per-server data channel (used only without a hub, and as migration source).
MARKER = "[NUKEGUARD-DATA]"
DATA_CHANNEL_NAME = "nukeguard-data"
DATA_FILENAME = "nukeguard-data.json"
MAX_INCIDENTS = 100
MAX_SNAPSHOTS = 3
BL_PREFIX = "NUKE GUARD blacklist"

_client: Optional[discord.Client] = None
_cache = {}                       # guild_id -> data dict (in-memory copy)
_data_msg = {}                    # legacy: guild_id -> id of the data message
_data_chan = {}                   # legacy: guild_id -> id of the data channel
_locks = defaultdict(asyncio.Lock)
_hub = {"guild": None, "data": None}
_threat_chan = {}                 # guild_id -> threat-logs channel id
_hub_msgs = {}                    # "guild-<id>" / "global" -> data message id
_global = {"blacklist": {}}       # data shared by every server (global blacklist)


class HubOffline(RuntimeError):
    """The private data hub is configured but cannot be reached."""


def _default() -> dict:
    return {
        "enabled": True, "thresholds": {}, "whitelist": {}, "managers": {},
        "incidents": [], "snapshots": [], "next_snapshot_id": 1,
        "blacklist": {}, "alt_detection": True, "log_channel_id": None,
    }


def hub_ready() -> bool:
    return bool(HUB_ID and _hub["data"] is not None)


# ------------------------------ hub internals -----------------------------
def _find_hub_channel(guild: discord.Guild, tag: str) -> Optional[discord.TextChannel]:
    for ch in guild.text_channels:
        if ch.topic and tag in ch.topic:
            return ch
    return None


async def _hub_index() -> None:
    _hub_msgs.clear()
    ch = _hub["data"]
    try:
        async for msg in ch.history(limit=1000):  # newest first
            if msg.author.id != _client.user.id:
                continue
            for att in msg.attachments:
                if att.filename.endswith(".json"):
                    _hub_msgs.setdefault(att.filename[:-5], msg.id)
    except discord.HTTPException as e:
        raise HubOffline(f"index failed: {e}") from e


async def _hub_read(key: str) -> Optional[dict]:
    mid = _hub_msgs.get(key)
    if not mid:
        return None
    try:
        msg = await _hub["data"].fetch_message(mid)
        return json.loads(await msg.attachments[0].read())
    except discord.NotFound:
        _hub_msgs.pop(key, None)
        return None
    except (discord.HTTPException, ValueError, IndexError) as e:
        # Never treat a failed read as "no data": we would overwrite real data.
        raise HubOffline(f"read failed: {e}") from e


async def _hub_write(key: str, obj: dict) -> None:
    ch = _hub["data"]
    if ch is None:
        raise HubOffline("hub not connected")
    payload = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    make_file = lambda: discord.File(io.BytesIO(payload), filename=f"{key}.json")
    note = f"NUKE GUARD data: {key}. Do not delete or edit this message."
    try:
        mid = _hub_msgs.get(key)
        if mid:
            try:
                msg = await ch.fetch_message(mid)
                await msg.edit(content=note, attachments=[make_file()])
                return
            except discord.NotFound:
                pass
        sent = await ch.send(note, file=make_file())
        _hub_msgs[key] = sent.id
    except discord.HTTPException as e:
        raise HubOffline(f"write failed: {e}") from e


async def init_hub() -> str:
    """Find (or create) the hub channels. Returns a human-readable status."""
    for k in ("guild", "data"):
        _hub[k] = None
    if not HUB_ID:
        return "⚠️ `DATA_GUILD_ID` is not set, so the old per-server data channels are in use."
    guild = _client.get_guild(HUB_ID)
    if guild is None:
        return "❌ I'm not in the hub server. Invite me to it and double-check `DATA_GUILD_ID`."
    me = guild.me
    if me is None or not me.guild_permissions.manage_channels:
        return "❌ I need **Manage Channels** (or Administrator) in the hub server."

    bot_ow = discord.PermissionOverwrite(
        view_channel=True, send_messages=True, read_message_history=True,
        attach_files=True, embed_links=True, manage_messages=True,
    )
    hidden = {guild.default_role: discord.PermissionOverwrite(view_channel=False), me: bot_ow}
    specs = [
        ("data", "data-store", "🔒 NUKE GUARD DATA", hidden,
         "Private data store. Do not delete or edit."),
    ]
    cats = {}
    try:
        for key, name, cat_name, overwrites, desc in specs:
            ch = _find_hub_channel(guild, HUB_TAGS[key])
            if ch is None:
                cat = cats.get(cat_name) or discord.utils.get(guild.categories, name=cat_name)
                if cat is None:
                    cat = await guild.create_category(cat_name, reason="NUKE GUARD hub setup")
                cats[cat_name] = cat
                ch = await guild.create_text_channel(
                    name, category=cat, overwrites=overwrites,
                    topic=f"{HUB_TAGS[key]} {desc}", reason="NUKE GUARD hub setup",
                )
            _hub[key] = ch
        _hub["guild"] = guild
        await _hub_index()
        await _load_global()
    except discord.HTTPException as e:
        _hub["data"] = None
        return f"❌ Could not set up the hub channels: {e}"
    except HubOffline as e:
        _hub["data"] = None
        return f"❌ Could not read the hub data store: {e}"
    return (
        f"✅ Connected to **{guild.name}**.\n"
        f"Data store: {_hub['data'].mention}\n"
        f"Servers stored: {sum(1 for k in _hub_msgs if k.startswith('guild-'))} · "
        f"Global blacklist: {len(_global['blacklist'])}"
    )


# ----------------------- legacy per-server data channel -------------------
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


async def _legacy_read(guild_id: int) -> Optional[dict]:
    guild = _client.get_guild(guild_id) if _client else None
    ch = _find_data_channel(guild) if guild else None
    if not ch:
        return None
    try:
        async for msg in ch.history(limit=50):
            if msg.author.id != _client.user.id:
                continue
            att = discord.utils.get(msg.attachments, filename=DATA_FILENAME)
            if att:
                _data_msg[guild_id] = msg.id
                return json.loads(await att.read())
    except (discord.HTTPException, ValueError) as e:
        print(f"[STORAGE {guild_id}] Legacy load failed: {e}")
    return None


async def _legacy_save(guild_id: int) -> None:
    guild = _client.get_guild(guild_id) if _client else None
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


# ------------------------------ load / save -------------------------------
async def _load(guild_id: int, strict: bool = False) -> dict:
    """Return a server's data. When the hub is down, reads fall back to
    defaults (protection keeps working) and writes (strict=True) raise."""
    if guild_id in _cache:
        return _cache[guild_id]
    data = _default()
    if HUB_ID:
        if not hub_ready():
            if strict:
                raise HubOffline("hub not connected")
            return data
        try:
            stored = await _hub_read(f"guild-{guild_id}")
            if stored is not None:
                data.update(stored)
            else:
                legacy = await _legacy_read(guild_id)
                if legacy is not None:
                    data.update(legacy)
                    await _hub_write(f"guild-{guild_id}", data)
                    print(f"[STORAGE {guild_id}] Migrated old data channel into the hub.")
        except HubOffline:
            if strict:
                raise
            return data
    else:
        legacy = await _legacy_read(guild_id)
        if legacy is not None:
            data.update(legacy)
    _cache[guild_id] = data
    return data


async def _save(guild_id: int) -> None:
    if guild_id not in _cache:
        return
    if HUB_ID:
        await _hub_write(f"guild-{guild_id}", _cache[guild_id])
        return
    await _legacy_save(guild_id)


async def _mutate(guild_id: int, fn) -> None:
    async with _locks[guild_id]:
        data = await _load(guild_id, strict=True)
        fn(data)
        await _save(guild_id)


async def init_database() -> None:
    print("[STORAGE] Private hub storage." if HUB_ID else "[STORAGE] Legacy per-server channel storage.")


async def get_guild_settings(guild_id: int) -> dict:
    data = await _load(guild_id)
    return {
        "enabled": data["enabled"], "thresholds": data["thresholds"],
        "alt_detection": data.get("alt_detection", True),
    }


async def set_guild_enabled(guild_id: int, enabled: bool) -> None:
    await _mutate(guild_id, lambda d: d.__setitem__("enabled", enabled))


async def set_alt_detection(guild_id: int, enabled: bool) -> None:
    await _mutate(guild_id, lambda d: d.__setitem__("alt_detection", enabled))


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
            "created_at": discord.utils.utcnow().isoformat(), "ts": time.time(),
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


# ----------------------------- blacklist store ----------------------------
# Server-level entries live in that server's data; global entries (added by the
# Bot Owner) live in the hub's "global" file and apply to every server.
async def _load_global() -> None:
    stored = await _hub_read("global")
    if stored:
        _global.update(stored)
    _global.setdefault("blacklist", {})


async def _mutate_global(fn) -> None:
    if not hub_ready():
        raise HubOffline("hub not connected")
    async with _locks[0]:
        fn(_global)
        await _hub_write("global", _global)


async def bl_add(scope_guild_id: Optional[int], entry: dict) -> None:
    uid = entry["user_id"]
    if scope_guild_id is None:
        await _mutate_global(lambda g: g["blacklist"].__setitem__(uid, entry))
    else:
        await _mutate(scope_guild_id, lambda d: d["blacklist"].__setitem__(uid, entry))


async def bl_remove(scope_guild_id: Optional[int], uid: str) -> list:
    """Remove an entry plus any alts that were linked to it. Returns removed IDs."""
    removed = []
    def drop(store):
        bl = store["blacklist"]
        for k in [k for k, e in bl.items() if k == uid or e.get("alt_of") == uid]:
            bl.pop(k)
            removed.append(k)
    if scope_guild_id is None:
        await _mutate_global(drop)
    else:
        await _mutate(scope_guild_id, drop)
    return removed


async def bl_entries(scope_guild_id: Optional[int]) -> dict:
    if scope_guild_id is None:
        return dict(_global["blacklist"])
    return dict((await _load(scope_guild_id))["blacklist"])


async def find_blacklist_entry(guild_id: int, user_id: int) -> Optional[dict]:
    uid = str(user_id)
    local = (await _load(guild_id))["blacklist"].get(uid)
    return local or _global["blacklist"].get(uid)


# ------------------------------ threat logging ----------------------------
# Level 1 = watch (log only) · Level 2 = neutralise (strip dangerous perms)
# Level 3 = remove (ban / blacklist). Logs are embeds in each server's own #threat-logs.
LEVEL_INFO = {
    1: ("🟡", "Level 1 · Watch", 0xF1C40F),
    2: ("🟠", "Level 2 · Neutralised", 0xE67E22),
    3: ("🔴", "Level 3 · Removed", 0xE74C3C),
}


async def _resolve_user(user_id: int):
    user = _client.get_user(user_id)
    if user:
        return user
    try:
        return await _client.fetch_user(user_id)
    except discord.HTTPException:
        return None


async def _get_threat_channel(guild: discord.Guild) -> Optional[discord.TextChannel]:
    """This server's private threat-logs channel (chosen with /antinuke setlogs,
    otherwise found by tag, otherwise created)."""
    async with _locks[f"threat-{guild.id}"]:
        data = await _load(guild.id)
        for cid in (data.get("log_channel_id"), _threat_chan.get(guild.id)):
            ch = guild.get_channel(int(cid)) if cid else None
            if isinstance(ch, discord.TextChannel):
                return ch
        for ch in guild.text_channels:
            if ch.topic and THREAT_TAG in ch.topic:
                _threat_chan[guild.id] = ch.id
                return ch
        overwrites = {
            guild.default_role: discord.PermissionOverwrite(view_channel=False),
            guild.me: discord.PermissionOverwrite(
                view_channel=True, send_messages=True, embed_links=True,
                read_message_history=True),
        }
        if guild.owner:
            overwrites[guild.owner] = discord.PermissionOverwrite(
                view_channel=True, read_message_history=True)
        try:
            ch = await guild.create_text_channel(
                "threat-logs", overwrites=overwrites,
                topic=f"{THREAT_TAG} NUKE GUARD threat logs: Level 1 watch, Level 2 neutralised, Level 3 removed.",
                reason="NUKE GUARD threat logs",
            )
        except discord.HTTPException as e:
            print(f"[THREAT LOGS {guild.id}] Could not create channel: {e}")
            return None
        _threat_chan[guild.id] = ch.id
        return ch


async def send_threat_log(level: int, title: str, *, guild: discord.Guild, actor_id=None,
                          description=None, fields=None) -> None:
    emoji, label, colour = LEVEL_INFO[level]
    embed = discord.Embed(
        title=f"{emoji} {title}", description=description,
        colour=colour, timestamp=discord.utils.utcnow(),
    )
    embed.add_field(name="Level", value=label, inline=True)
    if actor_id:
        user = await _resolve_user(int(actor_id))
        name = discord.utils.escape_markdown(str(user)) if user else "Unknown user"
        embed.add_field(name="Threat actor", value=f"{name}\n<@{actor_id}> · `{actor_id}`", inline=True)
        if user:
            embed.set_thumbnail(url=user.display_avatar.url)
    for name, value, inline in fields or []:
        embed.add_field(name=name, value=(str(value) or "—")[:1024], inline=inline)
    embed.set_footer(text=f"NUKE GUARD · {label}")

    flat = " | ".join(f"{n}: {v}" for n, v, _ in (fields or []))
    print(f"[THREAT L{level}] {title} | guild={guild.id} actor={actor_id or '-'} | {flat}".replace("\n", " "))
    channel = await _get_threat_channel(guild)
    if channel is None:
        return
    try:
        await channel.send(embed=embed)
    except discord.HTTPException as e:
        print(f"[THREAT LOGS {guild.id}] Could not post Level {level} log: {e}")


# ------------------------------- response ---------------------------------
async def _get_member(guild: discord.Guild, user_id: int) -> Optional[discord.Member]:
    member = guild.get_member(user_id)
    if member is None:
        try:
            member = await guild.fetch_member(user_id)
        except discord.HTTPException:
            return None
    return member


async def _strip_dangerous(guild: discord.Guild, member: discord.Member, reason: str) -> dict:
    """Remove every role that carries a dangerous permission."""
    errors = []
    dangerous = [
        r for r in member.roles
        if r.id != guild.id and any(getattr(r.permissions, p) for p in DANGEROUS)
    ]
    removable = [r for r in dangerous if not r.managed and r < guild.me.top_role]
    removed = []
    if removable:
        try:
            await member.remove_roles(*removable, reason=reason)
            removed = removable
        except discord.HTTPException as e:
            errors.append(f"Role stripping failed: {e}")
    stuck = [r for r in dangerous if r not in removed]
    return {
        "removed": [r.name for r in removed],
        "stuck": [r.name for r in stuck],
        "errors": errors,
    }


async def neutralise_executor(guild: discord.Guild, executor_id: int) -> dict:
    """Level 2: remove dangerous permissions. 'failed' means it did not fully work."""
    member = await _get_member(guild, executor_id)
    if member is None:
        return {"removed": [], "stuck": [], "failed": True,
                "errors": ["Executor is not a server member (could not strip roles)."]}
    result = await _strip_dangerous(guild, member, "NUKE GUARD Level 2: destructive activity")
    result["failed"] = bool(result["errors"] or result["stuck"])
    return result


async def remove_executor(guild: discord.Guild, executor_id: int, reason: str) -> dict:
    """Level 3: ban the threat; if the ban fails, strip dangerous roles as a fallback."""
    errors, removed = [], []
    banned = False
    try:
        await guild.ban(discord.Object(id=executor_id), reason=reason[:500])
        banned = True
    except discord.HTTPException as e:
        errors.append(f"Ban failed: {e}")
        member = await _get_member(guild, executor_id)
        if member is not None:
            fallback = await _strip_dangerous(guild, member, reason)
            removed = fallback["removed"]
            errors += fallback["errors"]
    return {"removed": removed, "banned": banned, "errors": errors}


# ------------------------------- detector ---------------------------------
_events = defaultdict(list)
_claims = {}          # key -> expiry; stops the same incident being handled twice
_neutralised = {}     # (guild_id, executor_id) -> time of the last Level 2 action
ESCALATION_WINDOW = 3600


def claim(key: str, ttl: float) -> bool:
    now = time.time()
    if len(_claims) > 2000:
        for k in [k for k, v in _claims.items() if v < now]:
            del _claims[k]
    if _claims.get(key, 0) > now:
        return False
    _claims[key] = now + ttl
    return True


def is_protected(guild: discord.Guild, user_id: int) -> bool:
    return user_id == guild.owner_id or user_id == BOT_OWNER_ID


async def neutralised_before(guild_id: int, executor_id: int, acted_at: float) -> bool:
    """True if this account was already neutralised (Level 2) before this action happened."""
    last = _neutralised.get((guild_id, executor_id), 0)
    if last and 0 < acted_at - last < ESCALATION_WINDOW:
        return True
    for inc in reversed((await _load(guild_id))["incidents"]):  # survives restarts
        if (inc.get("executor_id") == str(executor_id)
                and inc.get("outcome", {}).get("level") == 2
                and 0 < acted_at - inc.get("ts", 0) < ESCALATION_WINDOW):
            return True
    return False


async def record_incident(guild, executor_id, action, count, threshold, window, level, outcome) -> None:
    try:
        await save_incident(guild.id, executor_id, action, count, threshold, window,
                            {"level": level, **outcome})
    except Exception as e:  # logging must never block protection
        print("[INCIDENT SAVE ERROR]", e)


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
    n = len(recent)

    warn_at = max(2, math.ceil(threshold / 2))
    if n < warn_at:
        return
    activity = f"{n}/{threshold} in {window}s"
    base = {"label": label, "auditEntryId": str(entry.id)}

    # ---- LEVEL 1: approaching the limit, or a whitelisted user crossing it
    if n < threshold or await is_whitelisted(guild.id, executor_id):
        crossed = n >= threshold
        if not claim(f"{key}:L1:{'wl' if crossed else 'warn'}", window):
            return
        await send_threat_log(
            1, "Whitelisted user crossed a threshold" if crossed else "Suspicious activity",
            guild=guild, actor_id=executor_id,
            fields=[
                ("Threat", label, True), ("Activity", activity, True),
                ("Response", "Logged only. No action taken." + (
                    "" if crossed else f" Automatic Level 2 at {threshold} events."), False),
            ],
        )
        await record_incident(guild, executor_id, key_name, n, threshold, window, 1,
                              {**base, "status": "whitelisted_alert" if crossed else "warning"})
        return

    # ---- LEVEL 3: a rampage (2x the limit), or acting again after being neutralised
    acted_at = entry.created_at.timestamp()
    if n >= threshold * 2 or await neutralised_before(guild.id, executor_id, acted_at):
        if not claim(f"{guild.id}:{executor_id}:L3", 600):
            return
        result = await remove_executor(
            guild, executor_id, "NUKE GUARD Level 3: destructive activity continued")
        await send_threat_log(
            3, "Threat removed from the server", guild=guild, actor_id=executor_id,
            fields=[
                ("Threat", label, True), ("Activity", activity, True),
                ("Response", "Banned from the server" if result["banned"]
                 else "Ban failed. Dangerous roles stripped instead.", False),
                ("Details", "; ".join(result["errors"]) or "None", False),
            ],
        )
        await record_incident(guild, executor_id, key_name, n, threshold, window, 3,
                              {**base, **result})
        return

    # ---- LEVEL 2: first offence, remove dangerous permissions
    if not claim(f"{key}:L2", max(window, 30)):
        return
    result = await neutralise_executor(guild, executor_id)
    _neutralised[(guild.id, executor_id)] = time.time()  # actions after this escalate
    if result["failed"]:
        # Could not neutralise: escalate straight to Level 3.
        if claim(f"{guild.id}:{executor_id}:L3", 600):
            removal = await remove_executor(
                guild, executor_id, "NUKE GUARD Level 3: could not neutralise threat")
            await send_threat_log(
                3, "Threat removed (Level 2 could not neutralise it)", guild=guild,
                actor_id=executor_id,
                fields=[
                    ("Threat", label, True), ("Activity", activity, True),
                    ("Response", "Banned from the server" if removal["banned"]
                     else "Ban failed. Dangerous roles stripped instead.", False),
                    ("Details", "; ".join(result["errors"] + removal["errors"]
                                          + [f"Could not remove: {', '.join(result['stuck'])}"
                                             if result["stuck"] else ""]).strip("; ") or "None", False),
                ],
            )
            await record_incident(guild, executor_id, key_name, n, threshold, window, 3,
                                  {**base, **removal, "escalatedFromLevel2": True})
        return
    await send_threat_log(
        2, "Threat neutralised", guild=guild, actor_id=executor_id,
        fields=[
            ("Threat", label, True), ("Activity", activity, True),
            ("Response", f"Removed {len(result['removed'])} role(s) with dangerous permissions: "
                         f"{', '.join(result['removed']) or 'none'}", False),
            ("Next step", "Any further destructive activity triggers Level 3 removal.", False),
        ],
    )
    await record_incident(guild, executor_id, key_name, n, threshold, window, 2,
                          {**base, "rolesRemoved": result["removed"]})


# ------------------------- blacklist enforcement --------------------------
async def ban_by_id(guild: discord.Guild, user_id: int, reason: Optional[str]) -> str:
    """Ban by ID (works even if the user is not in the server). Returns 'banned' or why not."""
    try:
        await guild.ban(
            discord.Object(id=user_id),
            reason=f"{BL_PREFIX}: {reason or 'no reason given'}"[:500],
        )
        return "banned"
    except discord.Forbidden:
        return "missing Ban Members permission or role hierarchy"
    except discord.HTTPException as e:
        return f"error: {e}"


async def ban_everywhere(guilds, user_id: int, reason: Optional[str]):
    banned, failed = [], []
    for g in guilds:
        status = await ban_by_id(g, user_id, reason)
        (banned if status == "banned" else failed).append((g, status))
        await asyncio.sleep(0.3)
    return banned, failed


async def unban_blacklisted(guild: discord.Guild, user_id: int) -> bool:
    """Lift a ban only if NUKE GUARD's blacklist placed it."""
    try:
        ban = await guild.fetch_ban(discord.Object(id=user_id))
    except discord.HTTPException:
        return False
    if not (ban.reason or "").startswith(BL_PREFIX):
        return False
    try:
        await guild.unban(discord.Object(id=user_id), reason="NUKE GUARD blacklist entry removed")
        return True
    except discord.HTTPException:
        return False


def _norm_name(text: Optional[str]) -> str:
    base = re.sub(r"[^a-z0-9]", "", (text or "").lower())
    return re.sub(r"\d+$", "", base)


async def detect_alt(member: discord.Member) -> Optional[dict]:
    """Heuristic alt detection against blacklist entries. Discord does not expose
    IPs or linked accounts, so this compares avatar hash, name and account age."""
    guild = member.guild
    entries = list((await _load(guild.id))["blacklist"].values()) + list(_global["blacklist"].values())
    if not entries:
        return None
    avatar = member.avatar.key if member.avatar else None
    names = {n for n in (_norm_name(member.name), _norm_name(member.global_name)) if len(n) >= 6}
    age_days = (discord.utils.utcnow() - member.created_at).days
    best = None
    for e in entries:
        if e.get("alt_of") and e["user_id"] == str(member.id):
            continue
        reasons = []
        avatar_match = bool(avatar and e.get("avatar") and avatar == e["avatar"])
        entry_names = {_norm_name(e.get("name")), _norm_name(e.get("global_name"))}
        name_match = bool(names & {n for n in entry_names if len(n) >= 6})
        new_account = age_days < 14
        if avatar_match:
            reasons.append("same profile picture as a blacklisted user")
        if name_match:
            reasons.append("same username as a blacklisted user")
        if name_match and new_account:
            reasons.append(f"account only {age_days} day(s) old")
        if not reasons:
            continue
        strong = avatar_match or (name_match and new_account)
        found = {"entry": e, "strong": strong, "reasons": reasons}
        if best is None or (strong and not best["strong"]):
            best = found
    return best


async def handle_member_join(member: discord.Member) -> None:
    guild = member.guild
    if is_protected(guild, member.id):
        return

    # 1) Exact blacklist match: Level 3, banned on arrival.
    entry = await find_blacklist_entry(guild.id, member.id)
    if entry:
        status = await ban_by_id(guild, member.id, entry.get("reason"))
        await send_threat_log(
            3, "Blacklisted user blocked", guild=guild, actor_id=member.id,
            fields=[
                ("Reason", entry.get("reason") or "No reason given", False),
                ("Response", "Banned on join" if status == "banned" else f"Ban failed: {status}", False),
            ],
        )
        return

    # 2) Alt detection (can be switched off per server; whitelisted users are skipped).
    if member.bot:
        return
    settings = await get_guild_settings(guild.id)
    if not settings["alt_detection"] or await is_whitelisted(guild.id, member.id):
        return
    match = await detect_alt(member)
    if not match:
        return
    parent = match["entry"]
    reasons = "; ".join(match["reasons"])
    if not match["strong"]:
        await send_threat_log(
            1, "Possible alt joined", guild=guild, actor_id=member.id,
            fields=[
                ("Possible alt of", f"<@{parent['user_id']}> · `{parent['user_id']}`", False),
                ("Signals", reasons, False),
                ("Response", "Logged only. Run `/blacklist add` if you confirm it's an alt.", False),
            ],
        )
        return

    status = await ban_by_id(guild, member.id, f"Suspected alt of {parent['user_id']}")
    linked = {
        "user_id": str(member.id), "name": member.name, "global_name": member.global_name,
        "avatar": member.avatar.key if member.avatar else None,
        "account_created": member.created_at.isoformat(),
        "reason": f"Suspected alt of {parent['user_id']}: {reasons}",
        "added_by": "auto", "created_at": time.time(),
        "scope": parent.get("scope", str(guild.id)), "alt_of": parent["user_id"],
    }
    try:  # remember the alt so a rejoin is caught by ID next time
        await bl_add(None if parent.get("scope") == "global" else guild.id, linked)
    except HubOffline:
        pass
    await send_threat_log(
        3, "Suspected alt removed", guild=guild, actor_id=member.id,
        fields=[
            ("Alt of", f"<@{parent['user_id']}> · `{parent['user_id']}`", False),
            ("Signals", reasons, False),
            ("Response", "Banned on join and blacklisted" if status == "banned"
             else f"Ban failed: {status}", False),
        ],
    )


async def sweep_members(guild: discord.Guild) -> None:
    """Ban any current member who is on the blacklist (startup check)."""
    done = 0
    for member in list(guild.members):
        if is_protected(guild, member.id):
            continue
        entry = await find_blacklist_entry(guild.id, member.id)
        if not entry:
            continue
        status = await ban_by_id(guild, member.id, entry.get("reason"))
        await send_threat_log(
            3, "Blacklisted user removed", guild=guild, actor_id=member.id,
            fields=[("Reason", entry.get("reason") or "No reason given", False),
                    ("Response", "Banned" if status == "banned" else f"Ban failed: {status}", False)],
        )
        done += 1
        await asyncio.sleep(0.3)
    if done:
        print(f"[BLACKLIST] Removed {done} blacklisted member(s) from {guild.id}")


async def apply_global_blacklist(guild: discord.Guild) -> None:
    """When the bot joins a new server, pre-ban the global blacklist there."""
    ids = [int(u) for u in _global["blacklist"] if int(u) != guild.owner_id]
    if not ids:
        return
    ok = bad = 0
    for uid in ids[:200]:
        status = await ban_by_id(guild, uid, "global blacklist")
        if status == "banned":
            ok += 1
        else:
            bad += 1
            if "permission" in status:
                break  # no point hammering the API without Ban Members
        await asyncio.sleep(0.4)
    await send_threat_log(
        3, "Global blacklist applied to a new server", guild=guild,
        fields=[("Result", f"Banned {ok}, failed {bad} (of {len(ids)})", False)],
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
    data = await _load(interaction.guild_id)
    if HUB_ID:
        hub = "✅ Private hub connected" if hub_ready() else "❌ Hub offline (check DATA_GUILD_ID)"
    else:
        hub = "Old per-server channel (set DATA_GUILD_ID to use the hub)"
    lc = interaction.guild.get_channel(int(data["log_channel_id"])) if data.get("log_channel_id") else None
    logs = lc.mention if lc else "#threat-logs (created on the first alert)"
    await reply(
        interaction,
        f"**NUKE GUARD STATUS**\nProtection: {'Enabled' if s['enabled'] else 'Disabled'}\n"
        f"Custom thresholds: {len(s['thresholds'])}\nDetection: Audit-log based\n"
        f"Data centre: {hub}\nThreat logs: {logs}\n"
        f"Blacklisted here: {len(data['blacklist'])} · Global: {len(_global['blacklist'])}\n"
        f"Alt detection: {'On' if s['alt_detection'] else 'Off'}\n"
        "Levels: 1 = log only · 2 = strip dangerous perms · 3 = ban",
    )


@antinuke.command(name="setlogs", description="Choose the channel for threat logs (Level 1-3)")
async def an_setlogs(interaction: discord.Interaction, channel: discord.TextChannel):
    if not is_owner(interaction):
        return await reply(interaction, OWNER_ONLY)
    perms = channel.permissions_for(interaction.guild.me)
    if not (perms.view_channel and perms.send_messages and perms.embed_links):
        return await reply(interaction, "I need View Channel, Send Messages and Embed Links in that channel.")
    await _mutate(interaction.guild_id, lambda d: d.__setitem__("log_channel_id", str(channel.id)))
    private = not channel.permissions_for(interaction.guild.default_role).view_channel
    await reply(
        interaction,
        f"Threat logs will be posted in {channel.mention}."
        + ("" if private else "\n⚠️ Everyone can see that channel. Make it staff-only."),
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


@antinuke.command(name="hub", description="Check or refresh the private data hub (Bot Owner only)")
async def an_hub(interaction: discord.Interaction):
    if interaction.user.id != BOT_OWNER_ID:
        return await reply(interaction, "Only the Bot Owner can use this.")
    await interaction.response.defer(ephemeral=True)
    status = await init_hub()
    await interaction.followup.send(f"**Data hub**\n{status}", ephemeral=True)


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


# ------------------------------- blacklist --------------------------------
blacklist = app_commands.Group(
    name="blacklist", description="Blacklist threats (Level 3)", guild_only=True
)


def _parse_id(text: str) -> Optional[int]:
    digits = re.sub(r"[<@!>\s]", "", text or "")
    if not digits.isdigit():
        return None
    value = int(digits)
    return value if 10**15 <= value < 2**63 else None


def _make_entry(user, uid: int, reason: Optional[str], added_by: int, scope: str) -> dict:
    return {
        "user_id": str(uid),
        "name": user.name if user else None,
        "global_name": user.global_name if user else None,
        "avatar": user.avatar.key if user and user.avatar else None,
        "account_created": user.created_at.isoformat() if user else None,
        "reason": (reason or "No reason given")[:300],
        "added_by": str(added_by), "created_at": time.time(),
        "scope": scope, "alt_of": None,
    }


def _fmt_entry(e: dict) -> str:
    who = discord.utils.escape_markdown(e.get("name") or "unknown")
    alt = f" · alt of `{e['alt_of']}`" if e.get("alt_of") else ""
    return f"`{e['user_id']}` {who} — {e.get('reason') or 'No reason given'}{alt}"


@blacklist.command(name="add", description="Blacklist a user ID (Level 3): banned now, blocked on every join")
@app_commands.describe(
    user_id="Discord user ID. Works even if they are not in any server",
    reason="Why they are being blacklisted",
)
async def bl_add_cmd(interaction: discord.Interaction, user_id: str, reason: Optional[str] = None):
    if not is_owner(interaction):
        return await reply(interaction, OWNER_ONLY)
    uid = _parse_id(user_id)
    if uid is None:
        return await reply(interaction, "That doesn't look like a valid Discord user ID.")
    is_global = interaction.user.id == BOT_OWNER_ID
    guilds = list(_client.guilds) if is_global else [interaction.guild]
    if (uid in (interaction.user.id, BOT_OWNER_ID, _client.user.id)
            or any(g.owner_id == uid for g in guilds)):
        return await reply(interaction, "You can't blacklist yourself, the bot, or a server owner.")

    await interaction.response.defer(ephemeral=True)
    user = await _resolve_user(uid)
    entry = _make_entry(user, uid, reason, interaction.user.id,
                        "global" if is_global else str(interaction.guild_id))
    await bl_add(None if is_global else interaction.guild_id, entry)
    banned, failed = await ban_everywhere(guilds, uid, entry["reason"])

    await send_threat_log(
        3, "User blacklisted", guild=interaction.guild, actor_id=uid,
        fields=[
            ("Scope", "All servers" if is_global else "This server", True),
            ("Added by", f"<@{interaction.user.id}>", True),
            ("Reason", entry["reason"], False),
            ("Response", f"Banned in {len(banned)}/{len(guilds)} server(s)."
             + "".join(f"\n• {g.name}: {why}" for g, why in failed[:5]), False),
        ],
    )
    name = discord.utils.escape_markdown(str(user)) if user else "unknown user"
    out = (f"🔴 **Blacklisted** {name} (`{uid}`) at Level 3.\n"
           f"Scope: {'all servers' if is_global else 'this server'}. "
           f"Banned in {len(banned)}/{len(guilds)} server(s). "
           "They are banned on sight if they ever join, and likely alts are caught too.")
    if failed:
        out += "\n⚠️ Could not ban in:\n" + "\n".join(f"• {g.name}: {why}" for g, why in failed[:5])
    await interaction.followup.send(out, ephemeral=True)


@blacklist.command(name="remove", description="Remove a user ID (and its linked alts) from the blacklist")
@app_commands.describe(user_id="Discord user ID")
async def bl_remove_cmd(interaction: discord.Interaction, user_id: str):
    if not is_owner(interaction):
        return await reply(interaction, OWNER_ONLY)
    uid = _parse_id(user_id)
    if uid is None:
        return await reply(interaction, "That doesn't look like a valid Discord user ID.")
    is_global = interaction.user.id == BOT_OWNER_ID
    await interaction.response.defer(ephemeral=True)
    removed = await bl_remove(None if is_global else interaction.guild_id, str(uid))
    if not removed:
        return await interaction.followup.send(
            f"`{uid}` is not on the {'global' if is_global else 'server'} blacklist.", ephemeral=True)
    guilds = list(_client.guilds) if is_global else [interaction.guild]
    unbanned = 0
    for g in guilds:
        for r in removed:
            if await unban_blacklisted(g, int(r)):
                unbanned += 1
            await asyncio.sleep(0.3)
    await send_threat_log(
        1, "Blacklist entry removed", guild=interaction.guild, actor_id=uid,
        fields=[("Removed by", f"<@{interaction.user.id}>", True),
                ("Entries removed", str(len(removed)), True),
                ("Bans lifted", str(unbanned), True)],
    )
    await interaction.followup.send(
        f"Removed {len(removed)} blacklist entr{'y' if len(removed) == 1 else 'ies'} "
        f"(including linked alts) and lifted {unbanned} ban(s).", ephemeral=True)


@blacklist.command(name="check", description="Check whether a user ID is blacklisted")
@app_commands.describe(user_id="Discord user ID")
async def bl_check_cmd(interaction: discord.Interaction, user_id: str):
    if not is_owner(interaction):
        return await reply(interaction, OWNER_ONLY)
    uid = _parse_id(user_id)
    if uid is None:
        return await reply(interaction, "That doesn't look like a valid Discord user ID.")
    e = await find_blacklist_entry(interaction.guild_id, uid)
    if not e:
        return await reply(interaction, f"`{uid}` is not blacklisted.")
    await reply(
        interaction,
        f"🔴 **Blacklisted (Level 3)**\n{_fmt_entry(e)}\n"
        f"Scope: {'all servers' if e.get('scope') == 'global' else 'this server'} · "
        f"Added by: {'automatic alt detection' if e.get('added_by') == 'auto' else '<@' + str(e.get('added_by')) + '>'}",
    )


@blacklist.command(name="list", description="List blacklisted users")
async def bl_list_cmd(interaction: discord.Interaction):
    if not is_owner(interaction):
        return await reply(interaction, OWNER_ONLY)
    is_global = interaction.user.id == BOT_OWNER_ID
    entries = list((await bl_entries(None if is_global else interaction.guild_id)).values())
    if not is_global and _global["blacklist"]:
        tail = f"\n\n+ {len(_global['blacklist'])} global entries also apply here."
    else:
        tail = ""
    if not entries:
        return await reply(interaction, ("Global" if is_global else "Server") + " blacklist is empty." + tail)
    entries.sort(key=lambda e: e.get("created_at", 0), reverse=True)
    lines = [_fmt_entry(e) for e in entries[:20]]
    more = f"\n…and {len(entries) - 20} more." if len(entries) > 20 else ""
    await reply(interaction, ("**Global blacklist**\n" if is_global else "**Server blacklist**\n")
                + "\n".join(lines)[:1700] + more + tail)


@blacklist.command(name="alts", description="Turn automatic alt detection on or off for this server")
@app_commands.describe(enabled="True = ban likely alts of blacklisted users on join")
async def bl_alts_cmd(interaction: discord.Interaction, enabled: bool):
    if not is_owner(interaction):
        return await reply(interaction, OWNER_ONLY)
    await set_alt_detection(interaction.guild_id, enabled)
    await reply(
        interaction,
        f"Alt detection is now **{'on' if enabled else 'off'}**. "
        "Exact blacklisted IDs are always banned either way.",
    )


# ------------------------- keep-alive web server --------------------------
# Hosts like Render's free web service need something listening on $PORT.
# Point an uptime pinger at the service URL to keep the bot awake.
async def start_web_server() -> None:
    port = int(os.getenv("PORT", "0"))
    if not port:
        return
    app = web.Application()

    async def health(_request):
        return web.Response(text="NUKE GUARD is running")

    app.router.add_get("/", health)
    app.router.add_get("/health", health)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "0.0.0.0", port).start()
    print(f"[WEB] Health server listening on port {port}")


# --------------------------------- client ---------------------------------
class NukeGuard(discord.Client):
    def __init__(self) -> None:
        intents = discord.Intents.default()
        intents.moderation = True  # audit log events
        intents.members = True     # enable Server Members Intent in the Dev Portal
        super().__init__(intents=intents)
        self.tree = app_commands.CommandTree(self)
        self.tree.add_command(antinuke)
        self.tree.add_command(whitelist)
        self.tree.add_command(blacklist)
        self._booted = False

        @self.tree.error
        async def on_tree_error(interaction: discord.Interaction, error) -> None:
            original = getattr(error, "original", error)
            if isinstance(original, HubOffline):
                text = ("⚠️ The NUKE GUARD data hub is offline, so that change wasn't saved. "
                        "The Bot Owner should check `DATA_GUILD_ID` and run `/antinuke hub`.")
            else:
                print("[COMMAND ERROR]", repr(error))
                text = "Something went wrong running that command."
            try:
                if interaction.response.is_done():
                    await interaction.followup.send(text, ephemeral=True)
                else:
                    await interaction.response.send_message(text, ephemeral=True)
            except discord.HTTPException:
                pass

    async def setup_hook(self) -> None:
        await init_database()
        await start_web_server()
        await self.tree.sync()

    async def on_ready(self) -> None:
        print("=================================")
        print("          NUKE GUARD")
        print("=================================")
        print(f"Logged in as {self.user}")
        print(f"Connected servers: {len(self.guilds)}")
        print("Security event listener: active")
        if self._booted:  # on_ready also fires after reconnects
            return
        self._booted = True
        print("[HUB]", re.sub(r"[*`]", "", await init_hub()).replace("\n", " | "))
        for guild in self.guilds:  # preload stored data, then enforce the blacklist
            try:
                await _load(guild.id)
                await sweep_members(guild)
            except Exception as e:
                print(f"[STARTUP {guild.id}] {e}")

    async def on_guild_join(self, guild: discord.Guild) -> None:
        try:
            await apply_global_blacklist(guild)
        except Exception as e:
            print("[GUILD JOIN ERROR]", e)

    async def on_member_join(self, member: discord.Member) -> None:
        try:
            await handle_member_join(member)
        except Exception as e:
            print("[MEMBER JOIN ERROR]", e)

    async def on_audit_log_entry_create(self, entry: discord.AuditLogEntry) -> None:
        try:
            await handle_audit_entry(entry)
        except Exception as e:  # keep the listener alive
            print("[AUDIT HANDLER ERROR]", e)


def main() -> None:
    global _client
    if not BOT_OWNER_ID:
        sys.exit("Set the BOT_OWNER_ID environment variable (your Discord user ID).")
    _client = NukeGuard()
    _client.run(resolve_token())


if __name__ == "__main__":
    main()
