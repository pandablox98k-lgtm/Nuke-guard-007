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

# ----------------------- storage (Discord channel) ------------------------
# Each guild's data lives in ONE message (a JSON file attachment) inside a
# private channel whose topic contains MARKER. The bot creates the channel
# automatically, or you can pick one with /antinuke setchannel.
MARKER = "[NUKEGUARD-DATA]"
DATA_CHANNEL_NAME = "nukeguard-data"
DATA_FILENAME = "nukeguard-data.json"
MAX_INCIDENTS = 100
MAX_SNAPSHOTS = 3

_client: Optional[discord.Client] = None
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
    guild = _client.get_guild(guild_id) if _client else None
    ch = _find_data_channel(guild) if guild else None
    if ch:
        try:
            async for msg in ch.history(limit=50):
                if msg.author.id != _client.user.id:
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
    # Configure a log channel later; console output is the fallback.
    print(f"[SECURITY {guild.id}] {message.replace(chr(10), ' | ')}")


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
        for guild in self.guilds:  # preload stored data (read-only)
            await _load(guild.id)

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
