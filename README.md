# Anti-Raid Bot

A Discord moderation bot that stops invite spam, flooding, duplicate spam and mass pings,
raises a moderator review issue for offenders (with Mute / Clear / Warn / Ban buttons),
locks the server down during a real raid, and posts every threat to a log channel.

## Setup
1. Create a bot at the [Discord Developer Portal](https://discord.com/developers/applications).
   Enable **Message Content Intent** and **Server Members Intent**.
2. Invite it with the `bot` **and `applications.commands`** scopes and these permissions: View Audit Log, Manage Messages, Moderate Members, Kick Members,
   Ban Members, Manage Roles, Manage Channels, Manage Webhooks, View Channels, Send Messages,
   Embed Links, Attach Files, Read Message History.
3. Place the bot's role **above** the roles it needs to mute or manage.
4. `cp .env.example .env` and paste your token.
5. `pip install -r requirements.txt`
6. `python antiraid_bot.py`
7. In your server run `₹setlog #your-threat-channel`.

## Auto-moderation
**Anti-raid is OFF by default.** Turn it on with `/antiraid enable` (or `₹antiraid enable`) and off with `/antiraid disable`.

| Threat | Default trigger |
|---|---|
| Invite spam | 2 invites in 30s (every invite is deleted) |
| Flooding | 6 messages in 5s |
| Duplicate spam | same message 3x in 30s |
| Mass mention | 5+ users/roles in one message |
| Raid | 8 joins in 10s (alert) |

**Raid lockdown:** when a raid is detected (8 joins in 10s, or 3 different users auto-punished within 60s) the bot locks every channel @everyone can talk in (the log channel is skipped) and posts to the threat log. Lift it with `/antiraid unlock`.

A single offender raises a review issue for moderators (nothing automatic). During a real raid
(3+ different users flagged in 60s, or a join burst) raiders are auto-muted for 60 minutes and
their last 10 minutes of messages are deleted. Administrators, the server/bot owner and
`₹trust`ed members are exempt; other staff only if `₹automod exemptstaff on` is set. Tune everything in the config block at the top of `antiraid_bot.py`.

## Commands (prefix `₹`)
| Command | Permission |
|---|---|
| `/antiraid enable` / `/antiraid disable` | Server owner / bot owner |
| `/antiraid` (status) / `/antiraid lockdown` / `/antiraid unlock` | Server owner / bot owner |
| `₹setlog #channel` | Manage Server |
| `₹mute @user [minutes] [reason]` / `₹unmute @user` | Moderate Members |
| `₹kick @user [reason]` | Kick Members |
| `₹ban @user [reason]` / `₹unban <id>` | Ban Members |
| `₹purge <n>` | Manage Messages |
| `₹lock` / `₹unlock` | Manage Channels |
| `₹role add\|remove @user @role` | Manage Roles |
| `₹moverole @role <position>` | Manage Roles |
| `₹trust @user` / `₹untrust @user` | Manage Server |
| `₹softban @user [reason]` | Ban Members |
| `₹slowmode <seconds>` | Manage Channels |
| `₹quarantine @user [reason]` / `₹unquarantine @user` | Moderate Members + Manage Roles |
| `₹quarantined` | Moderate Members |
| `₹setappeal #channel` | Manage Server |
| `₹warn @user [reason]` / `₹warnings @user` | Moderate Members |
| `₹delwarn @user <n>` / `₹clearwarns @user` | Moderate Members |
| `₹userinfo [@user]` / `₹serverinfo` | everyone |
| `₹help` | everyone |

**Quarantine:** strips a member's roles (saved), gives them a `Quarantined` role that hides every channel except the appeal channel, and re-applies it if they leave and rejoin. `₹unquarantine` restores their roles. The bot needs Manage Roles and its role must be above the roles it strips.
**Warnings:** at `WARN_MUTE_AT` warnings (default 3) moderators are pinged to review.

Never commit your token. `.env`, `config.py` and `config.json` are already in `.gitignore`.

## Deploy on Render (Web Service)
1. Push this folder to GitHub.
2. Render -> **New +** -> **Web Service** -> connect the repo.
3. Runtime: **Python 3**. Build command: `pip install -r requirements.txt`. Start command: `python antiraid_bot.py`.
4. Environment variables: `DISCORD_TOKEN` (required), `DATA_GUILD_ID` (required on Render, see Storage below), `LOG_CHANNEL_ID` (recommended, your threat-log channel ID).
5. Deploy. The bot opens a small health endpoint (`/health`) on Render's `PORT` so the service stays "live".

Notes:
- Free web services sleep after ~15 min without HTTP traffic, which takes the bot offline. Ping
  `https://YOUR-APP.onrender.com/health` every 5 minutes with a free monitor (e.g. UptimeRobot), or use a paid instance.

## Storage (a private data server is the database)
The bot saves everything per server (enabled/disabled, log channel, trusted users, lockdown
state, whitelist, thresholds) in a private Discord server — the "data centre" — so settings
survive Render restarts and redeploys. No external database needed, and no storage-channel
ID to configure.

1. Create a new **private** Discord server just for this (e.g. "Bot Database"). Don't use a
   server you protect, and don't invite anyone you don't trust: that server's admins can read
   the stored settings.
2. Invite the bot to that server. It needs **Manage Channels, View Channel, Send Messages,
   Attach Files, Read Message History and Manage Messages** there so it can create and
   maintain its data channels.
3. Turn on Developer Mode, right-click / long-press the server icon, Copy Server ID.
4. In Render -> Environment add `DATA_GUILD_ID` with that ID and redeploy.
5. Optionally run `/set data centre` inside that server (bot owner only) to build the core
   category and sector index immediately. Without it, the bot still uses `DATA_GUILD_ID`
   and auto-creates a private sector (category + data channel) per protected server on
   first save.

Don't delete or edit the channels/messages the bot creates in the data server.
Without `DATA_GUILD_ID` (and no data centre discovered from a previous `/set data centre`)
the bot falls back to a local `config.py`. **Render's free-tier filesystem is ephemeral**,
so that local file is wiped on every restart/redeploy — on Render, `DATA_GUILD_ID` is the
persistence path, not an optional extra.

## Nuke Guard (merged in)
Audit-log based anti-nuke, **ON by default**. If one member (not the server/bot owner) deletes/creates too many channels, roles, webhooks, bans, kicks or adds bots inside the window, the bot strips their dangerous roles, bans them, and posts to the threat log. Actions done by the bot itself (e.g. `₹ban`, lockdown, quarantine) never count.

Extra setup: set `BOT_OWNER_ID` (your Discord user ID) and make sure the bot's role is **above** everyone it may need to punish. Needs **View Audit Log** and **Manage Webhooks**-level visibility; the Server Members intent is already required.

| Command (slash) | Who |
|---|---|
| `/antinuke status` / `enable` / `disable` | Server owner / bot owner |
| `/antinuke threshold <action> <count> <window>` | Server owner / bot owner |
| `/antinuke backup` / `restore-preview` / `restore-approve` | Server owner / bot owner |
| `/whitelist add\|remove\|check\|list` | Owner or whitelist manager |
| `/whitelist manager add\|remove\|list` | Server owner / bot owner |

Whitelisted users still trigger an alert but aren't punished. Dangerous role grants and role
permission escalations by non-whitelisted users are reverted immediately and the executor is
stripped of dangerous roles; an unapproved bot addition is kicked straight back out. Slow
"drip" attacks that stay under the burst thresholds still trip a 5-minute cumulative limit.
Nuke Guard keeps its own data in the data centre, or an auto-created private `#nukeguard-data`
channel in the server.

## Hosting on Render (free web service)

A `render.yaml` blueprint is included: Render dashboard → **New → Blueprint** → pick this repo.
Or create a **Web Service** manually with:

- Runtime: Python 3 · Plan: Free
- Build command: `pip install -r requirements.txt`
- Start command: `python antiraid_bot.py`
- Health check path: `/health` (the app binds `0.0.0.0:$PORT` automatically)

Environment variables (names only — set real values in Render, never commit them):
`DISCORD_TOKEN`, `BOT_OWNER_ID`, `DATA_GUILD_ID` (private data server ID, see Storage above),
`DASHBOARD_URL` (e.g. `https://your-service.onrender.com`, no trailing slash),
`DASHBOARD_SECRET`, `DISCORD_CLIENT_SECRET`. Optional: `DISCORD_CLIENT_ID`,
`BOT_INVITE_URL`, `OWNER_BIO`, `OWNER_LINK`, `OWNER_LINK_LABEL`, `LOG_CHANNEL_ID`.

Free-tier notes:

- The service **sleeps after ~15 minutes without web traffic** and takes ~30–60s to wake.
  While asleep the bot is offline and cannot stop a nuke. The dashboard's first load may be slow.
- The filesystem is **ephemeral**: local `config.py` resets on every redeploy/restart.
  Set `DATA_GUILD_ID` to a private data server only you control so settings persist in
  Discord instead (see Storage above). Secrets belong in env vars only.
- Add `<DASHBOARD_URL>/dashboard/callback` under OAuth2 → Redirects in the Discord Developer Portal.
