# Changelog

All notable changes to the Sentinel bot. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/). This file is also served at `/api/changelog` and shown on https://sentinelbot.space/changelog.

## [Unreleased]

## [1.1.0] - 2026-11-28

Sentinel now protects itself, lets trusted responders handle incidents without full admin access, and can undo its own responses.

### Added

- Self-protection guard, on by default for new servers. Servers that already use Sentinel turn it on in `/settings` or the dashboard; `/health` reminds them. Quarantines anyone who is not the owner or whitelisted when they remove Sentinel's roles or strip permissions from its roles, and restores what Discord allows. Alerts when a role is moved above Sentinel's role.
- AutoMod rule guard, on by default. Restores Sentinel's anti-scam rules when someone who is not the owner or whitelisted edits or deletes them in Discord.
- New limit events: stickers created and removed, soundboard sounds removed, channel permission changes, roles removed from members, timeouts, app command permission changes, AutoMod rules updated and removed, and attempts to weaken Sentinel.
- Responders: users or roles that can start and end lockdowns, restore quarantines and release hits without being able to change settings. Manage them with `/responders` or on the dashboard's Access tab. Giving someone a responder role counts as a dangerous grant for the permission guard.
- `/release` and a Release button on each hit undo Sentinel's response: unban, lift the timeout or give the quarantined roles back.
- Two-person lockdown end, off by default. Ending a lockdown needs a second admin or responder to confirm within 15 minutes. The server owner can always end it alone.
- Alert webhook. Alerts can also go to a Discord webhook in another server, Slack, or any HTTPS endpoint. Sentinel sends a test alert before saving the URL, only allows public HTTPS addresses, and leaves the URL out of config exports.
- `/health` now flags dangerous permissions on @everyone, more than two roles with Administrator, bots with Administrator, servers that do not require 2FA for moderators, and the self-protection guard being off.
- Server counts are posted to top.gg, discordbotlist.com and discord.bots.gg every 30 minutes when `TOPGG_TOKEN`, `DBL_TOKEN` or `DBOTS_TOKEN` is set.

### Changed

- The event option on `/limits add` and `/limits edit` is now searchable, because there are more events than Discord allows in a fixed list.
- Sentinel retries the database connection for about a minute at startup instead of crashing when the database is not reachable yet.

## [1.0.0] - 2026-10-26

The first full release: protection that adapts to your server, recovery when something gets through, and a dashboard for all of it.

### Added

- Web dashboard with Discord sign-in for limits, guards, the whitelist, admins, activity, hits, moderators, recovery, settings and the audit trail.
- Escalation ladders, server-wide limits, dry-run mode and presets for small, large and strict servers.
- Quarantine response that stores roles so they can be restored in one click.
- Bot-add, dangerous permission, webhook and vanity URL guards.
- Manual and automatic lockdown that restores exactly what it removed.
- Scheduled and pre-lockdown snapshots, with restore for deleted roles, channels and permissions.
- Anti-scam AutoMod filters for scam links, mass mentions, @everyone and @here, and invites to other servers.
- `/health` and a dashboard health panel for missing permissions, role position and log channel problems.
- Welcome message with setup steps when Sentinel joins a server.
- Weekly digest, alert role pings and owner DMs.
- Config export and import between servers.
- Public aggregate stats and changelog endpoints.

### Changed

- Commands are slash-only.
- `/setup` finishes with a health check.

### Fixed

- Stale and duplicate slash commands are cleared and resynced on startup.
- Database migrations run automatically on startup.

[Unreleased]: https://github.com/SentinelMod/backend/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/SentinelMod/backend/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/SentinelMod/backend/releases/tag/v1.0.0
