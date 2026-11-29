//! Guards that protect Sentinel itself: its roles, its permissions, its place in the
//! role list and the anti-scam AutoMod rules it manages. A nuke usually starts by
//! weakening the security bot, so these react to that first step.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use once_cell::sync::Lazy;
use poise::serenity_prelude::{Cache, EditMember, EditRole, GuildId, Http, Permissions, RoleId, UserId};
use serenity::all::RuleId;
use serenity::model::guild::audit_log::Change;
use sqlx::PgPool;

use crate::protect::{self, Bot};
use crate::service;

/// How long to wait after a role update before checking the role order. Dragging a
/// role fires one update per role that shifted, so this lets the batch settle.
const REORDER_SETTLE: Duration = Duration::from_secs(3);

/// Sentinel's roles in a guild and the position of the highest one.
fn my_roles(bot: Bot<'_>, guild_id: GuildId) -> Option<(Vec<RoleId>, i16)> {
    let guild = bot.cache.guild(guild_id)?;
    let mine: Vec<RoleId> = guild.members.get(&bot.me()).map(|m| m.roles.to_vec()).unwrap_or_default();
    let top = mine.iter().filter_map(|id| guild.roles.get(id)).map(|r| r.position).max().unwrap_or(0);
    Some((mine, top))
}

fn plural(n: usize, word: &str) -> String {
    format!("{} {}{}", n, word, if n == 1 { "" } else { "s" })
}

fn removed_permissions(changes: &[Change]) -> Permissions {
    changes
        .iter()
        .find_map(|change| match change {
            Change::Permissions { old, new } => Some(old.unwrap_or_default() & !new.unwrap_or_default()),
            _ => None,
        })
        .unwrap_or_default()
}

fn removed_roles(changes: &[Change]) -> Vec<RoleId> {
    changes
        .iter()
        .filter_map(|change| match change {
            Change::RolesRemove { new: Some(roles), .. } => Some(roles.iter().map(|r| r.id).collect::<Vec<_>>()),
            _ => None,
        })
        .flatten()
        .collect()
}

/// Quarantines the member who tampered with Sentinel, then alerts and checks
/// auto-lockdown. Returns nothing: the outcome goes into the alert.
async fn respond(bot: Bot<'_>, pool: &PgPool, settings: &service::GuildSettings, guild_id: GuildId, actor: UserId, what: String, action: &str) {
    let outcome = match protect::quarantine(bot, pool, guild_id, actor, None).await {
        Ok(n) => format!("Sentinel quarantined them ({} held).", plural(n, "role")),
        Err(e) => format!("Sentinel could not quarantine them ({}).", e),
    };
    let detail = format!("{} {}", what, outcome);
    service::record_audit(pool, guild_id, actor, "guard", action, &detail).await;
    protect::alert(bot, settings, guild_id, "Self-protection guard triggered", &detail, "audit").await;
    protect::maybe_auto_lockdown(bot, pool, guild_id).await;
}

/// A role Sentinel holds lost permissions. Returns true when this was tampering
/// with Sentinel, whether or not the guard is on, so the caller can count it.
pub async fn guard_role_permissions(bot: Bot<'_>, pool: &PgPool, guild_id: GuildId, actor: UserId, role_id: RoleId, changes: &[Change]) -> bool {
    let Some((mine, top)) = my_roles(bot, guild_id) else { return false };
    if !mine.contains(&role_id) {
        return false;
    }
    let removed = removed_permissions(changes);
    if removed.is_empty() {
        return false;
    }

    let Ok(settings) = service::settings(pool, guild_id).await else { return true };
    if !settings.guard_self || protect::is_exempt(bot, pool, guild_id, actor).await {
        return true;
    }

    let role = bot.cache.guild(guild_id).and_then(|g| g.roles.get(&role_id).map(|r| (r.permissions, r.position)));
    let restore = match role {
        // Discord only lets a bot edit roles below its highest role, so Sentinel's
        // own top role can never be restored by Sentinel.
        Some((_, position)) if position >= top => "Discord does not let Sentinel edit its own highest role, so give the permissions back in Server Settings, Roles.".to_string(),
        Some((current, _)) => match guild_id
            .edit_role(bot, role_id, EditRole::new().permissions(current | removed).audit_log_reason("Sentinel: self-protection restored permissions"))
            .await
        {
            Ok(_) => "Sentinel put the permissions back.".to_string(),
            Err(e) => format!("Sentinel could not put the permissions back ({}).", e),
        },
        None => "Sentinel could not see the role to restore it.".to_string(),
    };

    let what = format!(
        "<@{}> removed {} from <@&{}>, a role Sentinel needs. {}",
        actor,
        describe_permissions(removed),
        role_id,
        restore
    );
    respond(bot, pool, &settings, guild_id, actor, what, "sentinel_permissions_removed").await;
    true
}

/// Someone took roles away from Sentinel. Returns true when it was Sentinel.
pub async fn guard_member_roles(bot: Bot<'_>, pool: &PgPool, guild_id: GuildId, actor: UserId, target: UserId, changes: &[Change]) -> bool {
    if target != bot.me() || actor == bot.me() {
        return false;
    }
    let removed = removed_roles(changes);
    if removed.is_empty() {
        return false;
    }

    let Ok(settings) = service::settings(pool, guild_id).await else { return true };
    if !settings.guard_self || protect::is_exempt(bot, pool, guild_id, actor).await {
        return true;
    }

    let (current, top) = my_roles(bot, guild_id).unwrap_or_default();
    let positions: HashMap<RoleId, i16> =
        bot.cache.guild(guild_id).map(|g| g.roles.iter().map(|r| (r.id, r.position)).collect()).unwrap_or_default();
    let (restorable, stuck): (Vec<RoleId>, Vec<RoleId>) =
        removed.iter().copied().partition(|id| positions.get(id).map_or(false, |p| *p < top));

    let mut restore = String::new();
    if !restorable.is_empty() {
        let mut next = current.clone();
        next.extend(restorable.iter().filter(|r| !current.contains(r)));
        restore = match guild_id
            .edit_member(bot.http, bot.me(), EditMember::new().roles(next).audit_log_reason("Sentinel: self-protection restored roles"))
            .await
        {
            Ok(_) => format!("Sentinel gave itself back {}.", plural(restorable.len(), "role")),
            Err(e) => format!("Sentinel could not give itself the roles back ({}).", e),
        };
    }
    if !stuck.is_empty() {
        let names = stuck.iter().map(|r| format!("<@&{}>", r)).collect::<Vec<_>>().join(", ");
        restore = format!("{} Give back {} in Server Settings, Members.", restore, names).trim().to_string();
    }

    let roles = removed.iter().map(|r| format!("<@&{}>", r)).collect::<Vec<_>>().join(", ");
    let what = format!("<@{}> removed {} from Sentinel. {}", actor, roles, restore);
    respond(bot, pool, &settings, guild_id, actor, what, "sentinel_roles_removed").await;
    true
}

fn describe_permissions(perms: Permissions) -> String {
    let named = protect::permission_names(perms);
    let guarded = perms & (protect::lockdown_permissions() | Permissions::MODERATE_MEMBERS | Permissions::VIEW_AUDIT_LOG);
    let other = (perms & !guarded).iter().count();
    match (named.is_empty(), other) {
        (true, _) => plural(perms.iter().count(), "permission"),
        (false, 0) => named,
        (false, n) => format!("{} and {} more permission{}", named, n, if n == 1 { "" } else { "s" }),
    }
}

// ---- Role order watcher ----------------------------------------------------
//
// Discord does not say who reorders roles, so this cannot punish anyone. It keeps
// the set of roles positioned above Sentinel per guild and alerts when a role
// joins that set, because members with that role are out of Sentinel's reach.

static ABOVE: Lazy<Mutex<HashMap<GuildId, HashSet<RoleId>>>> = Lazy::new(|| Mutex::new(HashMap::new()));
static PENDING: Lazy<Mutex<HashSet<GuildId>>> = Lazy::new(|| Mutex::new(HashSet::new()));

fn roles_above_me(bot: Bot<'_>, guild_id: GuildId) -> Option<HashSet<RoleId>> {
    let (mine, top) = my_roles(bot, guild_id)?;
    let guild = bot.cache.guild(guild_id)?;
    Some(guild.roles.iter().filter(|r| r.position > top && !mine.contains(&r.id)).map(|r| r.id).collect())
}

/// Records which roles currently sit above Sentinel. Called when a guild becomes
/// available so later reorders have something to compare against.
pub fn baseline(bot: Bot<'_>, guild_id: GuildId) {
    if let Some(set) = roles_above_me(bot, guild_id) {
        if let Ok(mut above) = ABOVE.lock() {
            above.insert(guild_id, set);
        }
    }
}

pub fn forget(guild_id: GuildId) {
    if let Ok(mut above) = ABOVE.lock() {
        above.remove(&guild_id);
    }
}

/// Returns the roles that are newly above Sentinel and updates the stored set.
/// The first call for a guild only records the baseline.
fn newly_above(guild_id: GuildId, current: HashSet<RoleId>) -> Vec<RoleId> {
    let Ok(mut above) = ABOVE.lock() else { return vec![] };
    let previous = above.insert(guild_id, current.clone());
    match previous {
        Some(previous) => {
            let mut fresh: Vec<RoleId> = current.difference(&previous).copied().collect();
            fresh.sort();
            fresh
        }
        None => vec![],
    }
}

/// Schedules a role order check for a guild after a role update. Repeated calls
/// within the settle window collapse into one check.
pub fn on_role_update(cache: Arc<Cache>, http: Arc<Http>, pool: PgPool, guild_id: GuildId) {
    let fresh = PENDING.lock().map(|mut pending| pending.insert(guild_id)).unwrap_or(false);
    if !fresh {
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(REORDER_SETTLE).await;
        if let Ok(mut pending) = PENDING.lock() {
            pending.remove(&guild_id);
        }
        let bot = Bot { cache: &cache, http: &http };
        check_role_order(bot, &pool, guild_id).await;
    });
}

async fn check_role_order(bot: Bot<'_>, pool: &PgPool, guild_id: GuildId) {
    let Some(current) = roles_above_me(bot, guild_id) else { return };
    let fresh = newly_above(guild_id, current);
    if fresh.is_empty() || !service::is_setup(pool, guild_id).await.unwrap_or(false) {
        return;
    }
    let Ok(settings) = service::settings(pool, guild_id).await else { return };
    if !settings.guard_self {
        return;
    }

    let dangerous: Vec<RoleId> = bot
        .cache
        .guild(guild_id)
        .map(|g| {
            fresh
                .iter()
                .copied()
                .filter(|id| g.roles.get(id).map_or(false, |r| !(r.permissions & protect::guarded_permissions()).is_empty()))
                .collect()
        })
        .unwrap_or_default();

    let roles = fresh.iter().map(|r| format!("<@&{}>", r)).collect::<Vec<_>>().join(", ");
    let detail = format!(
        "{} now {} above Sentinel's role, so Sentinel can no longer act on members who have {}. \
         Discord does not record who reorders roles. If this was not planned, move Sentinel's role back to the top in Server Settings, Roles.",
        roles,
        if fresh.len() == 1 { "sits" } else { "sit" },
        if fresh.len() == 1 { "it" } else { "them" },
    );
    service::record_audit(pool, guild_id, bot.me(), "guard", "sentinel_outranked", &detail).await;

    if dangerous.is_empty() {
        protect::notice(bot, &settings, guild_id, "Role moved above Sentinel", &detail, "audit").await;
    } else {
        protect::alert(bot, &settings, guild_id, "Self-protection guard triggered", &detail, "audit").await;
        protect::maybe_auto_lockdown(bot, pool, guild_id).await;
    }
}

// ---- AutoMod rule guard ----------------------------------------------------

/// Someone edited or deleted one of Sentinel's anti-scam rules. Re-syncs the rules
/// so they match the server's settings again. Returns true when the rule was one
/// of Sentinel's.
pub async fn guard_automod_rule(bot: Bot<'_>, pool: &PgPool, guild_id: GuildId, actor: UserId, rule_id: RuleId, deleted: bool) -> bool {
    if actor == bot.me() {
        return false;
    }
    let Some(kind) = crate::antiscam::sentinel_rule_kind(pool, guild_id, rule_id).await else { return false };

    let Ok(settings) = service::settings(pool, guild_id).await else { return true };
    if !settings.guard_automod || protect::is_exempt(bot, pool, guild_id, actor).await {
        return true;
    }

    let outcome = match crate::antiscam::sync(bot, pool, guild_id).await {
        Ok(status) => match status.error {
            Some(error) => format!("Sentinel tried to restore it but Discord refused: {}", error),
            None => "Sentinel restored it.".to_string(),
        },
        Err(e) => format!("Sentinel could not restore it ({}).", e),
    };

    let detail = format!(
        "<@{}> {} Sentinel's {} filter. {} Change the filters with /antiscam or the dashboard instead.",
        actor,
        if deleted { "deleted" } else { "edited" },
        kind,
        outcome
    );
    service::record_audit(pool, guild_id, actor, "guard", if deleted { "automod_rule_deleted" } else { "automod_rule_edited" }, &detail).await;
    protect::alert(bot, &settings, guild_id, "AutoMod rule guard triggered", &detail, "audit").await;
    protect::maybe_auto_lockdown(bot, pool, guild_id).await;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_new_roles_above_count_after_baseline() {
        let guild = GuildId::new(1);
        let set = |ids: &[u64]| ids.iter().map(|id| RoleId::new(*id)).collect::<HashSet<_>>();
        assert!(newly_above(guild, set(&[10])).is_empty(), "first call is the baseline");
        assert!(newly_above(guild, set(&[10])).is_empty());
        assert_eq!(newly_above(guild, set(&[10, 12, 11])), vec![RoleId::new(11), RoleId::new(12)]);
        assert!(newly_above(guild, set(&[11])).is_empty(), "roles leaving the set are not alerts");
        forget(guild);
        assert!(newly_above(guild, set(&[99])).is_empty(), "forgetting resets the baseline");
    }

    #[test]
    fn reads_removed_permissions_and_roles() {
        let changes = vec![Change::Permissions {
            old: Some(Permissions::ADMINISTRATOR | Permissions::BAN_MEMBERS),
            new: Some(Permissions::BAN_MEMBERS),
        }];
        assert_eq!(removed_permissions(&changes), Permissions::ADMINISTRATOR);
        assert!(removed_permissions(&[]).is_empty());
        assert!(removed_roles(&changes).is_empty());
    }

    #[test]
    fn describes_permissions() {
        assert_eq!(describe_permissions(Permissions::BAN_MEMBERS), "Ban Members");
        assert_eq!(describe_permissions(Permissions::BAN_MEMBERS | Permissions::ADD_REACTIONS), "Ban Members and 1 more permission");
        assert_eq!(describe_permissions(Permissions::ADD_REACTIONS | Permissions::SPEAK), "2 permissions");
    }
}
