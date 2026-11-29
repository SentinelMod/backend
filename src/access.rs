//! Who may do what in a server.
//!
//! - The owner can do everything, including managing admins.
//! - Admins (`guild_admins`) can configure Sentinel and manage responders.
//! - Responders (`guild_responders`, by user or role) can only handle incidents:
//!   start, end or check a lockdown, view and restore quarantines, and release hits.

use poise::serenity_prelude::{GuildId, RoleId, UserId};
use sqlx::PgPool;

use crate::protect::Bot;
use crate::service::{ServiceError, ServiceResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    Responder,
    Admin,
    Owner,
}

/// Slash commands a responder may run, by qualified name.
pub const RESPONDER_COMMANDS: &[&str] = &[
    "lockdown start",
    "lockdown end",
    "lockdown status",
    "quarantine view",
    "quarantine restore",
    "release",
];

pub fn responder_may_run(qualified_name: &str) -> bool {
    RESPONDER_COMMANDS.contains(&qualified_name)
}

/// Works out a user's access. `roles` can be passed when the caller already has
/// them (for example from an interaction); otherwise the member is fetched.
pub async fn level(bot: Bot<'_>, pool: &PgPool, guild_id: GuildId, user_id: UserId, roles: Option<Vec<RoleId>>) -> ServiceResult<Option<Access>> {
    if bot.cache.guild(guild_id).map(|g| g.owner_id) == Some(user_id) {
        return Ok(Some(Access::Owner));
    }

    let (admins,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM guild_admins WHERE guild_id = $1 AND user_id = $2")
        .bind(guild_id.to_string())
        .bind(user_id.to_string())
        .fetch_one(pool)
        .await?;
    if admins > 0 {
        return Ok(Some(Access::Admin));
    }

    let roles = match roles {
        Some(roles) => roles,
        None => guild_id.member(bot, user_id).await.map(|m| m.roles.to_vec()).unwrap_or_default(),
    };
    let mut ids: Vec<String> = vec![user_id.to_string()];
    ids.extend(roles.iter().map(|r| r.to_string()));
    let (responders,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM guild_responders WHERE guild_id = $1 AND entity_id = ANY($2)")
        .bind(guild_id.to_string())
        .bind(&ids)
        .fetch_one(pool)
        .await?;
    Ok((responders > 0).then_some(Access::Responder))
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Responder {
    pub id: String,
    pub kind: String,
}

pub async fn responders(pool: &PgPool, guild_id: GuildId) -> ServiceResult<Vec<Responder>> {
    let rows: Vec<(String, String)> = sqlx::query_as("SELECT entity_id, entity_type FROM guild_responders WHERE guild_id = $1 ORDER BY created_at")
        .bind(guild_id.to_string())
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(|(id, kind)| Responder { id, kind }).collect())
}

pub async fn responder_roles(pool: &PgPool, guild_id: GuildId) -> Vec<RoleId> {
    sqlx::query_as::<_, (String,)>("SELECT entity_id FROM guild_responders WHERE guild_id = $1 AND entity_type = 'role'")
        .bind(guild_id.to_string())
        .fetch_all(pool)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(id,)| id.parse().ok())
        .collect()
}

pub async fn add_responder(pool: &PgPool, guild_id: GuildId, entity_id: &str, kind: &str, by: UserId) -> ServiceResult<()> {
    if !matches!(kind, "user" | "role") {
        return Err(ServiceError::Invalid("Responders must be a user or a role".into()));
    }
    if entity_id.parse::<u64>().is_err() {
        return Err(ServiceError::Invalid("That is not a valid Discord id".into()));
    }
    if kind == "role" && entity_id == guild_id.to_string() {
        return Err(ServiceError::Invalid("@everyone cannot be a responder".into()));
    }
    let result = sqlx::query(
        "INSERT INTO guild_responders (guild_id, entity_id, entity_type, added_by) VALUES ($1, $2, $3, $4) ON CONFLICT (guild_id, entity_id) DO NOTHING",
    )
    .bind(guild_id.to_string())
    .bind(entity_id)
    .bind(kind)
    .bind(by.to_string())
    .execute(pool)
    .await?;
    if result.rows_affected() == 0 {
        return Err(ServiceError::Invalid("That is already a responder".into()));
    }
    Ok(())
}

pub async fn remove_responder(pool: &PgPool, guild_id: GuildId, entity_id: &str) -> ServiceResult<()> {
    let result = sqlx::query("DELETE FROM guild_responders WHERE guild_id = $1 AND entity_id = $2")
        .bind(guild_id.to_string())
        .bind(entity_id)
        .execute(pool)
        .await?;
    if result.rows_affected() == 0 {
        return Err(ServiceError::NotFound("That is not a responder"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responders_only_get_incident_commands() {
        assert!(responder_may_run("lockdown end"));
        assert!(responder_may_run("release"));
        assert!(!responder_may_run("settings"));
        assert!(!responder_may_run("limits add"));
        assert!(!responder_may_run("responders add"));
        assert!(Access::Owner > Access::Admin && Access::Admin > Access::Responder);
    }
}
