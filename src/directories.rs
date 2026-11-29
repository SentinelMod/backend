//! Posts the server count to bot directories. Each directory is skipped unless its
//! token is set, so this does nothing until a token is configured.

use std::time::Duration;

use serde_json::{json, Value};

struct Directory {
    name: &'static str,
    token_env: &'static str,
    url: fn(&str) -> String,
    body: fn(usize, u16) -> Value,
}

const DIRECTORIES: &[Directory] = &[
    Directory {
        name: "top.gg",
        token_env: "TOPGG_TOKEN",
        url: |id| format!("https://top.gg/api/bots/{}/stats", id),
        body: |servers, shards| json!({ "server_count": servers, "shard_count": shards }),
    },
    Directory {
        name: "discordbotlist.com",
        token_env: "DBL_TOKEN",
        url: |id| format!("https://discordbotlist.com/api/v1/bots/{}/stats", id),
        body: |servers, _| json!({ "guilds": servers }),
    },
    Directory {
        name: "discord.bots.gg",
        token_env: "DBOTS_TOKEN",
        url: |id| format!("https://discord.bots.gg/api/v1/bots/{}/stats", id),
        body: |servers, shards| json!({ "guildCount": servers, "shardCount": shards }),
    },
];

fn token(env: &str) -> Option<String> {
    std::env::var(env).ok().map(|t| t.trim().to_string()).filter(|t| !t.is_empty())
}

pub async fn post_stats(cache: &serenity::all::Cache) {
    let configured: Vec<(&Directory, String)> = DIRECTORIES.iter().filter_map(|d| token(d.token_env).map(|t| (d, t))).collect();
    if configured.is_empty() {
        return;
    }

    let bot_id = cache.current_user().id.to_string();
    let servers = cache.guilds().len();
    let shards = cache.shard_count().get();
    if servers == 0 {
        return;
    }

    let client = match reqwest::Client::builder().timeout(Duration::from_secs(15)).build() {
        Ok(client) => client,
        Err(e) => {
            log::warn!("could not build the directory stats client: {}", e);
            return;
        }
    };

    for (directory, token) in configured {
        let result = client
            .post((directory.url)(&bot_id))
            .header("Authorization", token)
            .json(&(directory.body)(servers, shards))
            .send()
            .await;
        match result {
            Ok(response) if response.status().is_success() => log::info!("Posted {} servers to {}", servers, directory.name),
            Ok(response) => log::warn!("{} rejected stats ({}): {}", directory.name, response.status(), response.text().await.unwrap_or_default()),
            Err(e) => log::warn!("could not reach {} to post stats: {}", directory.name, e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_each_directory_request() {
        let find = |name: &str| DIRECTORIES.iter().find(|d| d.name == name).unwrap();
        assert_eq!((find("top.gg").url)("1"), "https://top.gg/api/bots/1/stats");
        assert_eq!((find("top.gg").body)(12, 2), json!({ "server_count": 12, "shard_count": 2 }));
        assert_eq!((find("discordbotlist.com").body)(12, 2), json!({ "guilds": 12 }));
        assert_eq!((find("discord.bots.gg").body)(12, 2), json!({ "guildCount": 12, "shardCount": 2 }));
    }

    #[test]
    fn blank_tokens_are_ignored() {
        std::env::set_var("SENTINEL_TEST_BLANK_TOKEN", "   ");
        assert_eq!(token("SENTINEL_TEST_BLANK_TOKEN"), None);
        assert_eq!(token("SENTINEL_TEST_MISSING_TOKEN"), None);
    }
}
