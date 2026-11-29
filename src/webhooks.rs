//! Sends alerts to a webhook outside Discord: a Discord webhook in another server,
//! Slack, or any HTTPS endpoint that accepts JSON.
//!
//! The URL is chosen by server admins, so it is treated as untrusted. Only HTTPS to
//! public addresses is allowed, the host is resolved and checked before every send,
//! and redirects are not followed, so the bot cannot be pointed at its own network.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use reqwest::Url;
use serde_json::{json, Value};

const MAX_URL_LEN: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Discord,
    Slack,
    Generic,
}

fn kind(url: &Url) -> Kind {
    let host = url.host_str().unwrap_or_default();
    let discord_host = matches!(host, "discord.com" | "discordapp.com" | "canary.discord.com" | "ptb.discord.com");
    if discord_host && url.path().starts_with("/api/webhooks/") {
        Kind::Discord
    } else if host == "hooks.slack.com" {
        Kind::Slack
    } else {
        Kind::Generic
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..128).contains(&b)) // carrier-grade NAT
        || (a == 198 && (b == 18 || b == 19)) // benchmarking
        || a >= 240)
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let first = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00 // unique local
                || (first & 0xffc0) == 0xfe80 // link local
                || v6 == Ipv6Addr::LOCALHOST)
        }
    }
}

/// Checks the shape of a webhook URL. Returns it trimmed.
pub fn validate(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.len() > MAX_URL_LEN {
        return Err("That webhook URL is too long".into());
    }
    let url = Url::parse(raw).map_err(|_| "That is not a valid URL".to_string())?;
    if url.scheme() != "https" {
        return Err("Webhook URLs must start with https://".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("Webhook URLs cannot contain a username or password".into());
    }
    if url.port().map_or(false, |p| p != 443) {
        return Err("Webhook URLs must use the standard HTTPS port".into());
    }
    match url.host() {
        Some(url::Host::Domain(domain)) => {
            let domain = domain.to_ascii_lowercase();
            if domain == "localhost" || domain.ends_with(".localhost") || domain.ends_with(".local") || domain.ends_with(".internal") || !domain.contains('.') {
                return Err("Webhook URLs must point to a public website".into());
            }
        }
        Some(url::Host::Ipv4(ip)) if !is_public(IpAddr::V4(ip)) => return Err("Webhook URLs must point to a public address".into()),
        Some(url::Host::Ipv6(ip)) if !is_public(IpAddr::V6(ip)) => return Err("Webhook URLs must point to a public address".into()),
        Some(_) => {}
        None => return Err("That URL has no host".into()),
    }
    Ok(raw.to_string())
}

/// The host shown in the dashboard, so the full secret URL never leaves the bot.
pub fn display_host(raw: &str) -> Option<String> {
    Url::parse(raw).ok().and_then(|u| u.host_str().map(str::to_string))
}

pub struct Alert {
    pub title: String,
    pub body: String,
    pub guild_id: String,
    pub guild_name: String,
    pub link: String,
}

fn payload(kind: Kind, alert: &Alert) -> Value {
    match kind {
        Kind::Discord => json!({
            "username": "Sentinel",
            "allowed_mentions": { "parse": [] },
            "embeds": [{
                "title": alert.title,
                "description": format!("{}\n\n[Open in dashboard]({})", alert.body, alert.link),
                "color": crate::protect::ALERT_COLOR,
                "footer": { "text": alert.guild_name },
            }],
        }),
        Kind::Slack => json!({
            "text": format!("*{}* · {}\n{}\n<{}|Open in dashboard>", alert.title, alert.guild_name, alert.body, alert.link),
        }),
        Kind::Generic => json!({
            "source": "sentinel",
            "title": alert.title,
            "body": alert.body,
            "guild_id": alert.guild_id,
            "guild_name": alert.guild_name,
            "link": alert.link,
            "sent_at": sqlx::types::chrono::Utc::now().to_rfc3339(),
        }),
    }
}

/// Sends one alert. Errors are returned as text for the caller to show or log.
pub async fn send(raw: &str, alert: &Alert) -> Result<(), String> {
    let url = Url::parse(&validate(raw)?).map_err(|e| e.to_string())?;
    let host = url.host_str().ok_or("That URL has no host")?.to_string();

    // Resolve now and refuse private addresses, then pin the request to the
    // address that was checked so a second lookup cannot return something else.
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 443))
        .await
        .map_err(|_| format!("Could not find {}", host))?
        .collect();
    let addr = addrs.iter().copied().find(|a| is_public(a.ip())).ok_or("That webhook points to a private address")?;
    if addrs.iter().any(|a| !is_public(a.ip())) {
        return Err("That webhook points to a private address".into());
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .resolve(&host, addr)
        .build()
        .map_err(|e| e.to_string())?;

    let response = client.post(url.clone()).json(&payload(kind(&url), alert)).send().await.map_err(|e| {
        if e.is_timeout() {
            "The webhook took too long to answer".to_string()
        } else {
            "Could not reach the webhook".to_string()
        }
    })?;
    if response.status().is_success() {
        Ok(())
    } else {
        Err(format!("The webhook answered with {}", response.status()))
    }
}

/// Sends an alert in the background so a slow webhook never delays Sentinel's response.
pub fn spawn_send(raw: String, alert: Alert) {
    tokio::spawn(async move {
        if let Err(e) = send(&raw, &alert).await {
            log::warn!("alert webhook for {} failed: {}", alert.guild_id, e);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_public_https_urls() {
        assert!(validate("https://discord.com/api/webhooks/1/abc").is_ok());
        assert!(validate("  https://hooks.slack.com/services/T/B/x  ").is_ok());
        assert!(validate("https://example.com/hook").is_ok());
    }

    #[test]
    fn rejects_unsafe_urls() {
        for bad in [
            "http://example.com/hook",
            "https://localhost/hook",
            "https://127.0.0.1/hook",
            "https://10.0.0.5/hook",
            "https://192.168.1.1/hook",
            "https://169.254.169.254/latest",
            "https://[::1]/hook",
            "https://[fd00::1]/hook",
            "https://db.internal/hook",
            "https://sentinel-db/hook",
            "https://example.com:8443/hook",
            "https://user:pass@example.com/hook",
            "not a url",
        ] {
            assert!(validate(bad).is_err(), "{} should be rejected", bad);
        }
    }

    #[test]
    fn classifies_and_builds_payloads() {
        let alert = Alert { title: "T".into(), body: "B".into(), guild_id: "1".into(), guild_name: "G".into(), link: "https://x/y".into() };
        let discord = Url::parse("https://discord.com/api/webhooks/1/abc").unwrap();
        let slack = Url::parse("https://hooks.slack.com/services/a").unwrap();
        let other = Url::parse("https://discord.com/not-a-webhook").unwrap();
        assert_eq!(kind(&discord), Kind::Discord);
        assert_eq!(kind(&slack), Kind::Slack);
        assert_eq!(kind(&other), Kind::Generic);
        assert_eq!(payload(Kind::Discord, &alert)["allowed_mentions"]["parse"], json!([]));
        assert!(payload(Kind::Slack, &alert)["text"].as_str().unwrap().contains("*T*"));
        assert_eq!(payload(Kind::Generic, &alert)["guild_id"], "1");
    }

    #[test]
    fn shows_only_the_host() {
        assert_eq!(display_host("https://hooks.slack.com/services/secret").as_deref(), Some("hooks.slack.com"));
    }
}
