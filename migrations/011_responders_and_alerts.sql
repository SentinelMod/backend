-- Self-protection quarantines people, so servers that were already running Sentinel
-- opt in rather than have it switch on with the update. New servers keep the
-- column default of TRUE.
UPDATE guild_settings SET guard_self = FALSE;

-- Responders can handle incidents (lockdowns, quarantines, releasing hits) without
-- being able to change Sentinel's configuration.
CREATE TABLE IF NOT EXISTS guild_responders (
    guild_id TEXT NOT NULL REFERENCES guilds(guild_id) ON DELETE CASCADE ON UPDATE CASCADE,
    entity_id TEXT NOT NULL,
    entity_type TEXT NOT NULL CHECK (entity_type IN ('user', 'role')),
    added_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (guild_id, entity_id)
);

ALTER TABLE guild_settings ADD COLUMN IF NOT EXISTS lockdown_two_person BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE guild_settings ADD COLUMN IF NOT EXISTS alert_webhook_url TEXT;

ALTER TABLE lockdowns ADD COLUMN IF NOT EXISTS end_requested_by TEXT;
ALTER TABLE lockdowns ADD COLUMN IF NOT EXISTS end_requested_at TIMESTAMPTZ;

ALTER TABLE past_hit_limits ADD COLUMN IF NOT EXISTS released_at TIMESTAMPTZ;
ALTER TABLE past_hit_limits ADD COLUMN IF NOT EXISTS released_by TEXT;
