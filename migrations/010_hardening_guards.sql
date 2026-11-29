-- Self-protection and AutoMod rule guards. Both are on by default: they only react
-- when someone who is not the owner or whitelisted tampers with Sentinel itself.
ALTER TABLE guild_settings ADD COLUMN IF NOT EXISTS guard_self BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE guild_settings ADD COLUMN IF NOT EXISTS guard_automod BOOLEAN NOT NULL DEFAULT TRUE;
