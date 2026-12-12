CREATE TABLE IF NOT EXISTS tofu_states (
    name       TEXT PRIMARY KEY NOT NULL,
    state      TEXT NOT NULL,          -- full state
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS tofu_locks (
    name       TEXT PRIMARY KEY NOT NULL,
    lock_info  TEXT NOT NULL,          -- LockInfo serialized
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS tofu_tokens (
    name   TEXT KEY NOT NULL,
    token  TEXT NOT NULL, -- Store hmac of the token, not token itself
    PRIMARY KEY (name, token)
);
