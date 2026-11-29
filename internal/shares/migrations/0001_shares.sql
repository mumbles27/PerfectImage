-- File shares (SMB) that catalog apps install from. Timestamps are Unix
-- milliseconds (UTC). password is sealed with internal/secrets
-- (aad "shares:<name>:password").

CREATE TABLE shares_shares (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL UNIQUE,
    unc         TEXT    NOT NULL,
    username    TEXT    NOT NULL DEFAULT '',
    password    TEXT    NOT NULL DEFAULT '',
    description TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);
