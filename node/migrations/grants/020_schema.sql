-- Grants (grants.py): what staff gave a profile, the prize events, and the
-- audit of every change. SPDX-License-Identifier: MIT

CREATE TABLE grants (
    id INTEGER PRIMARY KEY,
    player_id TEXT NOT NULL,
    title INTEGER NOT NULL,            -- titles.h's number; 0 the account's own
    kind TEXT NOT NULL,                -- unlock | badge | plate | role
    value TEXT NOT NULL,               -- the piece, badge ID, plate number or role
    reason TEXT NOT NULL,
    source TEXT NOT NULL,              -- admin:<handle> | event:<id>
    granted_by TEXT NOT NULL,          -- the staff profile's player ID
    granted INTEGER NOT NULL,
    expires INTEGER NOT NULL DEFAULT 0,  -- 0: until revoked
    ended INTEGER NOT NULL DEFAULT 0,    -- when its end was carried out (a badge or plate taken back)
    revoked INTEGER NOT NULL DEFAULT 0,
    revoked_by TEXT NOT NULL DEFAULT '',
    revoke_reason TEXT NOT NULL DEFAULT ''
);
-- (one open grant of a thing a profile: granting it again changes nothing)
CREATE UNIQUE INDEX grants_open ON grants (player_id, title, kind, value) WHERE revoked = 0;
CREATE INDEX grants_player ON grants (player_id);
CREATE INDEX grants_prize ON grants (kind, title, value);
CREATE INDEX grants_source ON grants (source);

CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    title INTEGER NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    reason TEXT NOT NULL,
    days INTEGER NOT NULL DEFAULT 0,   -- 0: the prize is kept until revoked
    created_by TEXT NOT NULL,
    created INTEGER NOT NULL
);

-- append-only: who, the role they had, what, to whom, before and after, why
CREATE TABLE audit (
    id INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    actor TEXT NOT NULL,               -- the staff profile's player ID
    actor_handle TEXT NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL,              -- grant | revoke | change | event | event_revoke | end
    grant_id INTEGER,
    event_id INTEGER,
    player_id TEXT NOT NULL DEFAULT '',
    before TEXT NOT NULL DEFAULT '',   -- JSON
    after TEXT NOT NULL DEFAULT '',    -- JSON
    reason TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT ''    -- the ticket or report it came from
);
CREATE INDEX audit_player ON audit (player_id, at);
CREATE TRIGGER audit_kept_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'the audit is append-only'); END;
-- (kept two years: only older lines may go)
CREATE TRIGGER audit_kept_delete BEFORE DELETE ON audit WHEN old.at > CAST(strftime('%s', 'now') AS INTEGER) - 63072000
BEGIN SELECT RAISE(ABORT, 'the audit is kept two years'); END;
