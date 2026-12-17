-- Template auto-update state per instance (auto-update part 2, contract T2).
-- One row per instance, created lazily (no row = auto_update 'inherit',
-- nothing known). Additive only: an older binary that rolled back after a
-- failed self-update ignores this table and keeps working on the newer DB.
-- The FOREIGN KEY drops the row together with its instance, for every
-- binary, because the store opens SQLite with foreign_keys on.
--
-- auto_update: 'inherit' (follow the device policy update.templates) or
--   'off' (never update this instance unattended). Validated in Go, no
--   CHECK constraint, so a later value needs no schema rewrite (see 0008).
-- available_*, first_seen_at, install_after, blocked_reason: the candidate
--   found by the last check (from the VERIFIED manifest only).
-- failed_versions: comma list, oldest first (same helpers as part 1).
-- last_attempt_at, attempting_version, last_result_json: the attempt
--   bookkeeping; attempting_version without a result means the agent died
--   mid-attempt.
-- prev_version, prev_config_json: what to roll back to (the full stored
--   instance config) while an attempt is in flight.
-- Timestamps are unix seconds, NULL when unset.
CREATE TABLE IF NOT EXISTS instance_update (
    instance_id         TEXT PRIMARY KEY,
    auto_update         TEXT NOT NULL DEFAULT 'inherit',
    available_version   TEXT NOT NULL DEFAULT '',
    available_meta_json TEXT NOT NULL DEFAULT '',
    first_seen_at       INTEGER,
    install_after       INTEGER,
    blocked_reason      TEXT NOT NULL DEFAULT '',
    failed_versions     TEXT NOT NULL DEFAULT '',
    last_attempt_at     INTEGER,
    attempting_version  TEXT NOT NULL DEFAULT '',
    last_result_json    TEXT NOT NULL DEFAULT '',
    prev_version        TEXT NOT NULL DEFAULT '',
    prev_config_json    TEXT NOT NULL DEFAULT '',
    FOREIGN KEY(instance_id) REFERENCES instances(id) ON DELETE CASCADE
);
