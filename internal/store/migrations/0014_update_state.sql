-- Auto-update state (contract C4), one row per component ("agent" in
-- part 1). Additive only: an older binary that rolled back after a failed
-- self-update ignores this table and keeps working on the newer DB.
--
-- Timestamps are unix seconds, NULL when unset. available_meta_json holds
-- the rollout hints of the available release (mode, security, notes,
-- min_from) so the status report survives an agent restart between checks.
CREATE TABLE IF NOT EXISTS update_state (
    component           TEXT PRIMARY KEY,
    available_version   TEXT NOT NULL DEFAULT '',
    available_meta_json TEXT NOT NULL DEFAULT '',
    first_seen_at       INTEGER,
    install_after       INTEGER,
    blocked_reason      TEXT NOT NULL DEFAULT '',
    failed_version      TEXT NOT NULL DEFAULT '',
    last_check_at       INTEGER,
    last_check_error    TEXT NOT NULL DEFAULT '',
    last_attempt_at     INTEGER,
    attempting_version  TEXT NOT NULL DEFAULT '',
    last_result_json    TEXT NOT NULL DEFAULT ''
);
