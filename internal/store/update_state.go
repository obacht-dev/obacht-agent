package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// UpdateState is one row of update_state (contract C4). Zero times mean
// "unset" and are stored as NULL.
type UpdateState struct {
	Component         string
	AvailableVersion  string
	AvailableMetaJSON string
	FirstSeenAt       time.Time
	InstallAfter      time.Time
	BlockedReason     string
	FailedVersion     string
	LastCheckAt       time.Time
	LastCheckError    string
	LastAttemptAt     time.Time
	AttemptingVersion string
	LastResultJSON    string
}

// GetUpdateState returns the state row for component. A missing row is not
// an error: it returns an empty state with only Component set.
func (s *Store) GetUpdateState(ctx context.Context, component string) (*UpdateState, error) {
	var (
		u                                          UpdateState
		firstSeen, installAfter, lastCheck, lastAt sql.NullInt64
	)
	err := s.db.QueryRowContext(ctx, `SELECT component, available_version, available_meta_json,
			first_seen_at, install_after, blocked_reason, failed_version,
			last_check_at, last_check_error, last_attempt_at, attempting_version,
			last_result_json
		FROM update_state WHERE component = ?`, component).Scan(
		&u.Component, &u.AvailableVersion, &u.AvailableMetaJSON,
		&firstSeen, &installAfter, &u.BlockedReason, &u.FailedVersion,
		&lastCheck, &u.LastCheckError, &lastAt, &u.AttemptingVersion,
		&u.LastResultJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return &UpdateState{Component: component}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get update_state %s: %w", component, err)
	}
	u.FirstSeenAt = fromNullUnix(firstSeen)
	u.InstallAfter = fromNullUnix(installAfter)
	u.LastCheckAt = fromNullUnix(lastCheck)
	u.LastAttemptAt = fromNullUnix(lastAt)
	return &u, nil
}

// PutUpdateState upserts the full row.
func (s *Store) PutUpdateState(ctx context.Context, u UpdateState) error {
	if u.Component == "" {
		return errors.New("update_state: component is required")
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO update_state
		(component, available_version, available_meta_json, first_seen_at,
		 install_after, blocked_reason, failed_version, last_check_at,
		 last_check_error, last_attempt_at, attempting_version, last_result_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(component) DO UPDATE SET
			available_version   = excluded.available_version,
			available_meta_json = excluded.available_meta_json,
			first_seen_at       = excluded.first_seen_at,
			install_after       = excluded.install_after,
			blocked_reason      = excluded.blocked_reason,
			failed_version      = excluded.failed_version,
			last_check_at       = excluded.last_check_at,
			last_check_error    = excluded.last_check_error,
			last_attempt_at     = excluded.last_attempt_at,
			attempting_version  = excluded.attempting_version,
			last_result_json    = excluded.last_result_json`,
		u.Component, u.AvailableVersion, u.AvailableMetaJSON,
		toNullUnix(u.FirstSeenAt), toNullUnix(u.InstallAfter),
		u.BlockedReason, u.FailedVersion, toNullUnix(u.LastCheckAt),
		u.LastCheckError, toNullUnix(u.LastAttemptAt), u.AttemptingVersion,
		u.LastResultJSON)
	if err != nil {
		return fmt.Errorf("put update_state %s: %w", u.Component, err)
	}
	return nil
}

func toNullUnix(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.Unix()
}

func fromNullUnix(v sql.NullInt64) time.Time {
	if !v.Valid {
		return time.Time{}
	}
	return time.Unix(v.Int64, 0).UTC()
}
