package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Per-instance auto-update override values (instance_update.auto_update).
const (
	InstanceAutoUpdateInherit = "inherit"
	InstanceAutoUpdateOff     = "off"
)

// ValidInstanceAutoUpdate reports whether v is a storable override.
func ValidInstanceAutoUpdate(v string) bool {
	return v == InstanceAutoUpdateInherit || v == InstanceAutoUpdateOff
}

// InstanceUpdate is one row of instance_update (contract T2). Zero times
// mean "unset" and are stored as NULL.
type InstanceUpdate struct {
	InstanceID        string
	AutoUpdate        string // inherit | off
	AvailableVersion  string
	AvailableMetaJSON string
	FirstSeenAt       time.Time
	InstallAfter      time.Time
	BlockedReason     string
	FailedVersions    string // comma list, oldest first
	LastAttemptAt     time.Time
	AttemptingVersion string
	LastResultJSON    string
	PrevVersion       string
	PrevConfigJSON    string
}

const instanceUpdateCols = `instance_id, auto_update, available_version, available_meta_json,
	first_seen_at, install_after, blocked_reason, failed_versions,
	last_attempt_at, attempting_version, last_result_json,
	prev_version, prev_config_json`

func scanInstanceUpdate(r rowScanner) (*InstanceUpdate, error) {
	var (
		u                                    InstanceUpdate
		firstSeen, installAfter, lastAttempt sql.NullInt64
	)
	if err := r.Scan(&u.InstanceID, &u.AutoUpdate, &u.AvailableVersion, &u.AvailableMetaJSON,
		&firstSeen, &installAfter, &u.BlockedReason, &u.FailedVersions,
		&lastAttempt, &u.AttemptingVersion, &u.LastResultJSON,
		&u.PrevVersion, &u.PrevConfigJSON); err != nil {
		return nil, err
	}
	u.FirstSeenAt = fromNullUnix(firstSeen)
	u.InstallAfter = fromNullUnix(installAfter)
	u.LastAttemptAt = fromNullUnix(lastAttempt)
	if !ValidInstanceAutoUpdate(u.AutoUpdate) {
		u.AutoUpdate = InstanceAutoUpdateInherit
	}
	return &u, nil
}

// GetInstanceUpdate returns the update row of an instance. A missing row is
// not an error: it returns an empty row with InstanceID set and AutoUpdate
// "inherit". It does not check that the instance exists.
func (s *Store) GetInstanceUpdate(ctx context.Context, instanceID string) (*InstanceUpdate, error) {
	u, err := scanInstanceUpdate(s.db.QueryRowContext(ctx,
		`SELECT `+instanceUpdateCols+` FROM instance_update WHERE instance_id = ?`, instanceID))
	if errors.Is(err, sql.ErrNoRows) {
		return &InstanceUpdate{InstanceID: instanceID, AutoUpdate: InstanceAutoUpdateInherit}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get instance_update %s: %w", instanceID, err)
	}
	return u, nil
}

// ListInstanceUpdates returns every stored row, ordered by instance id.
func (s *Store) ListInstanceUpdates(ctx context.Context) ([]InstanceUpdate, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+instanceUpdateCols+` FROM instance_update ORDER BY instance_id ASC`)
	if err != nil {
		return nil, fmt.Errorf("list instance_update: %w", err)
	}
	defer rows.Close()
	var out []InstanceUpdate
	for rows.Next() {
		u, err := scanInstanceUpdate(rows)
		if err != nil {
			return nil, fmt.Errorf("scan instance_update: %w", err)
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

// PutInstanceUpdate upserts the full row. The instance must exist (foreign
// key); an empty AutoUpdate is stored as "inherit", an unknown one is an
// error.
func (s *Store) PutInstanceUpdate(ctx context.Context, u InstanceUpdate) error {
	if u.InstanceID == "" {
		return errors.New("instance_update: instance_id is required")
	}
	if u.AutoUpdate == "" {
		u.AutoUpdate = InstanceAutoUpdateInherit
	}
	if !ValidInstanceAutoUpdate(u.AutoUpdate) {
		return fmt.Errorf("instance_update: auto_update must be %q or %q", InstanceAutoUpdateInherit, InstanceAutoUpdateOff)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO instance_update (`+instanceUpdateCols+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(instance_id) DO UPDATE SET
			auto_update         = excluded.auto_update,
			available_version   = excluded.available_version,
			available_meta_json = excluded.available_meta_json,
			first_seen_at       = excluded.first_seen_at,
			install_after       = excluded.install_after,
			blocked_reason      = excluded.blocked_reason,
			failed_versions     = excluded.failed_versions,
			last_attempt_at     = excluded.last_attempt_at,
			attempting_version  = excluded.attempting_version,
			last_result_json    = excluded.last_result_json,
			prev_version        = excluded.prev_version,
			prev_config_json    = excluded.prev_config_json`,
		u.InstanceID, u.AutoUpdate, u.AvailableVersion, u.AvailableMetaJSON,
		toNullUnix(u.FirstSeenAt), toNullUnix(u.InstallAfter),
		u.BlockedReason, u.FailedVersions, toNullUnix(u.LastAttemptAt),
		u.AttemptingVersion, u.LastResultJSON, u.PrevVersion, u.PrevConfigJSON)
	if err != nil {
		return fmt.Errorf("put instance_update %s: %w", u.InstanceID, err)
	}
	return nil
}

// SetInstanceAutoUpdate sets only the per-instance override, creating the
// row when needed and leaving the rest of it untouched. The instance must
// exist: ErrNotFound otherwise.
func (s *Store) SetInstanceAutoUpdate(ctx context.Context, instanceID, value string) error {
	if !ValidInstanceAutoUpdate(value) {
		return fmt.Errorf("instance_update: auto_update must be %q or %q", InstanceAutoUpdateInherit, InstanceAutoUpdateOff)
	}
	if _, err := s.GetInstance(ctx, instanceID); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO instance_update (instance_id, auto_update)
		VALUES (?, ?)
		ON CONFLICT(instance_id) DO UPDATE SET auto_update = excluded.auto_update`,
		instanceID, value)
	if err != nil {
		return fmt.Errorf("set instance_update.auto_update %s: %w", instanceID, err)
	}
	return nil
}

// DeleteInstanceUpdate removes the row of an instance (no-op when absent).
func (s *Store) DeleteInstanceUpdate(ctx context.Context, instanceID string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM instance_update WHERE instance_id = ?`, instanceID); err != nil {
		return fmt.Errorf("delete instance_update %s: %w", instanceID, err)
	}
	return nil
}
