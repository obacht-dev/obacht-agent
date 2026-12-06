package autoupdate

import (
	"time"

	"github.com/obacht-dev/obacht-agent/internal/selfupdate"
)

// Blocked reasons (contract C4). Empty means "nothing blocks" (or nothing
// to install).
const (
	BlockedPolicy               = "policy"
	BlockedManualRelease        = "manual_release"
	BlockedMinFrom              = "min_from"
	BlockedWaiting              = "waiting"
	BlockedFailedBefore         = "failed_before"
	BlockedBusy                 = "busy"
	BlockedPlatform             = "platform"
	BlockedVersionNotComparable = "version_not_comparable"
	BlockedBackoff              = "backoff"
)

// attemptBackoff: no second automatic attempt for the same version within
// this window.
const attemptBackoff = 6 * time.Hour

// decision is the input of decide: everything the install gate looks at.
type decision struct {
	GOOS    string
	Current string // running agent version, no leading v
	Policy  string // stored update.agent
	Index   *selfupdate.Index

	Now          time.Time
	InstallAfter time.Time

	FailedVersion     string
	AttemptingVersion string    // set while an attempt is in flight
	LastAttemptAt     time.Time // last automatic attempt (any version)
	LastResultTo      string    // "to" of the last journal result

	Busy bool // reconciler has active or queued work
}

// decide returns whether to install Index.Version now and, when not, why.
// A release that is not strictly newer is not "blocked": it returns
// (false, ""). Order matters only for which reason is reported when
// several apply; every condition must hold for an install.
func decide(d decision) (install bool, reason string) {
	if d.GOOS != "linux" {
		return false, BlockedPlatform
	}
	if _, ok := selfupdate.ParseVersion(d.Current); !ok {
		return false, BlockedVersionNotComparable
	}
	if d.Index == nil {
		return false, ""
	}
	cmp, ok := selfupdate.CompareVersions(d.Index.Version, d.Current)
	if !ok {
		return false, BlockedVersionNotComparable
	}
	if cmp <= 0 {
		return false, ""
	}
	v := d.Index.Version
	if d.Policy != PolicyAuto {
		return false, BlockedPolicy
	}
	if d.Index.Update.Mode == selfupdate.IndexModeManual {
		return false, BlockedManualRelease
	}
	if d.Index.Update.MinFrom != "" {
		c, ok := selfupdate.CompareVersions(d.Current, d.Index.Update.MinFrom)
		if !ok || c < 0 {
			return false, BlockedMinFrom
		}
	}
	if d.FailedVersion != "" && d.FailedVersion == v {
		return false, BlockedFailedBefore
	}
	if d.AttemptingVersion != "" {
		// An attempt is still in flight (no journal yet).
		return false, BlockedBackoff
	}
	if !d.LastAttemptAt.IsZero() && d.LastResultTo == v && d.Now.Sub(d.LastAttemptAt) < attemptBackoff {
		return false, BlockedBackoff
	}
	if d.InstallAfter.IsZero() || d.Now.Before(d.InstallAfter) {
		return false, BlockedWaiting
	}
	if d.Busy {
		return false, BlockedBusy
	}
	return true, ""
}
