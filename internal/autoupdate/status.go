package autoupdate

import (
	"time"
)

// StatusSchema is the version of the reported object.
const StatusSchema = 1

// Status is payload.system.update in agent:observed_state (contract C7)
// and the output of `obachtctl system update-status`. Every key is always
// present (no omitempty): missing values are "" or null for last_result.
// It holds no "now" field, so two pushes without a change marshal to the
// same bytes and the API's diff-skip keeps eliding writes.
type Status struct {
	Schema    int             `json:"schema"`
	Agent     AgentStatus     `json:"agent"`
	Templates TemplatesStatus `json:"templates"`
}

// AgentStatus is the agent half of Status.
type AgentStatus struct {
	Policy           string      `json:"policy"`
	Ring             string      `json:"ring"`
	CurrentVersion   string      `json:"current_version"`
	AvailableVersion string      `json:"available_version"`
	AvailableSince   string      `json:"available_since"`
	InstallAfter     string      `json:"install_after"`
	Security         bool        `json:"security"`
	Mode             string      `json:"mode"`
	Notes            string      `json:"notes"`
	BlockedReason    string      `json:"blocked_reason"`
	FailedVersion    string      `json:"failed_version"`
	LastCheckAt      string      `json:"last_check_at"`
	LastCheckError   string      `json:"last_check_error"`
	NextCheckAt      string      `json:"next_check_at"`
	LastResult       *LastResult `json:"last_result"`
}

// LastResult is the last applied journal entry (or the daemon's own
// no_result verdict).
type LastResult struct {
	ID         string `json:"id"`
	Trigger    string `json:"trigger"`
	From       string `json:"from"`
	To         string `json:"to"`
	Outcome    string `json:"outcome"`
	ErrorCode  string `json:"error_code"`
	FinishedAt string `json:"finished_at"`
}

// TemplatesStatus is stored and reported only in part 1.
type TemplatesStatus struct {
	Policy string `json:"policy"`
}

// availableMeta is persisted in update_state.available_meta_json so the
// status keeps the release hints across a restart.
type availableMeta struct {
	Mode     string `json:"mode"`
	MinFrom  string `json:"min_from"`
	Security bool   `json:"security"`
	Notes    string `json:"notes"`
}

// rfc3339 formats t as RFC3339 UTC, "" for the zero time.
func rfc3339(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
