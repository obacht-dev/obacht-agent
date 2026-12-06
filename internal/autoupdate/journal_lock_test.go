package autoupdate

import "testing"

func TestJournalLocksVersion(t *testing.T) {
	cases := []struct {
		outcome, code string
		want          bool
	}{
		{OutcomeInstalled, "", false},
		{OutcomeUpToDate, "", false},
		{OutcomeRolledBack, "health_failed", true},
		{OutcomeRollbackFailed, "rollback_failed", true},
		{OutcomeFailed, "signature_rejected", true},
		{OutcomeFailed, "hash_mismatch", true},
		{OutcomeFailed, "install_failed", true},
		{OutcomeFailed, "health_failed", true},
		{OutcomeFailed, "download_failed", false},
		{OutcomeFailed, "index_missing", false},
		{OutcomeFailed, "busy", false},
		{OutcomeFailed, "not_newer", false},
		{OutcomeFailed, "invalid_version", false},
	}
	for _, c := range cases {
		j := JournalEntry{Outcome: c.outcome, ErrorCode: c.code, To: "0.8.1"}
		if got := j.locksVersion(); got != c.want {
			t.Errorf("%s/%s: locksVersion=%v, want %v", c.outcome, c.code, got, c.want)
		}
	}
}
