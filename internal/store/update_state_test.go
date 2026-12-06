package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestUpdateStateRoundTrip(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	empty, err := st.GetUpdateState(ctx, "agent")
	if err != nil {
		t.Fatal(err)
	}
	if empty.Component != "agent" || !empty.FirstSeenAt.IsZero() || empty.AvailableVersion != "" {
		t.Fatalf("missing row = %+v", empty)
	}

	ts := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	in := UpdateState{
		Component: "agent", AvailableVersion: "0.8.1", AvailableMetaJSON: `{"mode":"auto"}`,
		FirstSeenAt: ts, InstallAfter: ts.Add(50 * time.Hour), BlockedReason: "waiting",
		FailedVersion: "0.8.0", LastCheckAt: ts, LastCheckError: "no_index",
		LastAttemptAt: ts.Add(time.Hour), AttemptingVersion: "0.8.1", LastResultJSON: `{"id":"x"}`,
	}
	if err := st.PutUpdateState(ctx, in); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetUpdateState(ctx, "agent")
	if err != nil {
		t.Fatal(err)
	}
	if *got != in {
		t.Fatalf("round trip:\n got %+v\nwant %+v", *got, in)
	}

	// Upsert clears times back to NULL.
	in.InstallAfter, in.LastAttemptAt, in.AttemptingVersion = time.Time{}, time.Time{}, ""
	if err := st.PutUpdateState(ctx, in); err != nil {
		t.Fatal(err)
	}
	got, _ = st.GetUpdateState(ctx, "agent")
	if *got != in {
		t.Fatalf("after clear:\n got %+v\nwant %+v", *got, in)
	}
	if err := st.PutUpdateState(ctx, UpdateState{}); err == nil {
		t.Error("empty component accepted")
	}
}
