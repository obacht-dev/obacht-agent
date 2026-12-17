package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func seedInstance(t *testing.T, st *Store, id string) {
	t.Helper()
	if err := st.UpsertInstance(context.Background(), Instance{
		ID: id, TemplateID: "vaultwarden", Runtime: RuntimeContainer, Version: "1.2.3",
		DesiredState: DesiredInstalled, ConfigJSON: `{"image":"x"}`,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestInstanceUpdateRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	seedInstance(t, st, "vw-1")

	empty, err := st.GetInstanceUpdate(ctx, "vw-1")
	if err != nil {
		t.Fatal(err)
	}
	if empty.InstanceID != "vw-1" || empty.AutoUpdate != InstanceAutoUpdateInherit || empty.AvailableVersion != "" || !empty.FirstSeenAt.IsZero() {
		t.Fatalf("missing row = %+v", empty)
	}

	ts := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	in := InstanceUpdate{
		InstanceID: "vw-1", AutoUpdate: InstanceAutoUpdateOff,
		AvailableVersion: "1.2.4", AvailableMetaJSON: `{"mode":"auto","security":true}`,
		FirstSeenAt: ts, InstallAfter: ts.Add(50 * time.Hour), BlockedReason: "waiting",
		FailedVersions: "1.2.0,1.2.1", LastAttemptAt: ts.Add(time.Hour), AttemptingVersion: "1.2.4",
		LastResultJSON: `{"outcome":"installed"}`, PrevVersion: "1.2.3", PrevConfigJSON: `{"image":"x"}`,
	}
	if err := st.PutInstanceUpdate(ctx, in); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetInstanceUpdate(ctx, "vw-1")
	if err != nil {
		t.Fatal(err)
	}
	if *got != in {
		t.Fatalf("round trip:\n got %+v\nwant %+v", *got, in)
	}

	// Full upsert replaces every column; zero times go back to NULL.
	in2 := InstanceUpdate{InstanceID: "vw-1", BlockedReason: "policy"}
	if err := st.PutInstanceUpdate(ctx, in2); err != nil {
		t.Fatal(err)
	}
	got, _ = st.GetInstanceUpdate(ctx, "vw-1")
	if got.AutoUpdate != InstanceAutoUpdateInherit || got.BlockedReason != "policy" ||
		!got.FirstSeenAt.IsZero() || got.PrevConfigJSON != "" || got.FailedVersions != "" {
		t.Fatalf("overwrite = %+v", got)
	}

	list, err := st.ListInstanceUpdates(ctx)
	if err != nil || len(list) != 1 || list[0].InstanceID != "vw-1" {
		t.Fatalf("list = %+v, %v", list, err)
	}

	if err := st.DeleteInstanceUpdate(ctx, "vw-1"); err != nil {
		t.Fatal(err)
	}
	if list, _ := st.ListInstanceUpdates(ctx); len(list) != 0 {
		t.Fatalf("row survived delete: %+v", list)
	}
	if err := st.DeleteInstanceUpdate(ctx, "vw-1"); err != nil {
		t.Fatalf("deleting a missing row must be a no-op: %v", err)
	}
}

func TestInstanceUpdateValidation(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	seedInstance(t, st, "vw-1")

	if err := st.PutInstanceUpdate(ctx, InstanceUpdate{InstanceID: "vw-1", AutoUpdate: "auto"}); err == nil {
		t.Fatal("unknown auto_update value accepted")
	}
	if err := st.PutInstanceUpdate(ctx, InstanceUpdate{}); err == nil {
		t.Fatal("empty instance id accepted")
	}
	// The foreign key keeps rows for unknown instances out.
	if err := st.PutInstanceUpdate(ctx, InstanceUpdate{InstanceID: "ghost"}); err == nil {
		t.Fatal("row for a missing instance accepted")
	}
	if err := st.SetInstanceAutoUpdate(ctx, "ghost", InstanceAutoUpdateOff); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetInstanceAutoUpdate on missing instance = %v, want ErrNotFound", err)
	}
	if err := st.SetInstanceAutoUpdate(ctx, "vw-1", "maybe"); err == nil {
		t.Fatal("SetInstanceAutoUpdate accepted an unknown value")
	}
}

// SetInstanceAutoUpdate touches only the override column.
func TestSetInstanceAutoUpdateKeepsRest(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	seedInstance(t, st, "vw-1")

	if err := st.SetInstanceAutoUpdate(ctx, "vw-1", InstanceAutoUpdateOff); err != nil {
		t.Fatal(err)
	}
	got, _ := st.GetInstanceUpdate(ctx, "vw-1")
	if got.AutoUpdate != InstanceAutoUpdateOff {
		t.Fatalf("override not stored: %+v", got)
	}
	if err := st.PutInstanceUpdate(ctx, InstanceUpdate{InstanceID: "vw-1", AutoUpdate: InstanceAutoUpdateOff,
		AvailableVersion: "1.2.4", FailedVersions: "1.2.0"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetInstanceAutoUpdate(ctx, "vw-1", InstanceAutoUpdateInherit); err != nil {
		t.Fatal(err)
	}
	got, _ = st.GetInstanceUpdate(ctx, "vw-1")
	if got.AutoUpdate != InstanceAutoUpdateInherit || got.AvailableVersion != "1.2.4" || got.FailedVersions != "1.2.0" {
		t.Fatalf("override write clobbered the row: %+v", got)
	}
}

// Deleting the instance deletes its update row, both through DeleteInstance
// and through the foreign key alone (an older binary's plain DELETE).
func TestInstanceUpdateGoesWithInstance(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	seedInstance(t, st, "vw-1")
	seedInstance(t, st, "vw-2")
	for _, id := range []string{"vw-1", "vw-2"} {
		if err := st.PutInstanceUpdate(ctx, InstanceUpdate{InstanceID: id, AvailableVersion: "1.2.4"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.DeleteInstance(ctx, "vw-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().ExecContext(ctx, `DELETE FROM instances WHERE id = ?`, "vw-2"); err != nil {
		t.Fatal(err)
	}
	if list, _ := st.ListInstanceUpdates(ctx); len(list) != 0 {
		t.Fatalf("update rows survived their instances: %+v", list)
	}
	// Re-upserting an existing instance (ON CONFLICT DO UPDATE) must not
	// cascade-delete its update row.
	seedInstance(t, st, "vw-3")
	if err := st.PutInstanceUpdate(ctx, InstanceUpdate{InstanceID: "vw-3", FailedVersions: "1.2.0"}); err != nil {
		t.Fatal(err)
	}
	seedInstance(t, st, "vw-3")
	if got, _ := st.GetInstanceUpdate(ctx, "vw-3"); got.FailedVersions != "1.2.0" {
		t.Fatalf("instance upsert dropped the update row: %+v", got)
	}
}
