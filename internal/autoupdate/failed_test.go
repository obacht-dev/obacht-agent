package autoupdate

import (
	"fmt"
	"testing"
)

func TestFailedVersionsList(t *testing.T) {
	s := failedAdd("", "0.7.92")
	s = failedAdd(s, "0.7.95") // a later failure must not unlock 0.7.92
	if !failedContains(s, "0.7.92") || !failedContains(s, "0.7.95") {
		t.Fatalf("both versions must stay locked: %q", s)
	}
	if failedLast(s) != "0.7.95" {
		t.Fatalf("last = %q", failedLast(s))
	}
	s = failedAdd(s, "0.7.92") // re-add moves to the end, no duplicate
	if s != "0.7.95,0.7.92" {
		t.Fatalf("re-add: %q", s)
	}
	s = failedRemove(s, "0.7.92")
	if s != "0.7.95" || failedContains(s, "0.7.92") {
		t.Fatalf("remove: %q", s)
	}
	if failedContains("", "") || failedContains("0.7.95", "") {
		t.Fatal("empty version must never match")
	}
	// legacy single value from an earlier build parses as a one-item list
	if !failedContains("0.7.92", "0.7.92") {
		t.Fatal("single value")
	}
	var big string
	for i := 0; i < 15; i++ {
		big = failedAdd(big, fmt.Sprintf("1.0.%d", i))
	}
	if l := failedList(big); len(l) != maxFailedVersions || l[0] != "1.0.5" {
		t.Fatalf("cap: %v", l)
	}
}

func TestDecideKeepsEarlierFailureLocked(t *testing.T) {
	st := failedAdd(failedAdd("", "0.7.92"), "0.7.95")
	if !failedContains(st, "0.7.92") {
		t.Fatal("0.7.92 must remain locked after 0.7.95 failed")
	}
}
