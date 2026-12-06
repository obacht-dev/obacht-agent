package autoupdate

import "strings"

// The update_state.failed_version column holds every version that failed
// on this device as a comma-separated list, oldest first, capped at
// maxFailedVersions. A single value would let a later failure (for example a
// manual attempt at another version) silently unlock an earlier broken
// release that is still "latest". The status report shows only the most
// recent entry, so the C7 field stays a single version.
const maxFailedVersions = 10

func failedList(s string) []string {
	if s == "" {
		return nil
	}
	out := make([]string, 0, 4)
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func failedContains(s, v string) bool {
	if v == "" {
		return false
	}
	for _, f := range failedList(s) {
		if f == v {
			return true
		}
	}
	return false
}

func failedAdd(s, v string) string {
	if v == "" || strings.Contains(v, ",") {
		return s
	}
	l := failedList(s)
	keep := l[:0]
	for _, f := range l {
		if f != v {
			keep = append(keep, f)
		}
	}
	keep = append(keep, v)
	if len(keep) > maxFailedVersions {
		keep = keep[len(keep)-maxFailedVersions:]
	}
	return strings.Join(keep, ",")
}

func failedRemove(s, v string) string {
	l := failedList(s)
	keep := l[:0]
	for _, f := range l {
		if f != v {
			keep = append(keep, f)
		}
	}
	return strings.Join(keep, ",")
}

func failedLast(s string) string {
	l := failedList(s)
	if len(l) == 0 {
		return ""
	}
	return l[len(l)-1]
}
