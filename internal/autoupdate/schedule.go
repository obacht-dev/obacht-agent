package autoupdate

import (
	"crypto/sha256"
	"encoding/binary"
	"time"
)

const (
	day = 24 * time.Hour

	// stableBase is the fixed wait for ring stable before the spread.
	stableBase = 48 * time.Hour
	// stableSpread and securitySpread bound the per-device spread.
	stableSpread   = 48 * time.Hour
	securitySpread = 12 * time.Hour

	// catchUpMin/catchUpJitter: after start, a device whose last check is
	// older than a day (or missing) checks at start + 5 min + 0..55 min, so
	// a region coming back from a power cut does not hit GitHub at once.
	catchUpMin    = 5 * time.Minute
	catchUpJitter = 55 * time.Minute
)

// hashMod returns sha256(s) interpreted as a big-endian uint64 (first 8
// bytes) modulo m.
func hashMod(s string, m time.Duration) time.Duration {
	sum := sha256.Sum256([]byte(s))
	v := binary.BigEndian.Uint64(sum[:8])
	return time.Duration(v%uint64(m/time.Second)) * time.Second
}

// DailySlot is the device's check time of day, measured from 00:00 UTC:
// sha256(device_id) mod 24 h, in whole seconds.
func DailySlot(deviceID string) time.Duration {
	return hashMod(deviceID, day)
}

// NextSlot returns the first slot strictly after now.
func NextSlot(deviceID string, now time.Time) time.Time {
	now = now.UTC()
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	next := midnight.Add(DailySlot(deviceID))
	if !next.After(now) {
		next = next.Add(day)
	}
	return next
}

// Wait returns how long after first_seen_at a version may be installed:
// ring canary 0; ring stable 48 h + sha256(device_id + version) mod 48 h;
// a security release on ring stable only the spread mod 12 h.
func Wait(ring, deviceID, version string, security bool) time.Duration {
	if ring == RingCanary {
		return 0
	}
	if security {
		return hashMod(deviceID+version, securitySpread)
	}
	return stableBase + hashMod(deviceID+version, stableSpread)
}

// InstallAfter is first_seen_at + Wait, in whole seconds.
func InstallAfter(firstSeen time.Time, ring, deviceID, version string, security bool) time.Time {
	return firstSeen.UTC().Add(Wait(ring, deviceID, version, security)).Truncate(time.Second)
}
