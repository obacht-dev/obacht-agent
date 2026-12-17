package autoupdate

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/obacht-dev/obacht-agent/internal/manifest"
	"github.com/obacht-dev/obacht-agent/internal/readiness"
	"github.com/obacht-dev/obacht-agent/internal/store"

	"gopkg.in/yaml.v3"
)

// Template blocked reasons (contract T3/T6). policy, min_from, waiting,
// failed_before, backoff and busy are the agent's constants (decide.go).
const (
	BlockedInstanceOff    = "instance_off"
	BlockedRuntime        = "runtime"
	BlockedRuntimeChanged = "runtime_changed"
	BlockedPower          = "power"
	BlockedMajor          = "major"
	BlockedManual         = "manual"
	BlockedVersion        = "version"
	BlockedNeedsAgent     = "needs_agent"
	BlockedNeedsInput     = "needs_input"
	BlockedNotHealthy     = "not_healthy"
	BlockedAgentFirst     = "agent_first"
	BlockedDisk           = "disk"
)

const (
	// defaultHealthBudget / maxHealthBudget: the health gate's budget when
	// the manifest sets no readiness timeout, and its cap.
	defaultHealthBudget = 300 * time.Second
	maxHealthBudget     = 1800 * time.Second
)

// classified is the manifest-side verdict on one (instance, verified
// manifest) pair: everything that only changes with a new manifest or a
// user change of the instance.
type classified struct {
	Version string
	Update  *manifest.Update // nil = mode auto, no minFrom
	// Reason is the first static blocker ("" = none). It is one of
	// runtime_changed, power, major, manual, min_from, version,
	// needs_agent, needs_input.
	Reason string
	// ConfigJSON is the materialised config for the store ("" when
	// Reason is set). Runtime is the materialised runtime.
	ConfigJSON string
	Runtime    store.Runtime
	// MinDiskMb and Budget come from the materialised config.
	MinDiskMb int64
	Budget    time.Duration
}

// classify runs every manifest-side install condition for a VERIFIED and
// bound manifest against the installed instance. It never fails: anything
// that does not fit becomes a blocked reason.
func classify(inst store.Instance, mb []byte, agentVersion string) classified {
	c := classified{Version: manifest.ExtractVersion(mb), Budget: defaultHealthBudget}
	upd, uerr := manifest.ExtractUpdate(mb)
	if uerr == nil {
		c.Update = upd
	}
	rt := manifest.RuntimeType(mb)
	if rt == "" {
		rt = string(store.RuntimeContainer)
	}
	if store.Runtime(rt) != inst.Runtime {
		c.Reason = BlockedRuntimeChanged
		return c
	}
	if manifest.ExtractMinSudoLevel(mb) == "power" {
		c.Reason = BlockedPower
		return c
	}
	if uerr != nil {
		// A spec.update block that does not validate: the user decides.
		c.Reason = BlockedManual
		return c
	}
	if ok, why := manifest.AutoUpdateAllowed(inst.Version, c.Version, upd); !ok {
		c.Reason = mapAllowedReason(why)
		return c
	}
	if err := manifest.CheckRequirements(mb, agentVersion); err != nil {
		c.Reason = BlockedNeedsAgent
		return c
	}
	stored := storedInput(inst.ConfigJSON)
	if !inputStillFits(mb, stored) {
		c.Reason = BlockedNeedsInput
		return c
	}
	built, err := manifest.BuildInstanceConfig(mb, stored, inst.ID, inst.TemplateID, "")
	if err != nil {
		c.Reason = BlockedNeedsInput
		return c
	}
	if store.Runtime(built.Runtime) != inst.Runtime {
		c.Reason = BlockedRuntimeChanged
		return c
	}
	b, err := json.Marshal(built.Config)
	if err != nil {
		c.Reason = BlockedNeedsInput
		return c
	}
	c.ConfigJSON = string(b)
	c.Runtime = store.Runtime(built.Runtime)
	c.Version = built.Version
	c.MinDiskMb, c.Budget = configHints(b)
	return c
}

// mapAllowedReason maps AutoUpdateAllowed's reasons to blocked reasons.
func mapAllowedReason(why string) string {
	switch why {
	case manifest.UpdateBlockedMajor:
		return BlockedMajor
	case manifest.UpdateBlockedManual:
		return BlockedManual
	case manifest.UpdateBlockedMinFrom:
		return BlockedMinFrom
	default: // not_newer, bad_version
		return BlockedVersion
	}
}

// storedInput returns a deep-enough copy of the `__input` the instance was
// last installed with (device-local plaintext, never sent anywhere). The
// copy matters: materialising adds the new schema's defaults to it.
func storedInput(configJSON string) map[string]any {
	out := map[string]any{}
	if configJSON == "" {
		return out
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(configJSON), &cfg); err != nil {
		return out
	}
	in, _ := cfg["__input"].(map[string]any)
	for k, v := range in {
		out[k] = v
	}
	return out
}

// inputStillFits reports whether the stored user input carries the new
// version without asking the user: every required field without a default
// has a value, and every immutable field already has a stored value (so it
// stays exactly what the user installed with; a new immutable field would
// otherwise be fixed by a default nobody chose).
func inputStillFits(mb []byte, stored map[string]any) bool {
	var probe struct {
		Spec struct {
			ConfigSchema []map[string]any `yaml:"configSchema"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(mb, &probe); err != nil {
		return false
	}
	for _, f := range probe.Spec.ConfigSchema {
		key, _ := f["key"].(string)
		if key == "" {
			continue
		}
		v, present := stored[key]
		if b, _ := f["immutable"].(bool); b && !present {
			return false
		}
		if b, _ := f["required"].(bool); b {
			if _, hasDefault := f["default"]; hasDefault {
				continue
			}
			if !present || v == nil {
				return false
			}
			if s, isStr := v.(string); isStr && strings.TrimSpace(s) == "" {
				return false
			}
		}
	}
	return true
}

// configHints reads the template's disk requirement and the health budget
// (the largest services[].readiness.timeoutSeconds, default 300 s, capped
// at 1800 s) from a materialised container or compose config.
func configHints(cfg []byte) (minDiskMb int64, budget time.Duration) {
	budget = defaultHealthBudget
	var probe struct {
		MinDiskMb int64 `json:"min_disk_mb"`
		Services  []struct {
			Readiness *readiness.Config `json:"readiness"`
		} `json:"services"`
	}
	if err := json.Unmarshal(cfg, &probe); err != nil {
		return 0, budget
	}
	longest := 0
	for _, s := range probe.Services {
		if s.Readiness != nil && s.Readiness.TimeoutSeconds > longest {
			longest = s.Readiness.TimeoutSeconds
		}
	}
	if longest > 0 {
		budget = time.Duration(longest) * time.Second
	}
	if budget > maxHealthBudget {
		budget = maxHealthBudget
	}
	return probe.MinDiskMb, budget
}

// tplDecision is everything the template install gate looks at.
type tplDecision struct {
	Policy     string // update.templates
	AutoUpdate string // instance override: inherit | off
	Runtime    store.Runtime
	Static     string // classified.Reason

	Desired  store.DesiredState
	Observed string
	Ready    string

	Now          time.Time
	InstallAfter time.Time

	Version        string // the candidate
	FailedVersions string
	LastAttemptAt  time.Time
	// LastAttemptTo is the version the last attempt was for. The back-off
	// only holds for that same version: a newer release (for example the
	// fix for a failed one) is tried right away, as in part 1.
	LastAttemptTo string

	Busy       bool // reconciler has real work
	AgentFirst bool // an agent self-update is installable or in flight
	DiskOK     bool
}

// decideTemplate returns whether to install now and, when not, the first
// blocked reason in contract order.
func decideTemplate(d tplDecision) (bool, string) {
	switch {
	case d.Policy != PolicyAuto:
		return false, BlockedPolicy
	case d.AutoUpdate == store.InstanceAutoUpdateOff:
		return false, BlockedInstanceOff
	case d.Runtime != store.RuntimeContainer && d.Runtime != store.RuntimeCompose:
		return false, BlockedRuntime
	case d.Static != "":
		return false, d.Static
	case d.Desired != store.DesiredInstalled || d.Observed != "installed" ||
		d.Ready == readiness.StateUnhealthy || d.Ready == readiness.StateStarting:
		return false, BlockedNotHealthy
	case d.InstallAfter.IsZero() || d.Now.Before(d.InstallAfter):
		return false, BlockedWaiting
	case failedContains(d.FailedVersions, d.Version):
		return false, BlockedFailedBefore
	case !d.LastAttemptAt.IsZero() && d.LastAttemptTo == d.Version && d.Now.Sub(d.LastAttemptAt) < attemptBackoff:
		return false, BlockedBackoff
	case d.Busy:
		return false, BlockedBusy
	case d.AgentFirst:
		return false, BlockedAgentFirst
	case !d.DiskOK:
		return false, BlockedDisk
	}
	return true, ""
}

// templateMeta is instance_update.available_meta_json: the candidate's
// signed spec.update hints (mode, min_from, security, notes, as part 1's
// availableMeta) plus the static verdict and its disk requirement, so the
// per-minute tick can decide without re-fetching. Notes are capped.
type templateMeta struct {
	Mode         string `json:"mode"`
	MinFrom      string `json:"min_from"`
	Security     bool   `json:"security"`
	Notes        string `json:"notes"`
	StaticReason string `json:"static_reason,omitempty"`
	MinDiskMb    int64  `json:"min_disk_mb,omitempty"`
}

func metaFor(c classified) templateMeta {
	m := templateMeta{Mode: c.Update.EffectiveMode(), StaticReason: c.Reason, MinDiskMb: c.MinDiskMb}
	if c.Update != nil {
		m.MinFrom = c.Update.MinFrom
		m.Security = c.Update.Security
		m.Notes = truncateRunes(c.Update.Notes, manifest.UpdateNotesMaxLen)
	}
	return m
}

func parseTemplateMeta(s string) templateMeta {
	var m templateMeta
	_ = json.Unmarshal([]byte(s), &m)
	return m
}

// lastAttemptVersion is the version the most recent attempt on this instance
// was for: the one in flight, else the target of the last result.
func lastAttemptVersion(u *store.InstanceUpdate) string {
	if u.AttemptingVersion != "" {
		return u.AttemptingVersion
	}
	if r := ParseTemplateResult(u.LastResultJSON); r != nil {
		return r.To
	}
	return ""
}
