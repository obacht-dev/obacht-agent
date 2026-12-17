// Package autoupdate is the device side of the agent auto-update (contract
// C4 to C7): the update policy, the daily check against the signed release
// index, the install decision, the update journal written by the
// self-update wrapper, and the status the agent reports. The template
// auto-update (part 2, contract T3/T4, templates*.go) rides on the same
// scheduler: it checks the template registry after the agent check and
// applies at most one signed, harmless template update per tick through the
// normal reconciler path, with a health gate and rollback.
//
// SECURITY: the device decides. Nothing in here takes a version, a source
// or a policy from the backend. The policy changes only through a
// user-signed mutation, local obachtctl (IPC, peer-cred gated) or the
// first-start default. The release source is a compiled-in URL, and every
// index must carry a valid release-key signature.
package autoupdate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/obacht-dev/obacht-agent/internal/audit"
	"github.com/obacht-dev/obacht-agent/internal/store"
)

// system_settings keys.
const (
	KeyAgentPolicy     = "update.agent"
	KeyTemplatesPolicy = "update.templates"
	KeyRing            = "update.ring"
)

// Policy values. PolicyExternal is reported (never stored) on platforms
// where something else updates the agent (macOS: the Mac app via Sparkle).
const (
	PolicyAuto     = "auto"
	PolicyManual   = "manual"
	PolicyUnset    = "unset"
	PolicyExternal = "external"
)

// Rollout rings.
const (
	RingStable = "stable"
	RingCanary = "canary"
)

// Capability is advertised in agent:register on linux only.
const Capability = "auto-update.agent.v1"

// deviceJWTMetaKey mirrors internal/bootstrap: an existing (enrolled)
// device holds its device JWT here.
const deviceJWTMetaKey = "device_jwt"

// freshInstallPolicy is the first-start default for a device that has not
// enrolled yet. A var so a build can flip it to "unset" with
// -ldflags "-X github.com/obacht-dev/obacht-agent/internal/autoupdate.freshInstallPolicy=unset"
// (rollout step 5 of the plan). Anything other than auto/manual/unset falls
// back to unset.
var freshInstallPolicy = PolicyAuto

// freshInstallTemplatesPolicy is the first-start default of update.templates
// on a device that has not enrolled yet (template auto-update, part 2).
// "unset" during the canary phase: the owner opts in. A later build flips it
// with -ldflags "-X github.com/obacht-dev/obacht-agent/internal/autoupdate.freshInstallTemplatesPolicy=auto".
// Anything other than auto/manual/unset falls back to unset. Existing
// devices always get unset, like update.agent.
var freshInstallTemplatesPolicy = PolicyUnset

// templatesResetMetaKey marks (in agent_meta) that the one-time v0.9.0
// reset of update.templates ran. See resetTemplatesPolicyOnce.
const templatesResetMetaKey = "update_templates_reset_v0_9_0"

// Policies is the stored policy triple.
type Policies struct {
	Agent     string
	Templates string
	Ring      string
}

// ReadPolicies reads the stored policies, falling back to unset/stable for
// missing or unknown values (EnsureDefaults normally wrote them on start).
func ReadPolicies(ctx context.Context, st *store.Store) Policies {
	p := Policies{Agent: PolicyUnset, Templates: PolicyUnset, Ring: RingStable}
	settings, err := st.AllSystemSettings(ctx)
	if err != nil {
		return p
	}
	if v := settings[KeyAgentPolicy]; validStoredPolicy(v) {
		p.Agent = v
	}
	if v := settings[KeyTemplatesPolicy]; validStoredPolicy(v) {
		p.Templates = v
	}
	if v := settings[KeyRing]; v == RingStable || v == RingCanary {
		p.Ring = v
	}
	return p
}

func validStoredPolicy(v string) bool {
	return v == PolicyAuto || v == PolicyManual || v == PolicyUnset
}

// EnsureDefaults writes the first-start defaults for keys that are absent
// (contract C4). It must run BEFORE bootstrap on every start: an existing
// device already holds a device_jwt and gets "unset" (the owner is asked
// first); a fresh install has no JWT yet on its first start and gets
// freshInstallPolicy ("auto") for update.agent and
// freshInstallTemplatesPolicy ("unset" for now) for update.templates. The
// ring defaults to "stable". Present keys are never touched, except by the
// one-time update.templates reset (resetTemplatesPolicyOnce) that runs
// first. Each default written is audited (actor "agent").
func EnsureDefaults(ctx context.Context, st *store.Store, w *audit.Writer) error {
	if err := resetTemplatesPolicyOnce(ctx, st, w); err != nil {
		return err
	}
	settings, err := st.AllSystemSettings(ctx)
	if err != nil {
		return fmt.Errorf("read system settings: %w", err)
	}
	enrolled := false
	if jwt, err := st.GetMeta(ctx, deviceJWTMetaKey); err == nil && jwt != "" {
		enrolled = true
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("read device_jwt: %w", err)
	}
	agentDefault, templatesDefault := PolicyUnset, PolicyUnset
	source := "existing_device"
	if !enrolled {
		agentDefault = freshInstallPolicy
		if !validStoredPolicy(agentDefault) {
			agentDefault = PolicyUnset
		}
		templatesDefault = freshInstallTemplatesPolicy
		if !validStoredPolicy(templatesDefault) {
			templatesDefault = PolicyUnset
		}
		source = "fresh_install"
	}
	defaults := []struct{ key, value string }{
		{KeyAgentPolicy, agentDefault},
		{KeyTemplatesPolicy, templatesDefault},
		{KeyRing, RingStable},
	}
	for _, d := range defaults {
		if _, ok := settings[d.key]; ok {
			continue
		}
		if err := st.SetSystemSetting(ctx, d.key, d.value); err != nil {
			return fmt.Errorf("write default %s: %w", d.key, err)
		}
		_ = w.Append(ctx, audit.Entry{
			Op:            "system.update_policy.default",
			Actor:         "agent",
			Target:        d.key,
			Result:        audit.ResultOK,
			ParamsSummary: d.key + "=" + d.value + " source=" + source,
			Params:        map[string]any{"key": d.key, "value": d.value, "source": source},
		})
	}
	return nil
}

// resetTemplatesPolicyOnce undoes a part-1 default exactly once. Agent
// v0.8.x wrote update.templates = auto on fresh installs although nothing
// acted on it; from v0.9.0 the value really installs template updates, so
// it must be an owner decision. On the first start of this version an
// "auto" goes back to "unset" (manual or unset stay as they are). The
// agent_meta marker makes it run once per device, so an "auto" the owner
// sets later is never touched again.
func resetTemplatesPolicyOnce(ctx context.Context, st *store.Store, w *audit.Writer) error {
	if _, err := st.GetMeta(ctx, templatesResetMetaKey); err == nil {
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("read %s: %w", templatesResetMetaKey, err)
	}
	settings, err := st.AllSystemSettings(ctx)
	if err != nil {
		return fmt.Errorf("read system settings: %w", err)
	}
	if settings[KeyTemplatesPolicy] == PolicyAuto {
		if err := st.SetSystemSetting(ctx, KeyTemplatesPolicy, PolicyUnset); err != nil {
			return fmt.Errorf("reset %s: %w", KeyTemplatesPolicy, err)
		}
		_ = w.Append(ctx, audit.Entry{
			Op:            "system.update_policy.reset",
			Actor:         "agent",
			Target:        KeyTemplatesPolicy,
			Result:        audit.ResultOK,
			ParamsSummary: KeyTemplatesPolicy + "=" + PolicyUnset + " was=" + PolicyAuto + " source=v0.9.0_reset",
			Params:        map[string]any{"key": KeyTemplatesPolicy, "value": PolicyUnset, "was": PolicyAuto, "source": "v0.9.0_reset"},
		})
	}
	if err := st.SetMeta(ctx, templatesResetMetaKey, "1"); err != nil {
		return fmt.Errorf("write %s: %w", templatesResetMetaKey, err)
	}
	return nil
}

// PolicyChange is a validated policy update. Empty fields are left as they
// are.
type PolicyChange struct {
	Agent     string
	Templates string
	Ring      string
}

// Summary renders the change as "key=value" pairs in a fixed order (audit).
func (c PolicyChange) Summary() string {
	var parts []string
	if c.Agent != "" {
		parts = append(parts, "agent="+c.Agent)
	}
	if c.Templates != "" {
		parts = append(parts, "templates="+c.Templates)
	}
	if c.Ring != "" {
		parts = append(parts, "ring="+c.Ring)
	}
	return strings.Join(parts, " ")
}

// ParseSignedPolicyParams validates the params of the signed mutation
// device.set_update_policy (contract C5): {"agent": "auto"|"manual",
// "templates": "auto"|"manual"}, each optional, at least one present,
// unknown fields rejected, "unset" rejected. The ring is not settable here.
func ParseSignedPolicyParams(raw json.RawMessage) (PolicyChange, error) {
	return parsePolicyParams(raw, false)
}

// ParseLocalPolicyParams validates the body of the local IPC endpoint
// (obachtctl, contract C6): like the signed params plus an optional
// "ring": "stable"|"canary".
func ParseLocalPolicyParams(raw json.RawMessage) (PolicyChange, error) {
	return parsePolicyParams(raw, true)
}

func parsePolicyParams(raw json.RawMessage, allowRing bool) (PolicyChange, error) {
	var c PolicyChange
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return c, errors.New("update policy params must be a JSON object")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return c, errors.New("update policy params must be a JSON object")
	}
	if len(fields) == 0 {
		return c, errors.New("update policy params: at least one of agent, templates is required")
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		var v string
		if err := json.Unmarshal(fields[k], &v); err != nil {
			return c, fmt.Errorf("update policy params: %q must be a string", k)
		}
		switch k {
		case "agent", "templates":
			if v != PolicyAuto && v != PolicyManual {
				return c, fmt.Errorf("update policy params: %s must be 'auto' or 'manual'", k)
			}
			if k == "agent" {
				c.Agent = v
			} else {
				c.Templates = v
			}
		case "ring":
			if !allowRing {
				return c, errors.New("update policy params: unknown field \"ring\"")
			}
			if v != RingStable && v != RingCanary {
				return c, errors.New("update policy params: ring must be 'stable' or 'canary'")
			}
			c.Ring = v
		default:
			return c, fmt.Errorf("update policy params: unknown field %q", k)
		}
	}
	return c, nil
}

// ApplyPolicy writes a validated change to system_settings.
func ApplyPolicy(ctx context.Context, st *store.Store, c PolicyChange) error {
	if c.Agent == "" && c.Templates == "" && c.Ring == "" {
		return errors.New("empty update policy change")
	}
	if c.Agent != "" {
		if err := st.SetSystemSetting(ctx, KeyAgentPolicy, c.Agent); err != nil {
			return err
		}
	}
	if c.Templates != "" {
		if err := st.SetSystemSetting(ctx, KeyTemplatesPolicy, c.Templates); err != nil {
			return err
		}
	}
	if c.Ring != "" {
		if err := st.SetSystemSetting(ctx, KeyRing, c.Ring); err != nil {
			return err
		}
	}
	return nil
}
