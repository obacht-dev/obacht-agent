package autoupdate

// Template auto-update status and the per-instance override (contract T5,
// T6). Everything here reads or writes the device-local instance_update
// rows; nothing comes from or goes to the backend except the status object,
// which holds fixed vocabularies, versions, timestamps and the signed
// manifest notes only.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/obacht-dev/obacht-agent/internal/manifest"
	"github.com/obacht-dev/obacht-agent/internal/store"
)

// TemplatesCapability is advertised in agent:register when the template
// auto-update runs (linux only in this release).
const TemplatesCapability = "auto-update.templates.v1"

// maxInstanceIDLen bounds an instance id in policy params (ids are uuids or
// short slugs; the store lookup is the real check).
const maxInstanceIDLen = 128

// InstancePolicyChange is a validated instance.set_update_policy.
type InstancePolicyChange struct {
	InstanceID string
	AutoUpdate string // inherit | off
}

// ParseSignedInstancePolicyParams validates the params of the signed
// mutation instance.set_update_policy (contract T5):
// {"instance_id": "...", "auto_update": "inherit"|"off"}, both required,
// unknown fields rejected. Whether the instance exists is checked when the
// change is applied.
func ParseSignedInstancePolicyParams(raw json.RawMessage) (InstancePolicyChange, error) {
	var c InstancePolicyChange
	fields, err := strictStringObject(raw, "instance update policy params", []string{"instance_id", "auto_update"})
	if err != nil {
		return c, err
	}
	id, ok := fields["instance_id"]
	if !ok || id == "" {
		return c, errors.New("instance update policy params: instance_id is required")
	}
	if len(id) > maxInstanceIDLen {
		return c, errors.New("instance update policy params: instance_id too long")
	}
	v, ok := fields["auto_update"]
	if !ok {
		return c, errors.New("instance update policy params: auto_update is required")
	}
	if !store.ValidInstanceAutoUpdate(v) {
		return c, errors.New("instance update policy params: auto_update must be 'inherit' or 'off'")
	}
	return InstancePolicyChange{InstanceID: id, AutoUpdate: v}, nil
}

// ParseLocalInstancePolicyParams validates the body of the local IPC
// endpoint (obachtctl instance update-policy; the instance id is in the
// path): {"auto_update": "inherit"|"off"}, unknown fields rejected.
func ParseLocalInstancePolicyParams(raw json.RawMessage) (string, error) {
	fields, err := strictStringObject(raw, "instance update policy", []string{"auto_update"})
	if err != nil {
		return "", err
	}
	v, ok := fields["auto_update"]
	if !ok {
		return "", errors.New("instance update policy: auto_update is required")
	}
	if !store.ValidInstanceAutoUpdate(v) {
		return "", errors.New("instance update policy: auto_update must be 'inherit' or 'off'")
	}
	return v, nil
}

// strictStringObject decodes a JSON object whose values must all be strings
// and whose keys must all be in allowed.
func strictStringObject(raw json.RawMessage, what string, allowed []string) (map[string]string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return nil, fmt.Errorf("%s must be a JSON object", what)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, fmt.Errorf("%s must be a JSON object", what)
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string]string, len(fields))
	for _, k := range keys {
		known := false
		for _, a := range allowed {
			if k == a {
				known = true
				break
			}
		}
		if !known {
			return nil, fmt.Errorf("%s: unknown field %q", what, k)
		}
		var v string
		if err := json.Unmarshal(fields[k], &v); err != nil {
			return nil, fmt.Errorf("%s: %q must be a string", what, k)
		}
		out[k] = v
	}
	return out, nil
}

// SetInstanceAutoUpdate stores the per-instance override (contract T5) and
// re-evaluates (PolicyChanged: blocked reasons follow at once, immediate
// observed-state push). The instance must exist: store.ErrNotFound
// otherwise. It takes the row lock the template update uses, so a
// concurrent check or attempt can never write the old value back.
func (m *Manager) SetInstanceAutoUpdate(ctx context.Context, instanceID, value string) error {
	if !store.ValidInstanceAutoUpdate(value) {
		return errors.New("auto_update must be 'inherit' or 'off'")
	}
	if err := m.setInstanceAutoUpdateLocked(ctx, instanceID, value); err != nil {
		return err
	}
	m.PolicyChanged()
	return nil
}

func (m *Manager) setInstanceAutoUpdateLocked(ctx context.Context, instanceID, value string) error {
	if m.tpl != nil {
		m.tpl.rowMu.Lock()
		defer m.tpl.rowMu.Unlock()
	}
	return m.st.SetInstanceAutoUpdate(ctx, instanceID, value)
}

// InstanceUpdates returns the T6 `update` object per instance id for the
// given instances, leaving out instances with nothing to say. It reads only
// stored state (no "now" field), so two calls without a change in between
// give the same result. nil on a store error.
func (m *Manager) InstanceUpdates(ctx context.Context, insts []store.Instance) map[string]*InstanceUpdateStatus {
	rows, err := m.st.ListInstanceUpdates(ctx)
	if err != nil {
		m.log.Debug("auto-update: list instance_update", "err", err)
		return nil
	}
	if len(rows) == 0 {
		return nil
	}
	byID := make(map[string]store.InstanceUpdate, len(rows))
	for _, u := range rows {
		byID[u.InstanceID] = u
	}
	out := map[string]*InstanceUpdateStatus{}
	for _, inst := range insts {
		u, ok := byID[inst.ID]
		if !ok {
			continue
		}
		if s := instanceUpdateStatus(u, inst.Version); s != nil {
			out[inst.ID] = s
		}
	}
	return out
}

// instanceUpdateStatus builds the T6 object from one row; nil when there is
// nothing to say. An available version the instance already reached (a
// user update since the last check) is not reported.
func instanceUpdateStatus(u store.InstanceUpdate, installed string) *InstanceUpdateStatus {
	s := InstanceUpdateStatus{AutoUpdate: u.AutoUpdate}
	if !store.ValidInstanceAutoUpdate(s.AutoUpdate) {
		s.AutoUpdate = store.InstanceAutoUpdateInherit
	}
	if u.AvailableVersion != "" && newer(u.AvailableVersion, installed) {
		meta := parseTemplateMeta(u.AvailableMetaJSON)
		s.AvailableVersion = u.AvailableVersion
		s.AvailableSince = rfc3339(u.FirstSeenAt)
		s.InstallAfter = rfc3339(u.InstallAfter)
		s.Mode = meta.Mode
		s.Security = meta.Security
		s.Notes = truncateRunes(meta.Notes, manifest.UpdateNotesMaxLen)
		s.BlockedReason = u.BlockedReason
	}
	s.FailedVersion = failedLast(u.FailedVersions)
	if r := ParseTemplateResult(u.LastResultJSON); r != nil {
		s.LastResult = &LastResult{
			ID: r.ID, Trigger: r.Trigger, From: r.From, To: r.To,
			Outcome: r.Outcome, ErrorCode: r.ErrorCode, FinishedAt: r.FinishedAt,
		}
	}
	if s.AutoUpdate == store.InstanceAutoUpdateInherit && s.AvailableVersion == "" && s.LastResult == nil {
		return nil
	}
	return &s
}
