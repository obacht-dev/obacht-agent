package manifest

// Checks every path that applies a VERIFIED manifest must run before it
// materialises: the signed instance.upsert and the template auto-update.
// Both use the same functions so the two paths cannot drift.

import (
	"errors"
	"fmt"
	"strings"

	"github.com/obacht-dev/obacht-agent/internal/spec"

	"gopkg.in/yaml.v3"
)

// ErrBinding is wrapped by CheckBinding errors: the verified manifest is
// not the template the caller asked for.
var ErrBinding = errors.New("manifest does not belong to this template")

// CheckBinding binds a verified manifest to the template id it is applied
// as: metadata.name must equal templateID exactly, and metadata.version
// must be set (it becomes the stored instance version). Without this a
// validly signed manifest of one template could be installed under the id
// of another (the registry signs every template with the same key).
func CheckBinding(manifestBytes []byte, templateID string) error {
	var probe struct {
		Metadata struct {
			Name    string `yaml:"name"`
			Version string `yaml:"version"`
		} `yaml:"metadata"`
	}
	if err := yaml.Unmarshal(manifestBytes, &probe); err != nil {
		return fmt.Errorf("%w: manifest does not parse", ErrBinding)
	}
	if templateID == "" || probe.Metadata.Name != templateID {
		return fmt.Errorf("%w: manifest is %q, not %q", ErrBinding, probe.Metadata.Name, templateID)
	}
	if strings.TrimSpace(probe.Metadata.Version) == "" {
		return fmt.Errorf("%w: manifest has no metadata.version", ErrBinding)
	}
	return nil
}

// RequirementError reports a manifest this agent cannot run: it needs a
// newer spec revision (Field "minSpecVersion") or a newer agent (Field
// "minAgentVersion"), or declares a requirement that does not parse.
type RequirementError struct {
	Field string // "minSpecVersion" | "minAgentVersion"
	Need  string // the manifest's value
	Have  string // what this agent has
}

func (e *RequirementError) Error() string {
	switch e.Field {
	case "minSpecVersion":
		if e.Have == "" {
			return fmt.Sprintf("manifest minSpecVersion %q is not a valid spec revision", e.Need)
		}
		return fmt.Sprintf("template needs spec %s, this agent supports up to %s: update the agent first", e.Need, e.Have)
	case "minAgentVersion":
		if e.Have == "" {
			return fmt.Sprintf("manifest minAgentVersion %q is not a valid version", e.Need)
		}
		return fmt.Sprintf("template needs agent %s or newer, this agent is %s: update the agent first", e.Need, e.Have)
	}
	return "manifest requirement not met"
}

// CheckRequirements enforces spec.minSpecVersion against
// spec.SupportedSpecVersion and spec.minAgentVersion against agentVersion,
// both numerically ("v2.10" > "v2.9", "0.10.0" > "0.9.0"). Empty fields
// pass. A requirement that does not parse fails closed. An agent version
// that is not a plain version ("dev", "mac-<sha>") skips the
// minAgentVersion check: such builds do not take part in the release line.
func CheckRequirements(manifestBytes []byte, agentVersion string) error {
	return checkRequirements(manifestBytes, agentVersion, spec.SupportedSpecVersion)
}

func checkRequirements(manifestBytes []byte, agentVersion, supportedSpec string) error {
	var probe struct {
		Spec struct {
			MinSpecVersion  string `yaml:"minSpecVersion"`
			MinAgentVersion string `yaml:"minAgentVersion"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(manifestBytes, &probe); err != nil {
		return fmt.Errorf("parse manifest: %w", err)
	}
	if need := strings.TrimSpace(probe.Spec.MinSpecVersion); need != "" {
		cmp, ok := CompareSpecVersions(need, supportedSpec)
		if !ok {
			return &RequirementError{Field: "minSpecVersion", Need: need}
		}
		if cmp > 0 {
			return &RequirementError{Field: "minSpecVersion", Need: need, Have: supportedSpec}
		}
	}
	if need := strings.TrimSpace(probe.Spec.MinAgentVersion); need != "" {
		nv, ok := parseCoreVersion(strings.TrimPrefix(need, "v"))
		if !ok {
			return &RequirementError{Field: "minAgentVersion", Need: need}
		}
		have := strings.TrimPrefix(strings.TrimSpace(agentVersion), "v")
		if hv, ok := parseCoreVersion(have); ok && compareCore(hv, nv) < 0 {
			return &RequirementError{Field: "minAgentVersion", Need: need, Have: have}
		}
	}
	return nil
}
