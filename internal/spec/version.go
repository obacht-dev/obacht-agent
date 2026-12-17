// Package spec records the manifest spec revision the agent supports.
// The api/registry must not push manifests with a higher minSpecVersion
// than this.
package spec

const (
	// SupportedSpecVersion mirrors obacht-template-spec/SupportedSpecVersion.
	// Bump when adding new spec features the agent can honour.
	//
	// v2.2: introduces `immutable: true` on configSchema/secretsSchema
	// fields. The agent itself does not interpret this flag — enforcement
	// lives in the api (rejects mutating install plans with 409) and the
	// webapp (greys out the input). The agent stays version-agnostic, so
	// bumping this constant is purely a telemetry bump for now.
	//
	// v2.4: adds the macOS platform — the `mac` device, `darwin/arm64`, and the
	// `system` runtime's host-service flavor (launchd-managed host binary, e.g.
	// Ollama). Materialised + reconciled only on darwin; inert on Pis.
	//
	// v2.10: spec.update, the signed update classification. Since v0.9.0
	// this constant is ENFORCED: manifest.CheckRequirements rejects a
	// manifest whose minSpecVersion is higher (compared numerically, so
	// v2.10 > v2.9). The agent already handles every revision up to v2.10
	// (v2.5-v2.9 shipped while this constant still said v2.4, back when it
	// was telemetry only).
	SupportedSpecVersion = "v2.10"
)
