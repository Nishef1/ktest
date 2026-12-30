// Package autoconnect holds what the live connection paths share while they
// pick a transport: progress events for the UI, per-network stall penalties and
// a short-lived cache of firewall classifications. The dialing, verification
// and switching themselves live in the callers that own the transports.
package autoconnect

import "time"

// Stage identifies the current phase of a connection attempt.
type Stage string

const (
	StageClassifying     Stage = "classifying"
	StageTesting         Stage = "testing"
	StageVerifyingUpload Stage = "verifying_upload"
	StageStalled         Stage = "stalled"
	StageConnected       Stage = "connected"
)

// Event is a concise, user-friendly progress update.
type Event struct {
	Stage    Stage     `json:"stage"`
	Message  string    `json:"message"`
	RecipeID string    `json:"recipe_id,omitempty"`
	Label    string    `json:"label,omitempty"`
	Err      string    `json:"err,omitempty"`
	At       time.Time `json:"at"`
}
