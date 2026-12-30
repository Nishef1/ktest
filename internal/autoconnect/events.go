package autoconnect

import "time"

type Stage string

const (
	StageClassifying     Stage = "classifying"
	StageTesting         Stage = "testing"
	StageVerifyingUpload Stage = "verifying_upload"
	StageStalled         Stage = "stalled"
	StageConnected       Stage = "connected"
)

type Event struct {
	Stage    Stage     `json:"stage"`
	Message  string    `json:"message"`
	RecipeID string    `json:"recipe_id,omitempty"`
	Label    string    `json:"label,omitempty"`
	Err      string    `json:"err,omitempty"`
	At       time.Time `json:"at"`
}
