package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Action represents a configurable output plugin (e.g., Cloudflare DNS, Discord).
type Action struct {
	ID         int64            `json:"id"`
	Type       string           `json:"type"`
	Name       string           `json:"name"`
	Enabled    bool             `json:"enabled"`
	ConfigJSON json.RawMessage  `json:"config"`
	CreatedAt  time.Time        `json:"created_at"`
	UpdatedAt  time.Time        `json:"updated_at"`
}

// Trigger event types an action link can subscribe to.
const (
	// EventIPChanged fires when the WAN interface's public IP changes.
	EventIPChanged = "ip_changed"
	// EventIPUnchangedDaily fires once a day with the "no change" summary.
	EventIPUnchangedDaily = "ip_unchanged_daily"
	// EventIPCheckSuccess fires after every successful IP check, whether or
	// not the public IP changed.
	EventIPCheckSuccess = "ip_check_success"
)

// AllEventTypes returns the valid trigger values in UI order.
func AllEventTypes() []string {
	return []string{EventIPChanged, EventIPUnchangedDaily, EventIPCheckSuccess}
}

// NormalizeTriggerList splits a comma-separated trigger list into valid
// event types, dropping unknown values and duplicates while preserving the
// canonical order. An empty result falls back to EventIPChanged. The legacy
// "both" value is still accepted and expands to the two events it used to
// mean, so older API clients keep working.
func NormalizeTriggerList(raw string) []string {
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		switch part {
		case EventIPChanged, EventIPUnchangedDaily, EventIPCheckSuccess:
			seen[part] = true
		case "both":
			seen[EventIPChanged] = true
			seen[EventIPUnchangedDaily] = true
		}
	}
	out := make([]string, 0, len(seen))
	for _, e := range AllEventTypes() {
		if seen[e] {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		out = []string{EventIPChanged}
	}
	return out
}

// WANInterfaceAction links a WAN interface to an action with routing config.
type WANInterfaceAction struct {
	WANInterfaceID   int64           `json:"wan_interface_id"`
	ActionID         int64           `json:"action_id"`
	TriggerOn        string          `json:"trigger_on"` // comma-separated event types
	RunOrder         int             `json:"run_order"`
	Enabled          bool            `json:"enabled"`
	// Joined fields from actions table (populated by GetLinkedActions)
	ActionType       string          `json:"action_type"`
	ActionName       string          `json:"action_name"`
	ActionConfigJSON json.RawMessage `json:"action_config"`
}

// ActionRun records the result of executing an action.
type ActionRun struct {
	ID             int64     `json:"id"`
	WANInterfaceID int64     `json:"wan_interface_id"`
	ActionID       int64     `json:"action_id"`
	EventType      string    `json:"event_type"`
	OldIP          string    `json:"old_ip"`
	NewIP          string    `json:"new_ip"`
	Status         string    `json:"status"` // success, failed, skipped
	NeedsRetry     bool      `json:"needs_retry"`
	ErrorMsg       string    `json:"error_msg"`
	// Result holds a structured result payload (JSON) produced by action
	// types that return measurements, e.g. SpeedTest.
	Result      string    `json:"result,omitempty"`
	ExecutedAt  time.Time `json:"executed_at"`
}

// ActionRunWithType extends ActionRun with the action's type (for retry dispatch).
type ActionRunWithType struct {
	ID             int64  `json:"id"`
	WANInterfaceID int64  `json:"wan_interface_id"`
	ActionID       int64  `json:"action_id"`
	EventType      string `json:"event_type"`
	OldIP          string `json:"old_ip"`
	NewIP          string `json:"new_ip"`
	ActionType     string `json:"action_type"`
	RetryCount     int    `json:"retry_count"`
}

// IPEvent carries event data passed to action executors.
type IPEvent struct {
	WANInterfaceID   int64  `json:"wan_interface_id"`
	WANInterfaceName string `json:"wan_interface_name"`
	EventType        string `json:"event_type"` // ip_changed, ip_unchanged_daily, ip_check_success
	OldIP            string `json:"old_ip"`
	NewIP            string `json:"new_ip"`
	Timestamp        string `json:"timestamp"` // RFC3339

	// Egress is the routing configuration of the WAN interface this event
	// belongs to. Action types that measure or fetch through that path (e.g.
	// SpeedTest) use it to build an egress-aware HTTP client; the remaining
	// executors ignore it.
	Egress EgressConfig

	// Manual marks an event the operator triggered explicitly. Action types
	// that throttle themselves against automatic triggers (e.g. the
	// SpeedTest bandwidth guard) may skip the throttle for a manual run.
	Manual bool
}

// ActionExecutor is the interface that action type implementations must satisfy.
type ActionExecutor interface {
	// Type returns the action type identifier (e.g., "cloudflare_dns").
	Type() string

	// DisplayName returns a human-friendly name for UI rendering (e.g.,
	// "Cloudflare DNS Record"). Type() stays as the stable internal ID.
	DisplayName() string

	// Description returns a one-sentence explanation shown under the Action
	// Type dropdown to help users pick the right integration.
	Description() string

	// Execute runs the action with the given event and config.
	Execute(ctx context.Context, event IPEvent, config json.RawMessage) error

	// ValidateConfig checks if the config JSON is valid for this action type.
	ValidateConfig(config json.RawMessage) error

	// SecretFields returns the config field names that should be encrypted at rest.
	SecretFields() []string

	// DefaultConfig returns a default config template for this action type.
	DefaultConfig() json.RawMessage

	// ConfigSchema returns field definitions for Web UI form rendering.
	ConfigSchema() []ConfigField
}

// AsyncActionExecutor is implemented by action types that must not block the
// dispatcher's action loop. The dispatcher hands the run over and returns
// immediately; the executor calls done exactly once when the run finishes.
//
// done receives the run status ("success" or "failed"), a human-readable
// message (the error text on failure, the result summary on success) and an
// optional structured result payload (JSON) that is stored on the run row.
type AsyncActionExecutor interface {
	ActionExecutor

	// ExecuteAsync runs the action in the background. done is invoked exactly
	// once, from the executor's own goroutine.
	ExecuteAsync(ctx context.Context, event IPEvent, config json.RawMessage, done func(status, message, result string))
}

// ResultActionExecutor is implemented by action types whose synchronous
// execution produces a structured result payload, e.g. a measurement. The
// payload is stored on the action run row.
type ResultActionExecutor interface {
	ActionExecutor

	// ExecuteWithResult runs the action and returns its result payload
	// (JSON) alongside the error.
	ExecuteWithResult(ctx context.Context, event IPEvent, config json.RawMessage) (json.RawMessage, error)
}

// ConfigField describes a single config field for UI form rendering.
type ConfigField struct {
	Name        string `json:"name"`
	Label       string `json:"label"`
	Type        string `json:"type"` // text, password, textarea, select, tags
	Required    bool   `json:"required"`
	Placeholder string `json:"placeholder"`
	HelpText    string `json:"help_text"`
	IsSecret    bool   `json:"is_secret"`

	// Options lists the allowed values for a "select" field. When empty the
	// UI falls back to the legacy HTTP-method list.
	Options []string `json:"options,omitempty"`

	// Default is the preferred value of the field. It pre-fills the form
	// for a new action and is used as the fallback when a stored config
	// leaves the field empty.
	Default string `json:"default,omitempty"`
}

// ActionRegistry maps action type names to their executor implementations.
type ActionRegistry struct {
	executors map[string]ActionExecutor
}

// NewActionRegistry creates a new empty registry.
func NewActionRegistry() *ActionRegistry {
	return &ActionRegistry{executors: make(map[string]ActionExecutor)}
}

// Register adds an executor for the given action type.
func (r *ActionRegistry) Register(executor ActionExecutor) {
	r.executors[executor.Type()] = executor
}

// Get returns the executor for the given action type.
func (r *ActionRegistry) Get(actionType string) (ActionExecutor, error) {
	executor, ok := r.executors[actionType]
	if !ok {
		return nil, fmt.Errorf("unknown action type: %q", actionType)
	}
	return executor, nil
}

// Types returns all registered action type names.
func (r *ActionRegistry) Types() []string {
	types := make([]string, 0, len(r.executors))
	for t := range r.executors {
		types = append(types, t)
	}
	return types
}

// ActionTypeInfo is a UI-ready summary of a registered action type.
type ActionTypeInfo struct {
	Type        string // stable internal ID (used in DB / API)
	DisplayName string
	Description string
}

// TypeInfos returns UI-ready info for all registered executors, sorted by
// DisplayName for a stable dropdown order.
func (r *ActionRegistry) TypeInfos() []ActionTypeInfo {
	infos := make([]ActionTypeInfo, 0, len(r.executors))
	for _, e := range r.executors {
		infos = append(infos, ActionTypeInfo{
			Type:        e.Type(),
			DisplayName: e.DisplayName(),
			Description: e.Description(),
		})
	}
	// Stable order by DisplayName
	for i := 1; i < len(infos); i++ {
		for j := i; j > 0 && infos[j-1].DisplayName > infos[j].DisplayName; j-- {
			infos[j-1], infos[j] = infos[j], infos[j-1]
		}
	}
	return infos
}

// DisplayName returns the human-friendly name for an action type, or the
// type ID itself if no executor is registered (defensive fallback for
// historical rows whose executor was removed).
func (r *ActionRegistry) DisplayName(actionType string) string {
	if e, ok := r.executors[actionType]; ok {
		return e.DisplayName()
	}
	return actionType
}

const secretMask = "•••••"

// EncryptActionSecrets encrypts the secret fields in an action's config JSON.
// Fields set to the mask placeholder ("•••••") are skipped to avoid overwriting real secrets.
func EncryptActionSecrets(configJSON json.RawMessage, secretFields []string, key []byte) (json.RawMessage, error) {
	if len(secretFields) == 0 || len(key) == 0 {
		return configJSON, nil
	}

	var config map[string]interface{}
	if err := json.Unmarshal(configJSON, &config); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}

	for _, field := range secretFields {
		val, ok := config[field]
		if !ok {
			continue
		}
		plaintext, ok := val.(string)
		if !ok || plaintext == "" || plaintext == secretMask {
			continue // skip mask placeholder — don't overwrite real secret
		}
		if isEncrypted(plaintext) {
			continue // already encrypted
		}
		encrypted, err := Encrypt(plaintext, key)
		if err != nil {
			return nil, fmt.Errorf("encrypting field %s: %w", field, err)
		}
		config[field] = "enc:" + encrypted
	}

	return json.Marshal(config)
}

// DecryptActionSecrets decrypts the secret fields in an action's config JSON.
func DecryptActionSecrets(configJSON json.RawMessage, secretFields []string, key []byte) (json.RawMessage, error) {
	if len(secretFields) == 0 || len(key) == 0 {
		return configJSON, nil
	}

	var config map[string]interface{}
	if err := json.Unmarshal(configJSON, &config); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}

	for _, field := range secretFields {
		val, ok := config[field]
		if !ok {
			continue
		}
		encoded, ok := val.(string)
		if !ok || !isEncrypted(encoded) {
			continue
		}
		plaintext, err := Decrypt(encoded[4:], key) // strip "enc:" prefix
		if err != nil {
			return nil, fmt.Errorf("decrypting field %s: %w", field, err)
		}
		config[field] = plaintext
	}

	return json.Marshal(config)
}

func isEncrypted(s string) bool {
	return len(s) > 4 && s[:4] == "enc:"
}
