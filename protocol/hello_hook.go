package protocol

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// Hello hook (docs: contracts/hello-hook.md). A factory may declare a
// hello_hook on its BuildSchema or on individual minion BuildTargets so core
// calls TypeFactoryHello when a minion opens a session, claims a persisted
// session, or (when rehello is true) sends a rehello. The factory may attach
// custom Data bytes (key 2) to HelloResponseItem and/or call core's API with a
// short-lived lgf_ bearer token when api_scopes are declared.

// Hello hook operation type.
const (
	// TypeFactoryHello is core's call to a factory on a minion's hello: a
	// FactoryHelloRequest, answered by a FactoryHelloReply.
	TypeFactoryHello = "factory.hello" // core → factory
)

// FactoryHelloRequest.Event values.
const (
	HelloHookEventOpen    = "open"
	HelloHookEventClaim   = "claim"
	HelloHookEventRehello = "rehello"
)

// Hello hook limits.
const (
	// MaxHelloResponseData bounds HelloResponseItem.Data (key 2): 64 KiB.
	MaxHelloResponseData = 64 << 10
	// DefaultHelloHookTimeout is how long core waits for factory.hello when
	// BuildHelloHook.Timeout is omitted.
	DefaultHelloHookTimeout = 5 * time.Second
	MinHelloHookTimeout     = 100 * time.Millisecond
	MaxHelloHookTimeout     = 30 * time.Second
)

// BuildHelloHook declares a factory's hello_hook configuration on BuildSchema
// or on a minion BuildTarget.
type BuildHelloHook struct {
	// Enabled defaults to true when BuildHelloHook is present. Setting
	// Enabled=false on a target opts that target out of a schema-level
	// hello_hook; when false, Required, Rehello, Timeout and APIScopes must
	// be omitted.
	Enabled *bool `json:"enabled,omitempty"`
	// Required selects the failure policy when no eligible factory instance
	// can answer or factory.hello fails: false fails open (plain
	// hello_response without Data plus a warning feedback on the session);
	// true fails closed so the minion backs off and retries hello.
	Required bool `json:"required,omitempty"`
	// Rehello also runs factory.hello on a hello sent under an existing
	// session id. Default false (open and claim only).
	Rehello bool `json:"rehello,omitempty"`
	// Timeout is a Go duration (MinHelloHookTimeout to MaxHelloHookTimeout);
	// DefaultHelloHookTimeout when omitted.
	Timeout string `json:"timeout,omitempty"`
	// APIScopes are permission tags (factory_api.go) granting factory.hello a
	// short-lived lgf_ bearer token delegated from the build creator.
	APIScopes []string `json:"api_scopes,omitempty"`
}

// IsEnabled reports whether h enables the hello hook.
func (h *BuildHelloHook) IsEnabled() bool {
	return h != nil && (h.Enabled == nil || *h.Enabled)
}

// Validate checks a BuildHelloHook declaration's fields and bounds.
func (h BuildHelloHook) Validate() error {
	if h.Enabled != nil && !*h.Enabled {
		if h.Required || h.Rehello || h.Timeout != "" || len(h.APIScopes) > 0 {
			return errors.New("enabled is false: required, rehello, timeout and api_scopes must be omitted")
		}
		return nil
	}
	if _, err := durationLimit("timeout", h.Timeout, MinHelloHookTimeout, MaxHelloHookTimeout); err != nil {
		return err
	}
	if len(h.APIScopes) > 0 {
		if err := ValidateAPIScopes(h.APIScopes); err != nil {
			return err
		}
	}
	return nil
}

// CallTimeout returns the declared timeout, or DefaultHelloHookTimeout when
// omitted or invalid.
func (h BuildHelloHook) CallTimeout() time.Duration {
	if d, err := durationLimit("timeout", h.Timeout, MinHelloHookTimeout, MaxHelloHookTimeout); err == nil && d > 0 {
		return d
	}
	return DefaultHelloHookTimeout
}

func cloneHelloHook(h *BuildHelloHook) *BuildHelloHook {
	if h == nil {
		return nil
	}
	cp := *h
	if h.Enabled != nil {
		v := *h.Enabled
		cp.Enabled = &v
	}
	cp.APIScopes = slices.Clone(h.APIScopes)
	return &cp
}

// TargetHelloHook returns the effective enabled BuildHelloHook for target t,
// or nil when t is a bundle target or has no enabled hello_hook. A target's
// own hello_hook replaces BuildSchema.HelloHook (and enabled: false opts out).
func (s BuildSchema) TargetHelloHook(t BuildTarget) *BuildHelloHook {
	if t.IsBundle() {
		return nil
	}
	if t.HelloHook != nil {
		if !t.HelloHook.IsEnabled() {
			return nil
		}
		return cloneHelloHook(t.HelloHook)
	}
	if s.HelloHook != nil && s.HelloHook.IsEnabled() {
		return cloneHelloHook(s.HelloHook)
	}
	return nil
}

// HasHelloHook reports whether at least one minion target in s has an enabled
// hello_hook.
func (s BuildSchema) HasHelloHook() bool {
	for _, t := range s.Targets {
		if s.TargetHelloHook(t) != nil {
			return true
		}
	}
	return false
}

// FactoryHelloConn describes the connection carrying a minion's hello.
type FactoryHelloConn struct {
	Place      int    `json:"place,omitempty"`
	Channel    string `json:"channel,omitempty"`
	Kind       string `json:"kind,omitempty"`
	MaxMessage int    `json:"max_message,omitempty"`
}

// FactoryHelloSleep is the check-in schedule reported in hello.
type FactoryHelloSleep struct {
	IntervalMS uint64 `json:"interval_ms"`
	Jitter     uint64 `json:"jitter"`
}

// FactoryHelloInfo carries the normalised fields from the minion's HelloItem.
type FactoryHelloInfo struct {
	PID             uint64             `json:"pid,omitempty"`
	OS              string             `json:"os"`
	Arch            string             `json:"arch"`
	Host            string             `json:"host,omitempty"`
	User            string             `json:"user,omitempty"`
	Domain          string             `json:"domain,omitempty"`
	Proc            string             `json:"proc,omitempty"`
	Integrity       string             `json:"integrity,omitempty"`
	Addrs           []string           `json:"addrs,omitempty"`
	Version         string             `json:"version,omitempty"`
	MachineID       string             `json:"machine_id,omitempty"`
	Sleep           *FactoryHelloSleep `json:"sleep,omitempty"`
	MaxTasks        *uint64            `json:"max_tasks,omitempty"`
	RoundtripTimeMS *uint64            `json:"roundtrip_time_ms,omitempty"`
	Ops             []uint64           `json:"ops,omitempty"`
	X               map[string]any     `json:"x,omitempty"`
}

// FactoryHelloBuild carries the snapshotted build context for factory.hello.
type FactoryHelloBuild struct {
	SchemaVersion    int                     `json:"schema_version,omitempty"`
	FactoryVersion   string                  `json:"factory_version,omitempty"`
	Values           map[string]any          `json:"values,omitempty"`
	Commands         []string                `json:"commands,omitempty"`
	CommandLoader    bool                    `json:"command_loader,omitempty"`
	ArtifactMetadata map[string]any          `json:"artifact_metadata,omitempty"`
	Sidecars         map[string]BuildSidecar `json:"sidecars,omitempty"`
}

// FactoryHelloRequest is the factory.hello request payload (core → factory).
type FactoryHelloRequest struct {
	CallID       string            `json:"call_id"`
	OperationID  string            `json:"operation_id"`
	SessionID    string            `json:"session_id"`
	BuildID      string            `json:"build_id"`
	Deadline     time.Time         `json:"deadline"`
	Event        string            `json:"event"`
	Staged       bool              `json:"staged,omitempty"`
	Target       string            `json:"target"`
	Platform     string            `json:"platform"`
	Peer         string            `json:"peer,omitempty"`
	Conn         FactoryHelloConn  `json:"conn"`
	MaxDataBytes int               `json:"max_data_bytes"`
	Hello        FactoryHelloInfo  `json:"hello"`
	Build        FactoryHelloBuild `json:"build"`
	Actor        *Actor            `json:"actor,omitempty"`
	APIToken     string            `json:"api_token,omitempty"`
	APIScopes    []string          `json:"api_scopes,omitempty"`
}

// Validate checks a FactoryHelloRequest's required fields and bounds.
func (r FactoryHelloRequest) Validate() error {
	switch {
	case r.CallID == "":
		return errors.New("call_id is required")
	case r.OperationID == "":
		return errors.New("operation_id is required")
	case r.SessionID == "":
		return errors.New("session_id is required")
	case r.BuildID == "":
		return errors.New("build_id is required")
	case r.Deadline.IsZero():
		return errors.New("deadline is required")
	case r.Event != HelloHookEventOpen && r.Event != HelloHookEventClaim && r.Event != HelloHookEventRehello:
		return fmt.Errorf("event must be %q, %q or %q", HelloHookEventOpen, HelloHookEventClaim, HelloHookEventRehello)
	case r.Target == "":
		return errors.New("target is required")
	case r.Platform == "":
		return errors.New("platform is required")
	case r.MaxDataBytes < 0 || r.MaxDataBytes > MaxHelloResponseData:
		return fmt.Errorf("max_data_bytes must be 0 to %d", MaxHelloResponseData)
	case r.Hello.OS == "" || r.Hello.Arch == "":
		return errors.New("hello.os and hello.arch are required")
	}
	if len(r.Build.Sidecars) > 0 {
		if err := ValidateBuildSidecars(r.Build.Sidecars, true); err != nil {
			return err
		}
	}
	if len(r.APIScopes) > 0 {
		if err := ValidateAPIScopes(r.APIScopes); err != nil {
			return err
		}
	}
	return nil
}

// FactoryHelloReply is the factory.hello reply payload (factory → core).
type FactoryHelloReply struct {
	// Data carries optional bytes (base64 in JSON) attached as key 2 of
	// HelloResponseItem. Must not exceed the request's MaxDataBytes (or
	// MaxHelloResponseData).
	Data []byte `json:"data,omitempty"`
}

// Validate checks a FactoryHelloReply against maxDataBytes (and
// MaxHelloResponseData).
func (r FactoryHelloReply) Validate(maxDataBytes int) error {
	limit := MaxHelloResponseData
	if maxDataBytes > 0 && maxDataBytes < limit {
		limit = maxDataBytes
	}
	if len(r.Data) > limit {
		return fmt.Errorf("data is %d bytes, %d at most", len(r.Data), limit)
	}
	return nil
}
