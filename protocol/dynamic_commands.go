package protocol

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// Dynamic commands (docs: contracts/dynamic-commands.md). A factory may allow
// minion commands to be loaded (added) and unloaded (removed) in live sessions
// after a minion is running. Support cascades from BuildSchema.DynamicCommands
// to BuildTarget.DynamicCommands to BuildCommand.DynamicCommands, with add,
// remove and remove_prepare resolved independently.
//
// At build time, BuildRequest.CommandLoader (and MinionConfig.CommandLoader,
// key 11) tells the factory whether to include the runtime loader in the
// artifact. At runtime, core calls TypeFactoryCommandsPrepare on add (and on
// remove when remove_prepare is true), delivers CommandCtlItem (t 34) to the
// minion, and updates the session's active commands when the minion reports
// HelloItem.Ops (key 20) or CommandUpdateItem (t 33).

// Dynamic command operation type.
const (
	// TypeFactoryCommandsPrepare is core's call to a factory before sending a
	// CommandCtlItem to a minion: a PrepareCommandsRequest, answered by a
	// PrepareCommandsReply.
	TypeFactoryCommandsPrepare = "factory.commands.prepare" // core → factory
)

// PrepareCommandsRequest.Action values.
const (
	PrepareActionAdd    = "add"
	PrepareActionRemove = "remove"
)

// CommandCtlItem.Action values (wire registry: Command control actions).
const (
	CommandActionAdd    = 1
	CommandActionRemove = 2
)

// Dynamic command limits.
const (
	// MaxPreparePayloadInline bounds inline payload bytes in
	// PrepareCommandsReply and CommandCtlItem: 16 KiB. Larger payloads are
	// uploaded to PrepareCommandsRequest.UploadURL and offered to the minion as
	// a FileOffer pulled in ChunkItems.
	MaxPreparePayloadInline = 16 << 10
)

// Bool returns a pointer to v, for tri-state override fields such as
// DynamicCommandsOverride.
func Bool(v bool) *bool { return &v }

// BuildDynamicCommands declares a factory's default dynamic command policy on
// BuildSchema (and represents the effective resolved policy for a target or
// command).
type BuildDynamicCommands struct {
	// Add allows hot-loading commands into a live session whose build has
	// CommandLoader enabled.
	Add bool `json:"add,omitempty"`
	// Remove allows unloading commands from a live session whose build has
	// CommandLoader enabled.
	Remove bool `json:"remove,omitempty"`
	// RemovePrepare asks core to call factory.commands.prepare (action
	// "remove") before sending CommandCtlItem (remove) to the minion. Valid
	// only when Remove is true.
	RemovePrepare bool `json:"remove_prepare,omitempty"`
}

// DynamicCommandsOverride overrides dynamic command flags on a BuildTarget or
// BuildCommand. Any nil field inherits from its parent (target from schema,
// command from target).
type DynamicCommandsOverride struct {
	Add           *bool `json:"add,omitempty"`
	Remove        *bool `json:"remove,omitempty"`
	RemovePrepare *bool `json:"remove_prepare,omitempty"`
}

func (o *DynamicCommandsOverride) applyTo(base BuildDynamicCommands) BuildDynamicCommands {
	out := base
	if o == nil {
		if !out.Remove {
			out.RemovePrepare = false
		}
		return out
	}
	if o.Add != nil {
		out.Add = *o.Add
	}
	if o.Remove != nil {
		out.Remove = *o.Remove
	}
	if o.RemovePrepare != nil {
		out.RemovePrepare = *o.RemovePrepare
	}
	if !out.Remove {
		out.RemovePrepare = false
	}
	return out
}

// TargetDynamicCommands returns the effective target-level dynamic command
// defaults for t (before per-command overrides). Bundle targets always resolve
// to all false.
func (s BuildSchema) TargetDynamicCommands(t BuildTarget) BuildDynamicCommands {
	if t.IsBundle() {
		return BuildDynamicCommands{}
	}
	var base BuildDynamicCommands
	if s.DynamicCommands != nil {
		base = *s.DynamicCommands
	}
	return t.DynamicCommands.applyTo(base)
}

// CommandDynamicCommands returns the effective dynamic command policy for
// command c on target t: inherited from schema → target → command, with
// required commands clamped to Remove=false, legacy commands clamped to
// Add=false, and bundle targets or op-less composites resolving to all false.
func (s BuildSchema) CommandDynamicCommands(t BuildTarget, c BuildCommand) BuildDynamicCommands {
	if t.IsBundle() || (c.Composite && !c.HasOp()) || !c.For(t.ID) {
		return BuildDynamicCommands{}
	}
	eff := c.DynamicCommands.applyTo(s.TargetDynamicCommands(t))
	if c.Required {
		eff.Remove = false
		eff.RemovePrepare = false
	}
	if c.Legacy {
		eff.Add = false
	}
	if !eff.Remove {
		eff.RemovePrepare = false
	}
	return eff
}

// TargetSupportsCommandLoader reports whether target t supports adding and/or
// removing commands at runtime (either via the target's own default policy or
// via any command on t).
func (s BuildSchema) TargetSupportsCommandLoader(t BuildTarget) (canAdd, canRemove bool) {
	if t.IsBundle() {
		return false, false
	}
	td := s.TargetDynamicCommands(t)
	canAdd, canRemove = td.Add, td.Remove
	for _, c := range s.TargetCommands(t) {
		if c.Composite && !c.HasOp() {
			continue
		}
		cd := s.CommandDynamicCommands(t, c)
		if cd.Add {
			canAdd = true
		}
		if cd.Remove {
			canRemove = true
		}
	}
	return canAdd, canRemove
}

// TargetHasCommandLoader reports whether builds of target t may include the
// runtime command loader (BuildRequest.CommandLoader).
func (s BuildSchema) TargetHasCommandLoader(t BuildTarget) bool {
	add, remove := s.TargetSupportsCommandLoader(t)
	return add || remove
}

// NeedsCommandPreparer reports whether any target or command of s can trigger a
// factory.commands.prepare call (effective Add or RemovePrepare is true).
func (s BuildSchema) NeedsCommandPreparer() bool {
	for _, t := range s.Targets {
		if t.IsBundle() {
			continue
		}
		td := s.TargetDynamicCommands(t)
		if td.Add || (td.Remove && td.RemovePrepare) {
			return true
		}
		for _, c := range s.TargetCommands(t) {
			cd := s.CommandDynamicCommands(t, c)
			if cd.Add || (cd.Remove && cd.RemovePrepare) {
				return true
			}
		}
	}
	return false
}

// CommandByOp returns the op-bearing command in s with op, if declared.
func (s BuildSchema) CommandByOp(op int) (BuildCommand, bool) {
	if op <= 0 {
		return BuildCommand{}, false
	}
	for _, c := range s.Commands {
		if c.HasOp() && c.Op == op {
			return c, true
		}
	}
	return BuildCommand{}, false
}

// CommandsForOps maps a minion's reported op numbers to known command IDs in s,
// ordered as s declares them. Unknown op numbers are ignored.
func (s BuildSchema) CommandsForOps(ops []uint64) []string {
	if len(ops) == 0 {
		return []string{}
	}
	have := make(map[int]bool, len(ops))
	for _, op := range ops {
		if op >= 1 && op <= MaxCommandNumber {
			have[int(op)] = true
		}
	}
	out := []string{}
	for _, c := range s.Commands {
		if c.HasOp() && have[c.Op] {
			out = append(out, c.ID)
		}
	}
	return out
}

// ExpandLoadCommands resolves and validates a batch of command IDs requested
// for core's "load" command on a session of target t and platform whose minion
// currently holds active (command IDs). Requesting a composite command
// automatically includes any missing commands from its Uses; op-less composites
// contribute their missing Uses without adding an op of their own. Returned
// commands and ops are deduplicated in s's schema order.
func (s BuildSchema) ExpandLoadCommands(t BuildTarget, platform string, active, requested []string) ([]string, []int, error) {
	if t.IsBundle() {
		return nil, nil, fmt.Errorf("target %q is a bundle target", t.ID)
	}
	if len(requested) == 0 {
		return nil, nil, errors.New("at least one command is required")
	}
	activeSet := make(map[string]bool, len(active))
	for _, id := range active {
		activeSet[id] = true
	}
	want := make(map[string]bool, len(requested))
	seen := make(map[string]bool, len(requested))

	for _, id := range requested {
		if seen[id] {
			return nil, nil, fmt.Errorf("command %q is listed twice", id)
		}
		seen[id] = true
		c, ok := s.Command(id)
		if !ok || !c.For(t.ID) || !c.OnPlatform(platform) {
			return nil, nil, fmt.Errorf("command %q is not available on target %q (%s)", id, t.ID, platform)
		}
		if c.Legacy {
			return nil, nil, fmt.Errorf("command %q is legacy and cannot be loaded", id)
		}
		if c.Composite && !c.HasOp() {
			var missing []string
			for _, u := range c.Uses {
				if !activeSet[u] {
					missing = append(missing, u)
				}
			}
			if len(missing) == 0 {
				return nil, nil, fmt.Errorf("command %q is already available", id)
			}
			for _, u := range missing {
				uc, ok := s.Command(u)
				if !ok || !s.CommandDynamicCommands(t, uc).Add {
					return nil, nil, fmt.Errorf("composite %q needs %q, which cannot be loaded dynamically", id, u)
				}
				want[u] = true
			}
			continue
		}
		if activeSet[id] {
			return nil, nil, fmt.Errorf("command %q is already loaded", id)
		}
		if !s.CommandDynamicCommands(t, c).Add {
			return nil, nil, fmt.Errorf("command %q cannot be loaded dynamically", id)
		}
		want[id] = true
		for _, u := range c.Uses {
			if activeSet[u] {
				continue
			}
			uc, ok := s.Command(u)
			if !ok || !s.CommandDynamicCommands(t, uc).Add {
				return nil, nil, fmt.Errorf("composite %q needs %q, which cannot be loaded dynamically", id, u)
			}
			want[u] = true
		}
	}

	var commands []string
	var ops []int
	for _, c := range s.PlatformCommands(t, platform) {
		if want[c.ID] && c.HasOp() && !activeSet[c.ID] {
			commands = append(commands, c.ID)
			ops = append(ops, c.Op)
		}
	}
	if len(commands) == 0 {
		return nil, nil, errors.New("no loadable commands selected")
	}
	return commands, ops, nil
}

// ResolveUnloadCommands validates a batch of command IDs requested for core's
// "unload" command on a session of target t and platform whose minion currently
// holds active (command IDs). Returned commands and ops are ordered as s
// declares them, and needsPrepare reports whether any command in the batch has
// effective RemovePrepare enabled.
func (s BuildSchema) ResolveUnloadCommands(t BuildTarget, platform string, active, requested []string) (commands []string, ops []int, needsPrepare bool, err error) {
	if t.IsBundle() {
		return nil, nil, false, fmt.Errorf("target %q is a bundle target", t.ID)
	}
	if len(requested) == 0 {
		return nil, nil, false, errors.New("at least one command is required")
	}
	activeSet := make(map[string]bool, len(active))
	for _, id := range active {
		activeSet[id] = true
	}
	want := make(map[string]bool, len(requested))
	for _, id := range requested {
		if want[id] {
			return nil, nil, false, fmt.Errorf("command %q is listed twice", id)
		}
		c, ok := s.Command(id)
		if !ok || !c.For(t.ID) || (platform != "" && !c.OnPlatform(platform)) {
			return nil, nil, false, fmt.Errorf("command %q is not a command of target %q", id, t.ID)
		}
		if c.Composite && !c.HasOp() {
			return nil, nil, false, fmt.Errorf("command %q has no op on the minion: unload the commands it uses instead", id)
		}
		if !activeSet[id] {
			return nil, nil, false, fmt.Errorf("command %q is not loaded", id)
		}
		if c.Required {
			return nil, nil, false, fmt.Errorf("command %q is required and cannot be unloaded", id)
		}
		eff := s.CommandDynamicCommands(t, c)
		if !eff.Remove {
			return nil, nil, false, fmt.Errorf("command %q cannot be unloaded dynamically", id)
		}
		if eff.RemovePrepare {
			needsPrepare = true
		}
		want[id] = true
	}
	for _, c := range s.TargetCommands(t) {
		if want[c.ID] && c.HasOp() {
			commands = append(commands, c.ID)
			ops = append(ops, c.Op)
		}
	}
	return commands, ops, needsPrepare, nil
}

func validateSchemaDynamicCommands(d *BuildDynamicCommands) error {
	if d == nil {
		return nil
	}
	if d.RemovePrepare && !d.Remove {
		return errors.New("remove_prepare requires remove")
	}
	return nil
}

func validateDynamicCommandsOverride(o *DynamicCommandsOverride) error {
	if o == nil {
		return nil
	}
	if o.Remove != nil && !*o.Remove && o.RemovePrepare != nil && *o.RemovePrepare {
		return errors.New("remove_prepare requires remove")
	}
	return nil
}

func validateCommandDynamicCommands(c BuildCommand) error {
	if c.DynamicCommands == nil {
		return nil
	}
	if c.Composite && !c.HasOp() {
		return errors.New("dynamic_commands: a composite with no op of its own lives in core, not on a minion")
	}
	if err := validateDynamicCommandsOverride(c.DynamicCommands); err != nil {
		return fmt.Errorf("dynamic_commands: %w", err)
	}
	if c.Required && c.DynamicCommands.Remove != nil && *c.DynamicCommands.Remove {
		return errors.New("dynamic_commands: a required command cannot allow remove")
	}
	if c.Legacy && c.DynamicCommands.Add != nil && *c.DynamicCommands.Add {
		return errors.New("dynamic_commands: a legacy command cannot allow add")
	}
	return nil
}

// PrepareCommandsBuild carries the build context passed to
// factory.commands.prepare so a factory can compile or validate dynamic
// modules even after the original build record or artifact was deleted.
type PrepareCommandsBuild struct {
	SchemaVersion    int                     `json:"schema_version"`
	FactoryVersion   string                  `json:"factory_version,omitempty"`
	Values           map[string]any          `json:"values,omitempty"`
	ArtifactMetadata map[string]any          `json:"artifact_metadata,omitempty"`
	Sidecars         map[string]BuildSidecar `json:"sidecars,omitempty"`
}

// PrepareCommandsRequest is the factory.commands.prepare payload.
type PrepareCommandsRequest struct {
	TaskID          string               `json:"task_id"`
	OperationID     string               `json:"operation_id,omitempty"`
	SessionID       string               `json:"session_id"`
	BuildID         string               `json:"build_id"`
	Deadline        time.Time            `json:"deadline"`
	Action          string               `json:"action"`
	Commands        []string             `json:"commands"`
	Ops             []int                `json:"ops"`
	CurrentCommands []string             `json:"current_commands,omitempty"`
	CurrentOps      []int                `json:"current_ops,omitempty"`
	Target          string               `json:"target"`
	Platform        string               `json:"platform"`
	OS              string               `json:"os"`
	Arch            string               `json:"arch,omitempty"`
	HelloVersion    string               `json:"hello_version,omitempty"`
	HelloX          map[string]any       `json:"hello_x,omitempty"`
	Build           PrepareCommandsBuild `json:"build"`
	UploadURL       string               `json:"upload_url"`
	Actor           *Actor               `json:"actor,omitempty"`
}

// Validate checks a PrepareCommandsRequest's shape and limits.
func (r PrepareCommandsRequest) Validate() error {
	switch {
	case !syncIDPattern.MatchString(r.TaskID):
		return errors.New("task_id must be a lowercase UUID")
	case r.OperationID != "" && !syncIDPattern.MatchString(r.OperationID):
		return errors.New("operation_id must be a lowercase UUID")
	case !syncIDPattern.MatchString(r.SessionID):
		return errors.New("session_id must be a lowercase UUID")
	case !buildIDPattern.MatchString(r.BuildID):
		return errors.New("build_id must be a lowercase UUIDv4")
	case r.Deadline.IsZero():
		return errors.New("deadline is required")
	case r.Action != PrepareActionAdd && r.Action != PrepareActionRemove:
		return fmt.Errorf("action must be %q or %q", PrepareActionAdd, PrepareActionRemove)
	case len(r.Commands) == 0:
		return errors.New("commands: at least one is required")
	case len(r.Commands) > MaxBuildCommands:
		return fmt.Errorf("commands: %d given, %d at most", len(r.Commands), MaxBuildCommands)
	case len(r.Ops) != len(r.Commands):
		return fmt.Errorf("ops: %d given for %d commands", len(r.Ops), len(r.Commands))
	case len(r.CurrentCommands) > MaxBuildCommands:
		return fmt.Errorf("current_commands: %d given, %d at most", len(r.CurrentCommands), MaxBuildCommands)
	case len(r.CurrentOps) > MaxBuildCommands:
		return fmt.Errorf("current_ops: %d given, %d at most", len(r.CurrentOps), MaxBuildCommands)
	case !targetIDPattern.MatchString(r.Target):
		return fmt.Errorf("target must match %s", targetIDPattern)
	case !platformPattern.MatchString(r.Platform):
		return fmt.Errorf("platform %q must be os/arch", r.Platform)
	case r.OS == "":
		return errors.New("os is required")
	case r.Build.SchemaVersion < 1:
		return errors.New("build.schema_version must be at least 1")
	case !IsLink(r.UploadURL):
		return errors.New("upload_url must be a link")
	}
	if len(r.Build.Sidecars) > 0 {
		if err := ValidateBuildSidecars(r.Build.Sidecars, true); err != nil {
			return err
		}
	}
	for i, id := range r.Commands {
		if !commandIDPattern.MatchString(id) {
			return fmt.Errorf("commands[%d] must match %s", i, commandIDPattern)
		}
		if slices.Contains(r.Commands[:i], id) {
			return fmt.Errorf("commands[%d]: %q is listed twice", i, id)
		}
		op := r.Ops[i]
		if op < 1 || op > MaxCommandNumber {
			return fmt.Errorf("ops[%d]: %d is not in 1..%d", i, op, MaxCommandNumber)
		}
		if slices.Contains(r.Ops[:i], op) {
			return fmt.Errorf("ops[%d]: %d is listed twice", i, op)
		}
	}
	for i, id := range r.CurrentCommands {
		if !commandIDPattern.MatchString(id) {
			return fmt.Errorf("current_commands[%d] must match %s", i, commandIDPattern)
		}
		if slices.Contains(r.CurrentCommands[:i], id) {
			return fmt.Errorf("current_commands[%d]: %q is listed twice", i, id)
		}
	}
	for i, op := range r.CurrentOps {
		if op < 1 || op > MaxCommandNumber {
			return fmt.Errorf("current_ops[%d]: %d is not in 1..%d", i, op, MaxCommandNumber)
		}
		if slices.Contains(r.CurrentOps[:i], op) {
			return fmt.Errorf("current_ops[%d]: %d is listed twice", i, op)
		}
	}
	return nil
}

// ValidateFor checks r against s: target, platform, op numbers, and each
// command's effective add / remove / remove_prepare policy.
func (r PrepareCommandsRequest) ValidateFor(s BuildSchema) error {
	if err := r.Validate(); err != nil {
		return err
	}
	t, ok := s.Target(r.Target)
	if !ok {
		return fmt.Errorf("target %q is not a target of this factory", r.Target)
	}
	if t.IsBundle() {
		return fmt.Errorf("target %q is a bundle target", r.Target)
	}
	if !t.HasPlatform(r.Platform) {
		return fmt.Errorf("platform %q is not a platform of target %q", r.Platform, r.Target)
	}
	anyRemovePrepare := false
	for i, id := range r.Commands {
		c, ok := s.Command(id)
		if !ok {
			return fmt.Errorf("command %q is not a command of this factory", id)
		}
		if !c.HasOp() {
			return fmt.Errorf("command %q has no op on the minion", id)
		}
		if c.Op != r.Ops[i] {
			return fmt.Errorf("command %q has op %d, request says %d", id, c.Op, r.Ops[i])
		}
		if !c.For(t.ID) || !c.OnPlatform(r.Platform) {
			return fmt.Errorf("command %q is not on target %q (%s)", id, t.ID, r.Platform)
		}
		eff := s.CommandDynamicCommands(t, c)
		switch r.Action {
		case PrepareActionAdd:
			if !eff.Add {
				return fmt.Errorf("command %q does not allow dynamic add on target %q", id, t.ID)
			}
		case PrepareActionRemove:
			if !eff.Remove {
				return fmt.Errorf("command %q does not allow dynamic remove on target %q", id, t.ID)
			}
			if eff.RemovePrepare {
				anyRemovePrepare = true
			}
		}
	}
	if r.Action == PrepareActionRemove && !anyRemovePrepare {
		return fmt.Errorf("none of the requested commands declares remove_prepare on target %q", t.ID)
	}
	return nil
}

// PrepareCommandsReply is the factory.commands.prepare reply payload.
type PrepareCommandsReply struct {
	// Payload carries inline bytes (MaxPreparePayloadInline at most, base64 in
	// JSON), mutually exclusive with PayloadUploaded.
	Payload         []byte `json:"payload,omitempty"`
	PayloadUploaded bool   `json:"payload_uploaded,omitempty"`
}

// Validate checks a PrepareCommandsReply's inline size and exclusivity.
func (r PrepareCommandsReply) Validate() error {
	switch {
	case len(r.Payload) > 0 && r.PayloadUploaded:
		return errors.New("payload comes inline or uploaded, not both")
	case len(r.Payload) > MaxPreparePayloadInline:
		return fmt.Errorf("payload inline is %d bytes at most: larger, upload to upload_url", MaxPreparePayloadInline)
	}
	return nil
}

// CommandActionName returns a human-readable name for a CommandCtlItem.Action.
func CommandActionName(action int) string {
	switch action {
	case CommandActionAdd:
		return "add"
	case CommandActionRemove:
		return "remove"
	default:
		return fmt.Sprintf("action %d", action)
	}
}

// CommandUpdateItem reports the full list of commands the minion currently
// holds, by op (ItemCommandUpdate, minion → core). An empty slice says the
// minion holds none.
type CommandUpdateItem struct {
	T   int      `cbor:"0,keyasint"`
	Ops []uint64 `cbor:"1,keyasint"`
}

// Validate checks a CommandUpdateItem: Ops must be present (empty allowed),
// MaxBuildCommands at most, each 1..MaxCommandNumber and unique.
func (u CommandUpdateItem) Validate() error {
	if u.Ops == nil {
		return errors.New("command_update: ops is required")
	}
	if err := validateMinionOps(u.Ops); err != nil {
		return fmt.Errorf("command_update: %w", err)
	}
	return nil
}

// CommandCtlItem instructs a minion to add or remove commands (ItemCommandCtl,
// core → minion), keyed by Task.
type CommandCtlItem struct {
	T       int        `cbor:"0,keyasint"`
	Task    []byte     `cbor:"1,keyasint"`
	Action  int        `cbor:"2,keyasint"`
	Ops     []uint64   `cbor:"3,keyasint"`
	Payload []byte     `cbor:"4,keyasint,omitempty"`
	File    *FileOffer `cbor:"5,keyasint,omitempty"`
}

// Validate checks a CommandCtlItem's task id, action, ops, and payload/file
// exclusivity.
func (c CommandCtlItem) Validate() error {
	switch {
	case len(c.Task) != 16:
		return errors.New("command_ctl: task is 16 bytes")
	case c.Action != CommandActionAdd && c.Action != CommandActionRemove:
		return fmt.Errorf("command_ctl: action is %d (add) or %d (remove)", CommandActionAdd, CommandActionRemove)
	case len(c.Ops) == 0:
		return errors.New("command_ctl: ops are one at least")
	case len(c.Payload) > 0 && c.File != nil:
		return errors.New("command_ctl: payload comes inline or as a file, not both")
	case len(c.Payload) > MaxPreparePayloadInline:
		return fmt.Errorf("command_ctl: inline payload is %d bytes at most", MaxPreparePayloadInline)
	}
	if err := validateMinionOps(c.Ops); err != nil {
		return fmt.Errorf("command_ctl: %w", err)
	}
	if c.File != nil {
		if c.File.Stream {
			return errors.New("command_ctl: file cannot be a stream")
		}
		if err := c.File.Validate(); err != nil {
			return fmt.Errorf("command_ctl: %w", err)
		}
	}
	return nil
}

func validateMinionOps(ops []uint64) error {
	if len(ops) > MaxBuildCommands {
		return fmt.Errorf("ops: %d given, %d at most", len(ops), MaxBuildCommands)
	}
	for i, op := range ops {
		if op < 1 || op > MaxCommandNumber {
			return fmt.Errorf("ops: %d is no command's number", op)
		}
		if slices.Contains(ops[:i], op) {
			return fmt.Errorf("ops: %d twice", op)
		}
	}
	return nil
}
