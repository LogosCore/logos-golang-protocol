package protocol

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Task processing (docs: contracts/task-processing.md). A command of a build
// schema may declare Preprocess and/or Postprocess hooks (and optional
// WireParams with Preprocess): core calls the factory over its rpc_queue
// before queuing the task for the minion (TypeFactoryPreprocess) and/or once
// the minion sends the task's done part (TypeFactoryPostprocess).

// Task processing operation types.
const (
	// TypeFactoryPreprocess is core's call to a factory before a command's
	// task goes to the minion: a PreprocessRequest, answered by a
	// PreprocessReply.
	TypeFactoryPreprocess = "factory.preprocess" // core → factory
	// TypeFactoryPostprocess is core's call to a factory after the minion's
	// done part arrives: a PostprocessRequest, answered by a PostprocessReply.
	TypeFactoryPostprocess = "factory.postprocess" // core → factory
)

// Task processing limits.
const (
	// MaxProcessInline bounds what crosses the broker inline in
	// factory.postprocess requests and replies: output and data JSON, 16 KiB
	// each. Larger goes by link or staged file.
	MaxProcessInline = 16 << 10
	// MaxProcessCtx bounds the ctx bytes preprocess leaves in core for
	// postprocess.
	MaxProcessCtx = 64 << 10
	// MaxProcessErr bounds err in PostprocessReply, in bytes.
	MaxProcessErr = 1000
	// MaxProcessFiles bounds the result files PostprocessReply may name.
	MaxProcessFiles = 32
	// ProcessNoAnswer is how long core waits for a factory to answer
	// factory.preprocess or factory.postprocess before failing the task.
	ProcessNoAnswer = 10 * time.Minute
)

// EffectiveWireParams returns the params the minion reads on the wire:
// WireParams when declared, else Params.
func (c BuildCommand) EffectiveWireParams() []FieldSpec {
	if len(c.WireParams) > 0 {
		return c.WireParams
	}
	return c.Params
}

// PreprocessRequest is the factory.preprocess payload: a task's operator
// args, input files and credentials, before core queues it for the minion.
type PreprocessRequest struct {
	TaskID      string    `json:"task_id"`
	OperationID string    `json:"operation_id,omitempty"`
	SessionID   string    `json:"session_id"`
	BuildID     string    `json:"build_id"`
	Deadline    time.Time `json:"deadline"`
	// Command and Args are the command's id and operator args by Params key,
	// defaults filled in.
	Command string         `json:"command"`
	Args    map[string]any `json:"args,omitempty"`
	// Actor is who queued the task; nil for a task core queued itself.
	Actor *Actor `json:"actor,omitempty"`
	// Target and Platform are the build's; OS and Arch are what the session's
	// minion reported in its hello.
	Target   string `json:"target"`
	Platform string `json:"platform"`
	OS       string `json:"os"`
	Arch     string `json:"arch,omitempty"`
	// Files are the input files Args name, by id, each with a signed link.
	Files map[string]BuildFile `json:"files,omitempty"`
	// Credentials are the credentials Args name, by id, with their secrets.
	Credentials map[string]Credential `json:"credentials,omitempty"`
	// Sidecars are the session's build sidecars, by key, each with a signed link.
	Sidecars map[string]BuildSidecar `json:"sidecars,omitempty"`
	// UploadURL is where the factory may PUT a file for the task.
	UploadURL string `json:"upload_url"`
	// APIToken and APIScopes are present when the command declares api_scopes
	// and at least one scope is granted.
	APIToken  string   `json:"api_token,omitempty"`
	APIScopes []string `json:"api_scopes,omitempty"`
}

// PreprocessReply is the factory.preprocess reply payload: wire args to send
// to the minion and optional ctx bytes kept in core for Postprocess.
type PreprocessReply struct {
	// Args are the wire args by WireParams key (or Params key when WireParams
	// is absent). When WireParams is absent and Args is nil, core sends the
	// task's own args unchanged.
	Args map[string]any `json:"args,omitempty"`
	// Ctx is optional bytes (MaxProcessCtx at most, base64 in JSON) kept in
	// core and passed to factory.postprocess; valid only when Postprocess is
	// declared.
	Ctx []byte `json:"ctx,omitempty"`
}

// PostprocessInput is what the minion returned on a task's done part, carried
// in PostprocessRequest.Result.
type PostprocessInput struct {
	OK   bool   `json:"ok"`
	Err  string `json:"err,omitempty"`
	Exit *int64 `json:"exit,omitempty"`
	// Out is raw output bytes inline (MaxProcessInline at most, base64);
	// OutURL is a signed link to the raw bytes when larger.
	Out    []byte `json:"out,omitempty"`
	OutURL string `json:"out_url,omitempty"`
	// Data is JSON inline (MaxProcessInline at most); DataURL is a signed
	// link when larger.
	Data    json.RawMessage `json:"data,omitempty"`
	DataURL string          `json:"data_url,omitempty"`
	// Files are the files the minion sent core for the task, each with a link.
	Files      []BuildFile `json:"files,omitempty"`
	Truncated  bool        `json:"truncated,omitempty"`
	Incomplete bool        `json:"incomplete,omitempty"`
}

// PostprocessRequest is the factory.postprocess payload: what the minion
// returned, alongside the task's args, wire args and any ctx from preprocess.
type PostprocessRequest struct {
	TaskID      string                  `json:"task_id"`
	OperationID string                  `json:"operation_id,omitempty"`
	SessionID   string                  `json:"session_id"`
	BuildID     string                  `json:"build_id"`
	Deadline    time.Time               `json:"deadline"`
	Command     string                  `json:"command"`
	Args        map[string]any          `json:"args,omitempty"`
	WireArgs    map[string]any          `json:"wire_args,omitempty"`
	Actor       *Actor                  `json:"actor,omitempty"`
	Target      string                  `json:"target"`
	Platform    string                  `json:"platform"`
	OS          string                  `json:"os"`
	Arch        string                  `json:"arch,omitempty"`
	Ctx         []byte                  `json:"ctx,omitempty"`
	Sidecars    map[string]BuildSidecar `json:"sidecars,omitempty"`
	UploadURL   string                  `json:"upload_url"`
	APIToken    string                  `json:"api_token,omitempty"`
	APIScopes   []string                `json:"api_scopes,omitempty"`
	Result      PostprocessInput        `json:"result"`
}

// PostprocessReply is the factory.postprocess reply payload: the task's final
// status and optional replacements or clears for exit, output, data and files.
type PostprocessReply struct {
	OK        bool            `json:"ok"`
	Err       string          `json:"err,omitempty"`
	Exit      *int64          `json:"exit,omitempty"`
	ClearExit bool            `json:"clear_exit,omitempty"`
	Out       []byte          `json:"out,omitempty"`
	OutFile   string          `json:"out_file,omitempty"`
	ClearOut  bool            `json:"clear_out,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
	DataFile  string          `json:"data_file,omitempty"`
	ClearData bool            `json:"clear_data,omitempty"`
	// Files, when non-nil, sets the task's result files (each a UUID from
	// Result.Files or put at UploadURL); empty slice clears all files, nil
	// keeps Result.Files as they came.
	Files *[]string `json:"files,omitempty"`
}

// Validate checks a PreprocessRequest's fields, files and credentials.
func (r PreprocessRequest) Validate() error {
	if err := validateProcessHeader(r.TaskID, r.SessionID, r.BuildID, r.Deadline, r.Command, r.Target, r.Platform, r.OS, r.UploadURL); err != nil {
		return err
	}
	if err := validateTaskAPI(r.OperationID, r.APIToken, r.APIScopes); err != nil {
		return err
	}
	for id, f := range r.Files {
		if f.ID != id {
			return fmt.Errorf("files[%q]: id %q does not match key", id, f.ID)
		}
		if err := validateTaskFile(f); err != nil {
			return fmt.Errorf("files[%q]: %w", id, err)
		}
	}
	if len(r.Credentials) > MaxGivenCredentials {
		return fmt.Errorf("credentials: %d given, %d at most", len(r.Credentials), MaxGivenCredentials)
	}
	for id, c := range r.Credentials {
		if c.ID != id {
			return fmt.Errorf("credentials[%q]: id %q does not match key", id, c.ID)
		}
		if err := c.Validate(); err != nil {
			return fmt.Errorf("credentials[%q]: %w", id, err)
		}
	}
	return nil
}

// ValidateFor checks r against s: the command must declare Preprocess, its
// args must fit the command's params, and any file or credential arg must be
// present in Files or Credentials.
func (r PreprocessRequest) ValidateFor(s BuildSchema) error {
	if err := r.Validate(); err != nil {
		return err
	}
	c, ok := s.Command(r.Command)
	if !ok {
		return fmt.Errorf("command %q is not a command of this factory", r.Command)
	}
	if !c.Preprocess {
		return fmt.Errorf("command %q does not declare preprocess", r.Command)
	}
	if problems := ValidateFieldValues(c.Params, r.Args); problems != nil {
		return fmt.Errorf("args: %s", formatProblems(problems))
	}
	for _, p := range c.Params {
		switch {
		case isCredentialField(p.Type):
			if _, err := FieldCredentials(p, r.Args[p.Key], r.Credentials); err != nil {
				return fmt.Errorf("args: %s: %w", p.Key, err)
			}
		case p.Type == FieldFile:
			id, ok := r.Args[p.Key].(string)
			if !ok || id == "" {
				continue
			}
			f, ok := r.Files[id]
			if !ok {
				return fmt.Errorf("args: %s: file %q is not in files", p.Key, id)
			}
			if p.MaxSize > 0 && f.Size > p.MaxSize {
				return fmt.Errorf("args: %s: file %q is %d bytes, max_size is %d", p.Key, id, f.Size, p.MaxSize)
			}
		}
	}
	return nil
}

// Validate checks a PreprocessReply by itself.
func (r PreprocessReply) Validate() error {
	if len(r.Ctx) > MaxProcessCtx {
		return fmt.Errorf("ctx longer than %d bytes", MaxProcessCtx)
	}
	return nil
}

// ValidateFor checks r against the command c it preprocesses: c must declare
// Preprocess, Ctx is allowed only when c declares Postprocess, and wire args
// must fit c.EffectiveWireParams().
func (r PreprocessReply) ValidateFor(c BuildCommand) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if !c.Preprocess {
		return fmt.Errorf("command %q does not declare preprocess", c.ID)
	}
	if len(r.Ctx) > 0 && !c.Postprocess {
		return fmt.Errorf("ctx: command %q does not declare postprocess", c.ID)
	}
	if len(c.WireParams) == 0 && r.Args == nil {
		return nil
	}
	if _, problems := TaskArgs(c.EffectiveWireParams(), r.Args); problems != nil {
		return fmt.Errorf("args: %s", formatProblems(problems))
	}
	return nil
}

// Validate checks a PostprocessInput's fields, inline/link exclusivity and
// files.
func (p PostprocessInput) Validate() error {
	switch {
	case len(p.Out) > 0 && p.OutURL != "":
		return fmt.Errorf("out comes inline or by link, not both")
	case len(p.Data) > 0 && p.DataURL != "":
		return fmt.Errorf("data comes inline or by link, not both")
	case len(p.Out) > MaxProcessInline:
		return fmt.Errorf("out inline is %d bytes at most: larger, by out_url", MaxProcessInline)
	case len(p.Data) > MaxProcessInline:
		return fmt.Errorf("data inline is %d bytes at most: larger, by data_url", MaxProcessInline)
	case p.OutURL != "" && !IsLink(p.OutURL):
		return fmt.Errorf("out_url must be a link")
	case p.DataURL != "" && !IsLink(p.DataURL):
		return fmt.Errorf("data_url must be a link")
	case len(p.Data) > 0 && !json.Valid(p.Data):
		return fmt.Errorf("data must be valid JSON")
	}
	for i, f := range p.Files {
		if err := validateTaskFile(f); err != nil {
			return fmt.Errorf("files[%d]: %w", i, err)
		}
	}
	return nil
}

// Validate checks a PostprocessRequest's fields, ctx size and result input.
func (r PostprocessRequest) Validate() error {
	if err := validateProcessHeader(r.TaskID, r.SessionID, r.BuildID, r.Deadline, r.Command, r.Target, r.Platform, r.OS, r.UploadURL); err != nil {
		return err
	}
	if err := validateTaskAPI(r.OperationID, r.APIToken, r.APIScopes); err != nil {
		return err
	}
	if len(r.Ctx) > MaxProcessCtx {
		return fmt.Errorf("ctx longer than %d bytes", MaxProcessCtx)
	}
	if err := r.Result.Validate(); err != nil {
		return fmt.Errorf("result: %w", err)
	}
	return nil
}

// ValidateFor checks r against s: the command must declare Postprocess.
func (r PostprocessRequest) ValidateFor(s BuildSchema) error {
	if err := r.Validate(); err != nil {
		return err
	}
	c, ok := s.Command(r.Command)
	if !ok {
		return fmt.Errorf("command %q is not a command of this factory", r.Command)
	}
	if !c.Postprocess {
		return fmt.Errorf("command %q does not declare postprocess", r.Command)
	}
	return nil
}

// Validate checks a PostprocessReply's fields, mutual-exclusion rules and
// limits.
func (r PostprocessReply) Validate() error {
	switch {
	case r.OK && r.Err != "":
		return fmt.Errorf("an ok reply says no err")
	case !r.OK && r.Err == "":
		return fmt.Errorf("a reply that is not ok says why (err)")
	case r.Exit != nil && r.ClearExit:
		return fmt.Errorf("exit and clear_exit cannot both be set")
	}
	if err := checkProcessErr(r.Err); err != nil {
		return err
	}
	outModes := 0
	if len(r.Out) > 0 {
		outModes++
	}
	if r.OutFile != "" {
		outModes++
	}
	if r.ClearOut {
		outModes++
	}
	if outModes > 1 {
		return fmt.Errorf("out, out_file and clear_out are mutually exclusive")
	}
	switch {
	case len(r.Out) > MaxProcessInline:
		return fmt.Errorf("out inline is %d bytes at most: larger, as a file the factory put (out_file)", MaxProcessInline)
	case r.OutFile != "" && !syncIDPattern.MatchString(r.OutFile):
		return fmt.Errorf("out_file must be a lowercase UUID")
	}
	dataModes := 0
	if len(r.Data) > 0 {
		dataModes++
	}
	if r.DataFile != "" {
		dataModes++
	}
	if r.ClearData {
		dataModes++
	}
	if dataModes > 1 {
		return fmt.Errorf("data, data_file and clear_data are mutually exclusive")
	}
	switch {
	case len(r.Data) > MaxProcessInline:
		return fmt.Errorf("data inline is %d bytes at most: larger, as a file the factory put (data_file)", MaxProcessInline)
	case len(r.Data) > 0 && !isJSONObject(r.Data):
		return fmt.Errorf("data must be a JSON object")
	case r.DataFile != "" && !syncIDPattern.MatchString(r.DataFile):
		return fmt.Errorf("data_file must be a lowercase UUID")
	}
	if r.Files != nil {
		if len(*r.Files) > MaxProcessFiles {
			return fmt.Errorf("files: %d given, %d at most", len(*r.Files), MaxProcessFiles)
		}
		for i, id := range *r.Files {
			if !syncIDPattern.MatchString(id) {
				return fmt.Errorf("files[%d]: must be a lowercase UUID", i)
			}
			if slices.Contains((*r.Files)[:i], id) {
				return fmt.Errorf("files[%d]: %q is listed twice", i, id)
			}
		}
	}
	return nil
}

func validateProcessHeader(taskID, sessionID, buildID string, deadline time.Time, command, target, platform, osName, uploadURL string) error {
	switch {
	case !syncIDPattern.MatchString(taskID):
		return fmt.Errorf("task_id must be a lowercase UUID")
	case !syncIDPattern.MatchString(sessionID):
		return fmt.Errorf("session_id must be a lowercase UUID")
	case deadline.IsZero():
		return fmt.Errorf("deadline is required")
	case !commandIDPattern.MatchString(command):
		return fmt.Errorf("command must match %s", commandIDPattern)
	case !targetIDPattern.MatchString(target):
		return fmt.Errorf("target must match %s", targetIDPattern)
	case !platformPattern.MatchString(platform):
		return fmt.Errorf("platform must be os/arch (%s)", platformPattern)
	case osName == "":
		return fmt.Errorf("os is required: the one the session's minion gave in its hello")
	case !IsLink(uploadURL):
		return fmt.Errorf("upload_url must be a link")
	}
	return validateBuildID(buildID)
}

func checkProcessErr(s string) error {
	if s == "" {
		return nil
	}
	if len(s) > MaxProcessErr {
		return fmt.Errorf("err is %d bytes at most", MaxProcessErr)
	}
	return checkComposeText("err", s, false)
}

func formatProblems(problems map[string]string) string {
	keys := make([]string, 0, len(problems))
	for k := range problems {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s: %s", k, problems[k])
	}
	return strings.Join(parts, "; ")
}

// validateTaskProcessing checks a command's preprocess, postprocess and
// wire_params declarations. Numbering of Params vs WireParams is checked in
// validateCommandNumbers.
func validateTaskProcessing(c BuildCommand) error {
	if !c.Preprocess && !c.Postprocess {
		if len(c.WireParams) > 0 {
			return fmt.Errorf("wire_params: only a command with preprocess declares wire_params")
		}
		return nil
	}
	if len(c.WireParams) > 0 && !c.Preprocess {
		return fmt.Errorf("wire_params: requires preprocess")
	}
	if c.Composite {
		return fmt.Errorf("a command is either composite or uses preprocess/postprocess, not both")
	}
	if IsTunnelAction(c.Action) || IsDelegateAction(c.Action) || len(c.Opens) > 0 || len(c.Serves) > 0 {
		return fmt.Errorf("a tunnel or delegate command does not use preprocess or postprocess")
	}
	if c.Postprocess {
		switch {
		case c.Action == ActionStreamFile || c.Result == ResultFileStream:
			return fmt.Errorf("postprocess does not apply to stream_file commands")
		case c.Result == ResultEventSequence:
			return fmt.Errorf("postprocess does not apply to event_sequence commands")
		case c.Result == ResultMediaStream:
			return fmt.Errorf("postprocess does not apply to media_stream commands")
		}
	}
	if len(c.WireParams) == 0 {
		return nil
	}
	if len(c.WireParams) > MaxCommandParams {
		return fmt.Errorf("too many wire_params (%d > %d)", len(c.WireParams), MaxCommandParams)
	}
	for _, p := range c.Params {
		if p.Type == FieldStream {
			return fmt.Errorf("param %q: a command with wire_params takes no stream", p.Key)
		}
	}
	keys := make(map[string]bool, len(c.WireParams))
	files := 0
	for _, p := range c.WireParams {
		if p.Type == FieldStream {
			return fmt.Errorf("wire_param %q: wire_params takes no stream", p.Key)
		}
		if p.When != nil {
			return fmt.Errorf("wire_param %q: wire_params takes no when condition", p.Key)
		}
		p.Num = 0 // validateCommandNumbers checks it
		if err := checkCommandParam(p); err != nil {
			return fmt.Errorf("wire_param %q: %w", p.Key, err)
		}
		if keys[p.Key] {
			return fmt.Errorf("duplicate wire_param %q", p.Key)
		}
		keys[p.Key] = true
		if p.Type == FieldFile {
			if files++; files > 1 {
				return fmt.Errorf("wire_param %q: wire_params takes one file param at most", p.Key)
			}
		}
	}
	return nil
}
