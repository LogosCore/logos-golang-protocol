package protocol

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The examples of the Task Processing page (docs:
// contracts/task-processing.md), verbatim: a command with preprocess,
// postprocess and wire_params, a preprocess call and reply, and a postprocess
// call and reply.
const (
	docProcessCommand = `{
  "id": "run-object",
  "op": 52,
  "label": "Run an object file",
  "preprocess": true,
  "postprocess": true,
  "result": "table",
  "params": [
    { "key": "object", "type": "file", "label": "Object file", "required": true, "accept": [".o", ".obj"] },
    { "key": "entry", "type": "string", "label": "Entry function", "default": "go" },
    { "key": "args", "type": "string_list", "label": "Arguments" }
  ],
  "wire_params": [
    { "key": "pack", "num": 1, "type": "file", "label": "Packed payload", "required": true }
  ]
}`

	docPreprocessRequest = `{
  "task_id": "7c9e6679-7425-40de-944b-e07fc1f90ae7",
  "session_id": "1b4e28ba-2fa1-41d2-883f-0016d3cca427",
  "build_id": "5b0c4f6e-8a1d-4c2b-9e7f-3d2a1b0c9e8f",
  "deadline": "2026-11-20T14:30:10Z",
  "command": "run-object",
  "args": {
    "object": "a3f1c8d0-6b2e-4f9a-8c1d-2e3f4a5b6c7d",
    "entry": "go",
    "args": ["whoami", "/all"]
  },
  "actor": { "type": "user", "id": "f140266c-…", "name": "admin" },
  "target": "agent",
  "platform": "windows/amd64",
  "os": "windows",
  "arch": "amd64",
  "files": {
    "a3f1c8d0-6b2e-4f9a-8c1d-2e3f4a5b6c7d": {
      "id": "a3f1c8d0-6b2e-4f9a-8c1d-2e3f4a5b6c7d",
      "name": "whoami.x64.o",
      "size": 14896,
      "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      "url": "/api/factory/tasks/7c9e6679-7425-40de-944b-e07fc1f90ae7/files/a3f1c8d0-6b2e-4f9a-8c1d-2e3f4a5b6c7d?expires=1795185070&sig=…"
    }
  },
  "upload_url": "/api/factory/tasks/7c9e6679-7425-40de-944b-e07fc1f90ae7/files?expires=1795185070&sig=…"
}`

	docPreprocessReply = `{
  "args": {
    "pack": "d4f9a1c2-5b3e-4c7d-8e9f-0a1b2c3d4e5f"
  },
  "ctx": "eyJzeW1ib2xzIjp7IjEiOiJHZXRVc2VyTmFtZVcifX0="
}`

	docPostprocessRequest = `{
  "task_id": "7c9e6679-7425-40de-944b-e07fc1f90ae7",
  "session_id": "1b4e28ba-2fa1-41d2-883f-0016d3cca427",
  "build_id": "5b0c4f6e-8a1d-4c2b-9e7f-3d2a1b0c9e8f",
  "deadline": "2026-11-20T14:30:25Z",
  "command": "run-object",
  "args": {
    "object": "a3f1c8d0-6b2e-4f9a-8c1d-2e3f4a5b6c7d",
    "entry": "go",
    "args": ["whoami", "/all"]
  },
  "wire_args": {
    "pack": "d4f9a1c2-5b3e-4c7d-8e9f-0a1b2c3d4e5f"
  },
  "actor": { "type": "user", "id": "f140266c-…", "name": "admin" },
  "target": "agent",
  "platform": "windows/amd64",
  "os": "windows",
  "arch": "amd64",
  "ctx": "eyJzeW1ib2xzIjp7IjEiOiJHZXRVc2VyTmFtZVcifX0=",
  "upload_url": "/api/factory/tasks/7c9e6679-7425-40de-944b-e07fc1f90ae7/files?expires=1795185085&sig=…",
  "result": {
    "ok": true,
    "out": "AQAAAAVhbGljZQAAAARXSFNH",
    "truncated": false,
    "incomplete": false
  }
}`

	docPostprocessReply = `{
  "ok": true,
  "clear_out": true,
  "data": {
    "columns": ["User Name", "Domain"],
    "rows": [["alice", "WHSG"]]
  }
}`
)

func processSchema(t *testing.T) BuildSchema {
	t.Helper()
	s := exampleBuildSchema(t)
	var cmd BuildCommand
	decodeDoc(t, docProcessCommand, &cmd)
	return withCommand(s, cmd)
}

func TestTaskProcessingDocExamples(t *testing.T) {
	s := processSchema(t)
	if err := ValidateBuildSchema(s); err != nil {
		t.Fatalf("schema with doc command: %v", err)
	}
	cmd, ok := s.Command("run-object")
	if !ok {
		t.Fatal("run-object command missing")
	}
	if len(cmd.EffectiveWireParams()) != 1 || cmd.EffectiveWireParams()[0].Key != "pack" {
		t.Fatalf("EffectiveWireParams = %+v", cmd.EffectiveWireParams())
	}

	var preReq PreprocessRequest
	decodeDoc(t, docPreprocessRequest, &preReq)
	if err := preReq.ValidateFor(s); err != nil {
		t.Fatalf("docPreprocessRequest: %v", err)
	}

	var preRep PreprocessReply
	decodeDoc(t, docPreprocessReply, &preRep)
	if err := preRep.ValidateFor(cmd); err != nil {
		t.Fatalf("docPreprocessReply: %v", err)
	}

	var postReq PostprocessRequest
	decodeDoc(t, docPostprocessRequest, &postReq)
	if err := postReq.ValidateFor(s); err != nil {
		t.Fatalf("docPostprocessRequest: %v", err)
	}

	var postRep PostprocessReply
	decodeDoc(t, docPostprocessReply, &postRep)
	if err := postRep.Validate(); err != nil {
		t.Fatalf("docPostprocessReply: %v", err)
	}
}

func TestBuildCommandTaskProcessingValidation(t *testing.T) {
	base := exampleBuildSchema(t)
	packParam := FieldSpec{Key: "pack", Num: 1, Type: FieldFile, Required: true}
	strParam := FieldSpec{Key: "cmd", Num: 1, Type: FieldString, Required: true}

	t.Run("valid preprocess-only without wire_params", func(t *testing.T) {
		s := withCommand(base, BuildCommand{
			ID: "exec", Op: 50, Preprocess: true, Params: []FieldSpec{strParam},
		})
		if err := ValidateBuildSchema(s); err != nil {
			t.Fatal(err)
		}
		c, _ := s.Command("exec")
		if len(c.EffectiveWireParams()) != 1 || c.EffectiveWireParams()[0].Key != "cmd" {
			t.Fatalf("EffectiveWireParams = %+v", c.EffectiveWireParams())
		}
	})

	t.Run("valid postprocess-only", func(t *testing.T) {
		s := withCommand(base, BuildCommand{
			ID: "inspect", Op: 51, Postprocess: true, Result: ResultTable, Params: []FieldSpec{strParam},
		})
		if err := ValidateBuildSchema(s); err != nil {
			t.Fatal(err)
		}
	})

	cases := []struct {
		name string
		cmd  BuildCommand
		want string
	}{
		{
			name: "wire_params without preprocess or postprocess",
			cmd:  BuildCommand{ID: "x", Op: 50, WireParams: []FieldSpec{packParam}},
			want: "only a command with preprocess",
		},
		{
			name: "wire_params with postprocess only",
			cmd:  BuildCommand{ID: "x", Op: 50, Postprocess: true, WireParams: []FieldSpec{packParam}},
			want: "requires preprocess",
		},
		{
			name: "composite with preprocess",
			cmd:  BuildCommand{ID: "x", Op: 50, Composite: true, Uses: []string{"shell"}, Preprocess: true, Params: []FieldSpec{strParam}},
			want: "either composite or uses preprocess/postprocess",
		},
		{
			name: "composite with postprocess",
			cmd:  BuildCommand{ID: "x", Op: 50, Composite: true, Uses: []string{"shell"}, Postprocess: true, Params: []FieldSpec{strParam}},
			want: "either composite or uses preprocess/postprocess",
		},
		{
			name: "missing op",
			cmd:  BuildCommand{ID: "x", Preprocess: true, Params: []FieldSpec{strParam}},
			want: "op must be 1 to",
		},
		{
			name: "tunnel action with preprocess",
			cmd:  BuildCommand{ID: "x", Op: 50, Action: ActionTunnel, Preprocess: true},
			want: "tunnel or delegate",
		},
		{
			name: "delegate action with postprocess",
			cmd: BuildCommand{
				ID: "x", Op: 50, Action: ActionDelegate, Postprocess: true,
				Kinds:  []string{KindReversePersistent},
				Serves: []ChannelVersions{{ModuleName: "http", Versions: []int{3}, Kinds: []string{KindBindCall}}},
			},
			want: "tunnel or delegate",
		},
		{
			name: "stream_file with postprocess",
			cmd: BuildCommand{
				ID: "x", Op: 50, Action: ActionStreamFile, Result: ResultFileStream, Postprocess: true,
				Params: []FieldSpec{
					{Key: "path", Num: 1, Type: FieldString, Required: true},
					{Key: ParamMaxRate, Num: 2, Type: FieldBytes},
				},
			},
			want: "stream_file",
		},
		{
			name: "event_sequence with postprocess",
			cmd:  BuildCommand{ID: "x", Op: 50, Result: ResultEventSequence, Postprocess: true},
			want: "event_sequence",
		},
		{
			name: "media_stream with postprocess",
			cmd:  BuildCommand{ID: "x", Op: 50, Result: ResultMediaStream, Postprocess: true},
			want: "media_stream",
		},
		{
			name: "numbered params when wire_params present",
			cmd: BuildCommand{
				ID: "x", Op: 50, Preprocess: true,
				Params:     []FieldSpec{{Key: "in", Num: 1, Type: FieldString}},
				WireParams: []FieldSpec{packParam},
			},
			want: "numbers wire_params, not params",
		},
		{
			name: "unnumbered wire_param",
			cmd: BuildCommand{
				ID: "x", Op: 50, Preprocess: true,
				Params:     []FieldSpec{{Key: "in", Type: FieldString}},
				WireParams: []FieldSpec{{Key: "pack", Type: FieldFile}},
			},
			want: `wire_param "pack": num must be 1 to`,
		},
		{
			name: "duplicate wire_param num",
			cmd: BuildCommand{
				ID: "x", Op: 50, Preprocess: true,
				WireParams: []FieldSpec{
					{Key: "a", Num: 1, Type: FieldString},
					{Key: "b", Num: 1, Type: FieldString},
				},
			},
			want: `wire_param "b": num 1 is "a"'s`,
		},
		{
			name: "duplicate wire_param key",
			cmd: BuildCommand{
				ID: "x", Op: 50, Preprocess: true,
				WireParams: []FieldSpec{
					{Key: "a", Num: 1, Type: FieldString},
					{Key: "a", Num: 2, Type: FieldString},
				},
			},
			want: `duplicate wire_param "a"`,
		},
		{
			name: "stream param in params with wire_params",
			cmd: BuildCommand{
				ID: "x", Op: 50, Preprocess: true,
				Params:     []FieldSpec{{Key: "s", Type: FieldStream}},
				WireParams: []FieldSpec{packParam},
			},
			want: "takes no stream",
		},
		{
			name: "stream param in wire_params",
			cmd: BuildCommand{
				ID: "x", Op: 50, Preprocess: true,
				WireParams: []FieldSpec{{Key: "s", Num: 1, Type: FieldStream}},
			},
			want: "wire_params takes no stream",
		},
		{
			name: "when condition in wire_params",
			cmd: BuildCommand{
				ID: "x", Op: 50, Preprocess: true,
				WireParams: []FieldSpec{
					{Key: "mode", Num: 1, Type: FieldEnum, Options: []EnumOption{{Value: "a"}}},
					{Key: "opt", Num: 2, Type: FieldString, When: &FieldCondition{Key: "mode", Values: []string{"a"}}},
				},
			},
			want: "wire_params takes no when condition",
		},
		{
			name: "two files in wire_params",
			cmd: BuildCommand{
				ID: "x", Op: 50, Preprocess: true,
				WireParams: []FieldSpec{
					{Key: "f1", Num: 1, Type: FieldFile},
					{Key: "f2", Num: 2, Type: FieldFile},
				},
			},
			want: "one file param at most",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateBuildSchema(withCommand(base, tc.cmd))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestPreprocessValidation(t *testing.T) {
	s := processSchema(t)
	cmd, _ := s.Command("run-object")

	var req PreprocessRequest
	decodeDoc(t, docPreprocessRequest, &req)

	t.Run("missing file in files map", func(t *testing.T) {
		bad := req
		bad.Files = nil
		if err := bad.ValidateFor(s); err == nil || !strings.Contains(err.Error(), "not in files") {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("command without preprocess", func(t *testing.T) {
		bad := req
		bad.Command = "shell"
		if err := bad.ValidateFor(s); err == nil || !strings.Contains(err.Error(), "does not declare preprocess") {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("credentials checked", func(t *testing.T) {
		credCmd := BuildCommand{
			ID: "auth-run", Op: 53, Preprocess: true,
			Params: []FieldSpec{{Key: "cred", Num: 1, Type: FieldCredential, Required: true}},
		}
		sc := withCommand(s, credCmd)
		creq := req
		creq.Command = "auth-run"
		creq.Files = nil
		creq.Args = map[string]any{"cred": "c1"}
		creq.Credentials = map[string]Credential{
			"c1": {ID: "c1", Name: "alice", Type: CredentialTypePlaintext, Password: "pw"},
		}
		if err := creq.ValidateFor(sc); err != nil {
			t.Fatalf("valid cred request failed: %v", err)
		}
		creq.Credentials = nil
		if err := creq.ValidateFor(sc); err == nil {
			t.Fatal("expected missing credential error")
		}
	})

	t.Run("reply ctx rejected when postprocess is false", func(t *testing.T) {
		preOnly := BuildCommand{
			ID: "pre-only", Op: 54, Preprocess: true,
			Params: []FieldSpec{{Key: "cmd", Num: 1, Type: FieldString, Required: true}},
		}
		rep := PreprocessReply{Ctx: []byte("abc")}
		if err := rep.ValidateFor(preOnly); err == nil || !strings.Contains(err.Error(), "does not declare postprocess") {
			t.Fatalf("got %v", err)
		}
		// Nil args with no wire_params is allowed (passthrough).
		if err := (PreprocessReply{}).ValidateFor(preOnly); err != nil {
			t.Fatalf("passthrough reply failed: %v", err)
		}
	})

	t.Run("reply missing required wire_param", func(t *testing.T) {
		rep := PreprocessReply{Args: map[string]any{}}
		if err := rep.ValidateFor(cmd); err == nil || !strings.Contains(err.Error(), "pack") {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("reply ctx over limit", func(t *testing.T) {
		rep := PreprocessReply{Args: map[string]any{"pack": "id"}, Ctx: make([]byte, MaxProcessCtx+1)}
		if err := rep.ValidateFor(cmd); err == nil || !strings.Contains(err.Error(), "ctx longer than") {
			t.Fatalf("got %v", err)
		}
	})
}

func TestPostprocessValidation(t *testing.T) {
	s := processSchema(t)

	var req PostprocessRequest
	decodeDoc(t, docPostprocessRequest, &req)

	t.Run("request validation errors", func(t *testing.T) {
		bad := req
		bad.Command = "shell"
		if err := bad.ValidateFor(s); err == nil || !strings.Contains(err.Error(), "does not declare postprocess") {
			t.Fatalf("got %v", err)
		}

		bad = req
		bad.Result.OutURL = "/api/factory/tasks/7c9e6679-7425-40de-944b-e07fc1f90ae7/out?sig=x"
		if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "not both") {
			t.Fatalf("got %v", err)
		}

		bad = req
		bad.Result.Out = make([]byte, MaxProcessInline+1)
		if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "out_url") {
			t.Fatalf("got %v", err)
		}

		// Array JSON in PostprocessInput.Data is valid (multi-part raw maps).
		arr := req
		arr.Result.Data = json.RawMessage(`[{"a":1},{"a":2}]`)
		if err := arr.Validate(); err != nil {
			t.Fatalf("array data should be valid: %v", err)
		}
	})

	t.Run("reply validation", func(t *testing.T) {
		// Pass-through OK
		if err := (PostprocessReply{OK: true}).Validate(); err != nil {
			t.Fatal(err)
		}
		// Pass-through failure
		if err := (PostprocessReply{OK: false, Err: "access denied"}).Validate(); err != nil {
			t.Fatal(err)
		}
		// Empty files clears all files
		empty := []string{}
		if err := (PostprocessReply{OK: true, Files: &empty}).Validate(); err != nil {
			t.Fatal(err)
		}
		// Explicit files list
		one := []string{"e1a2b3c4-5d6e-4f7a-8b9c-0d1e2f3a4b5c"}
		if err := (PostprocessReply{OK: true, Files: &one}).Validate(); err != nil {
			t.Fatal(err)
		}

		exit0 := int64(0)
		dup := []string{"e1a2b3c4-5d6e-4f7a-8b9c-0d1e2f3a4b5c", "e1a2b3c4-5d6e-4f7a-8b9c-0d1e2f3a4b5c"}
		badUUID := []string{"not-a-uuid"}
		cases := []struct {
			name string
			rep  PostprocessReply
			want string
		}{
			{"ok with err", PostprocessReply{OK: true, Err: "boom"}, "no err"},
			{"not ok without err", PostprocessReply{OK: false}, "says why"},
			{"exit and clear_exit", PostprocessReply{OK: true, Exit: &exit0, ClearExit: true}, "clear_exit"},
			{"out and clear_out", PostprocessReply{OK: true, Out: []byte("hi"), ClearOut: true}, "mutually exclusive"},
			{"out_file not uuid", PostprocessReply{OK: true, OutFile: "nope"}, "lowercase UUID"},
			{"out over inline limit", PostprocessReply{OK: true, Out: make([]byte, MaxProcessInline+1)}, "out_file"},
			{"data and data_file", PostprocessReply{OK: true, Data: json.RawMessage(`{"a":1}`), DataFile: "e1a2b3c4-5d6e-4f7a-8b9c-0d1e2f3a4b5c"}, "mutually exclusive"},
			{"data not object", PostprocessReply{OK: true, Data: json.RawMessage(`[1,2]`)}, "JSON object"},
			{"duplicate files", PostprocessReply{OK: true, Files: &dup}, "listed twice"},
			{"bad file uuid", PostprocessReply{OK: true, Files: &badUUID}, "lowercase UUID"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := tc.rep.Validate()
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("got %v, want substring %q", err, tc.want)
				}
			})
		}
	})

	t.Run("header checks", func(t *testing.T) {
		bad := req
		bad.Deadline = time.Time{}
		if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "deadline") {
			t.Fatalf("got %v", err)
		}
	})
}
