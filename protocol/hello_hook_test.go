package protocol

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func helloHookBaseSchema() BuildSchema {
	return BuildSchema{
		SchemaVersion: BuildSchemaV3,
		Version:       1,
		Channels: []BuildChannel{{
			ModuleName: "http",
			Num:        1,
			Versions:   []int{1},
			Kinds:      []BuildKind{{Kind: KindReverseCall}},
		}},
		Targets: []BuildTarget{
			{ID: "win", Format: FormatEXE, Platforms: []string{"windows/amd64"}},
			{ID: "ps1", Format: FormatPS1, Platforms: []string{"windows/any"}},
		},
	}
}

func TestBuildHelloHookValidationAndResolution(t *testing.T) {
	s := helloHookBaseSchema()
	s.HelloHook = &BuildHelloHook{
		Required:  false,
		Rehello:   true,
		Timeout:   "7s",
		APIScopes: []string{ScopeMachinesWrite, ScopeTimelineWrite},
	}
	s.Targets[1].HelloHook = &BuildHelloHook{Enabled: Bool(false)}

	if err := ValidateBuildSchema(s); err != nil {
		t.Fatalf("valid schema rejected: %v", err)
	}
	if !s.HasHelloHook() {
		t.Fatal("HasHelloHook = false, want true")
	}

	winHook := s.TargetHelloHook(s.Targets[0])
	if winHook == nil || !winHook.IsEnabled() || !winHook.Rehello || winHook.CallTimeout() != 7*time.Second {
		t.Fatalf("TargetHelloHook(win) = %+v", winHook)
	}
	if ps1Hook := s.TargetHelloHook(s.Targets[1]); ps1Hook != nil {
		t.Fatalf("TargetHelloHook(ps1) = %+v, want nil (opted out)", ps1Hook)
	}

	// Target override replaces schema's hello_hook completely.
	s.Targets[0].HelloHook = &BuildHelloHook{Required: true}
	winHook = s.TargetHelloHook(s.Targets[0])
	if winHook == nil || !winHook.Required || winHook.Rehello || winHook.CallTimeout() != DefaultHelloHookTimeout || len(winHook.APIScopes) != 0 {
		t.Fatalf("TargetHelloHook(win override) = %+v", winHook)
	}

	// All targets opted out -> HasHelloHook is false.
	s.Targets[0].HelloHook = &BuildHelloHook{Enabled: Bool(false)}
	if s.HasHelloHook() {
		t.Fatal("HasHelloHook = true when all targets opted out")
	}
}

func TestBuildHelloHookInvalidDeclarations(t *testing.T) {
	cases := []struct {
		name string
		hook BuildHelloHook
	}{
		{"disabled with required", BuildHelloHook{Enabled: Bool(false), Required: true}},
		{"disabled with rehello", BuildHelloHook{Enabled: Bool(false), Rehello: true}},
		{"disabled with timeout", BuildHelloHook{Enabled: Bool(false), Timeout: "2s"}},
		{"disabled with scopes", BuildHelloHook{Enabled: Bool(false), APIScopes: []string{ScopeMachinesRead}}},
		{"timeout too short", BuildHelloHook{Timeout: "50ms"}},
		{"timeout too long", BuildHelloHook{Timeout: "31s"}},
		{"timeout bad duration", BuildHelloHook{Timeout: "notaduration"}},
		{"unknown api scope", BuildHelloHook{APIScopes: []string{"nope:read"}}},
		{"duplicate api scope", BuildHelloHook{APIScopes: []string{ScopeMachinesRead, ScopeMachinesRead}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := helloHookBaseSchema()
			s.HelloHook = &tc.hook
			if err := ValidateBuildSchema(s); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}

	// Pure-bundle schema refuses hello_hook.
	pureBundle := BuildSchema{
		SchemaVersion: BuildSchemaV3,
		Version:       1,
		HelloHook:     &BuildHelloHook{},
		Targets: []BuildTarget{{
			ID:        "zip",
			Kind:      BuildKindBundle,
			Format:    "zip",
			Platforms: []string{"any/any"},
			Inputs:    []BuildInput{{Key: "in", Label: "Input", Required: true}},
		}},
	}
	if err := ValidateBuildSchema(pureBundle); err == nil {
		t.Fatal("pure-bundle schema with hello_hook should fail")
	}

	// Bundle target in mixed schema refuses hello_hook.
	mixed := helloHookBaseSchema()
	mixed.Targets = append(mixed.Targets, BuildTarget{
		ID:        "zip",
		Kind:      BuildKindBundle,
		Format:    "zip",
		Platforms: []string{"any/any"},
		Inputs:    []BuildInput{{Key: "in", Label: "Input", Required: true}},
		HelloHook: &BuildHelloHook{},
	})
	if err := ValidateBuildSchema(mixed); err == nil {
		t.Fatal("bundle target with hello_hook should fail")
	}
}

func TestHelloResponseItemDataAndValidation(t *testing.T) {
	sid := make([]byte, 16)
	sid[0] = 0xab
	data := []byte{0x01, 0x02, 0x03, 0xff}

	item := HelloResponseItem{T: ItemHelloResponse, SID: sid, Data: data}
	if err := item.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	raw, err := MarshalCBOR(item)
	if err != nil {
		t.Fatalf("MarshalCBOR: %v", err)
	}
	var got HelloResponseItem
	if err := UnmarshalCBOR(raw, &got); err != nil {
		t.Fatalf("UnmarshalCBOR: %v", err)
	}
	if !bytes.Equal(got.SID, sid) || !bytes.Equal(got.Data, data) {
		t.Fatalf("CBOR round-trip mismatch: %+v", got)
	}

	// JSON envelope round-trip.
	env, ok := CoreEnvelope(EnvelopeJSON)
	if !ok {
		t.Fatal("CoreEnvelope(json) not found")
	}
	js, err := env.WriteItem(raw)
	if err != nil {
		t.Fatalf("WriteItem(json): %v", err)
	}
	back, err := env.ReadItem(js)
	if err != nil {
		t.Fatalf("ReadItem(json): %v", err)
	}
	var gotJSON HelloResponseItem
	if err := UnmarshalCBOR(back, &gotJSON); err != nil {
		t.Fatalf("UnmarshalCBOR after JSON: %v", err)
	}
	if !bytes.Equal(gotJSON.SID, sid) || !bytes.Equal(gotJSON.Data, data) {
		t.Fatalf("JSON envelope round-trip mismatch: %+v", gotJSON)
	}

	// Bounds.
	if err := (HelloResponseItem{T: ItemHelloResponse, SID: sid[:8]}).Validate(); err == nil {
		t.Fatal("short sid should fail")
	}
	if err := (HelloResponseItem{T: ItemHelloResponse, SID: sid, Data: make([]byte, MaxHelloResponseData+1)}).Validate(); err == nil {
		t.Fatal("oversized data should fail")
	}
}

func TestFactoryHelloRequestAndReplyValidation(t *testing.T) {
	req := FactoryHelloRequest{
		CallID:       "3f8a9c12-61b4-4d90-9c71-2a4e8b01f5d3",
		OperationID:  "6a1f3c0e-2d4b-4e8f-9a7c-5b3d1e0f2a9c",
		SessionID:    "1b4e28ba-2fa1-41d2-883f-0016d3cca427",
		BuildID:      "5b0c4f6e-8a1d-4c2b-9e7f-3d2a1b0c9e8f",
		Deadline:     time.Now().Add(5 * time.Second).UTC(),
		Event:        HelloHookEventOpen,
		Staged:       true,
		Target:       "win",
		Platform:     "windows/amd64",
		MaxDataBytes: MaxHelloResponseData,
		Hello:        FactoryHelloInfo{OS: "windows", Arch: "amd64"},
		APIScopes:    []string{ScopeMachinesRead, ScopeMachinesWrite},
	}
	if err := req.Validate(); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}

	b, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	var decoded FactoryHelloRequest
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatalf("unmarshal request: %v", err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("round-trip request invalid: %v", err)
	}

	badEvent := req
	badEvent.Event = "bogus"
	if err := badEvent.Validate(); err == nil {
		t.Fatal("bad event should fail")
	}

	badBudget := req
	badBudget.MaxDataBytes = MaxHelloResponseData + 1
	if err := badBudget.Validate(); err == nil {
		t.Fatal("oversized max_data_bytes should fail")
	}

	reply := FactoryHelloReply{Data: []byte("bootstrap")}
	if err := reply.Validate(16); err != nil {
		t.Fatalf("valid reply rejected: %v", err)
	}
	if err := reply.Validate(4); err == nil {
		t.Fatal("reply past maxDataBytes should fail")
	}
	if err := (FactoryHelloReply{Data: make([]byte, MaxHelloResponseData+1)}).Validate(0); err == nil {
		t.Fatal("reply past MaxHelloResponseData should fail")
	}
}
