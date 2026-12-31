package protocol

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestAPIScopesValidationAndExpansion(t *testing.T) {
	all := []string{
		ScopeSessionRead, ScopeBuildRead,
		ScopeMachinesRead, ScopeMachinesWrite,
		ScopeCredentialsRead, ScopeCredentialsWrite,
		ScopeHashesRead, ScopeHashesWrite,
		ScopeWikiRead, ScopeWikiWrite,
		ScopeTasksRead, ScopeTasksWrite,
		ScopeTimelineRead, ScopeTimelineWrite,
		ScopeFilesRead, ScopeFilesWrite,
		ScopeDistributionRead, ScopeDistributionWrite,
	}
	for _, s := range all {
		if !KnownAPIScope(s) {
			t.Fatalf("KnownAPIScope(%q) = false", s)
		}
	}
	if KnownAPIScope("minions:write") {
		t.Fatal("KnownAPIScope accepted unknown scope")
	}
	if err := ValidateAPIScopes(all); err != nil {
		t.Fatalf("ValidateAPIScopes(all): %v", err)
	}
	if err := ValidateAPIScopes([]string{ScopeMachinesRead, ScopeMachinesRead}); err == nil {
		t.Fatal("expected duplicate scope error")
	}
	if err := ValidateAPIScopes([]string{"unknown:read"}); err == nil {
		t.Fatal("expected unknown scope error")
	}

	expanded := ExpandAPIScopes([]string{ScopeWikiWrite, ScopeMachinesRead, ScopeWikiRead, ScopeDistributionWrite})
	wantExpanded := []string{ScopeMachinesRead, ScopeWikiRead, ScopeWikiWrite, ScopeDistributionRead, ScopeDistributionWrite}
	if strings.Join(expanded, ",") != strings.Join(wantExpanded, ",") {
		t.Fatalf("ExpandAPIScopes = %v, want %v", expanded, wantExpanded)
	}

	ro := ReadOnlyAPIScopes([]string{ScopeWikiWrite, ScopeSessionRead, ScopeCredentialsWrite, ScopeDistributionWrite})
	wantRO := []string{ScopeSessionRead, ScopeCredentialsRead, ScopeWikiRead, ScopeDistributionRead}
	if strings.Join(ro, ",") != strings.Join(wantRO, ",") {
		t.Fatalf("ReadOnlyAPIScopes = %v, want %v", ro, wantRO)
	}
	if got := ReadOnlyAPIScopes(nil); got != nil {
		t.Fatalf("ReadOnlyAPIScopes(nil) = %v, want nil", got)
	}
}

func TestBuildSchemaAPIScopesValidation(t *testing.T) {
	base := func(cmd BuildCommand) BuildSchema {
		return BuildSchema{
			SchemaVersion: BuildSchemaV3,
			Version:       1,
			Channels:      []BuildChannel{{ModuleName: "http", Num: 1, Versions: []int{3}, Kinds: []BuildKind{{Kind: KindReverseCall}}}},
			Targets:       []BuildTarget{{ID: "linux", Label: "Linux", Format: "elf", Platforms: []string{"linux/amd64"}}},
			Commands: []BuildCommand{
				{ID: "ping", Op: 1, Label: "Ping"},
				cmd,
			},
		}
	}

	// Plain command cannot declare api_scopes.
	if err := ValidateBuildSchema(base(BuildCommand{
		ID: "plain", Op: 2, Label: "Plain", APIScopes: []string{ScopeMachinesWrite},
	})); err == nil {
		t.Fatal("expected error for api_scopes on plain command")
	}

	// Valid on postprocess, preprocess, composite, and factory command.
	for _, cmd := range []BuildCommand{
		{ID: "pp", Op: 2, Label: "Post", Postprocess: true, APIScopes: []string{ScopeMachinesWrite, ScopeWikiWrite}},
		{ID: "pre", Op: 2, Label: "Pre", Preprocess: true, APIScopes: []string{ScopeCredentialsRead}},
		{ID: "comp", Op: 2, Label: "Comp", Composite: true, Uses: []string{"ping"}, APIScopes: []string{ScopeSessionRead}},
	} {
		if err := ValidateBuildSchema(base(cmd)); err != nil {
			t.Fatalf("expected valid schema for %s: %v", cmd.ID, err)
		}
	}

	// FactoryCommand with valid and invalid api_scopes.
	sc := base(BuildCommand{ID: "noop", Op: 2, Label: "Noop"})
	sc.FactoryCommands = []FactoryCommand{{ID: "fc", Label: "FC", APIScopes: []string{ScopeSessionRead, ScopeBuildRead}}}
	if err := ValidateBuildSchema(sc); err != nil {
		t.Fatalf("valid factory command api_scopes failed: %v", err)
	}
	sc.FactoryCommands[0].APIScopes = []string{"bad:scope"}
	if err := ValidateBuildSchema(sc); err == nil {
		t.Fatal("expected error for invalid factory command api_scopes")
	}
}

func TestUnifiedTaskRequestsWithAPIToken(t *testing.T) {
	opID := NewID()
	taskID := NewID()
	sessID := NewID()
	buildID := NewID()
	deadline := time.Now().Add(time.Minute)
	uploadURL := "/api/factory/tasks/" + taskID + "/files?expires=1795185085&sig=abc"

	// PreprocessRequest
	pre := PreprocessRequest{
		TaskID: taskID, OperationID: opID, SessionID: sessID, BuildID: buildID,
		Deadline: deadline, Command: "run", Target: "linux", Platform: "linux/amd64", OS: "linux",
		Actor:     &Actor{Type: "user", ID: NewID(), Name: "alice", Agent: &ActorAgent{ID: NewID(), Name: "Claude"}},
		UploadURL: uploadURL, APIToken: FactoryTaskTokenPrefix + "tok", APIScopes: []string{ScopeBuildRead},
	}
	if err := pre.Validate(); err != nil {
		t.Fatalf("PreprocessRequest.Validate: %v", err)
	}

	// Token without scopes or scopes without token must fail.
	preBad := pre
	preBad.APIScopes = nil
	if err := preBad.Validate(); err == nil {
		t.Fatal("expected error when api_token has no api_scopes")
	}
	preBad = pre
	preBad.APIToken = ""
	if err := preBad.Validate(); err == nil {
		t.Fatal("expected error when api_scopes has no api_token")
	}

	// PostprocessRequest
	post := PostprocessRequest{
		TaskID: taskID, OperationID: opID, SessionID: sessID, BuildID: buildID,
		Deadline: deadline, Command: "run", Target: "linux", Platform: "linux/amd64", OS: "linux",
		UploadURL: uploadURL, APIToken: FactoryTaskTokenPrefix + "tok", APIScopes: []string{ScopeMachinesRead, ScopeMachinesWrite},
		Result: PostprocessInput{OK: true},
	}
	if err := post.Validate(); err != nil {
		t.Fatalf("PostprocessRequest.Validate: %v", err)
	}

	// ComposeRequest
	comp := ComposeRequest{
		TaskID: taskID, OperationID: opID, SessionID: sessID, BuildID: buildID,
		Seq: 1, Event: ComposeStart, Deadline: deadline, Command: "archive",
		Target: "linux", Platform: "linux/amd64", OS: "linux", Arch: "amd64",
		Commands: []string{"ls"}, UploadURL: uploadURL,
		APIToken: FactoryTaskTokenPrefix + "tok", APIScopes: []string{ScopeWikiRead, ScopeWikiWrite},
	}
	if err := comp.Validate(); err != nil {
		t.Fatalf("ComposeRequest.Validate: %v", err)
	}

	// FactoryCommandRequest in slim unified header mode (omitting inline Session & Build).
	fc := FactoryCommandRequest{
		TaskID: taskID, OperationID: opID, SessionID: sessID, BuildID: buildID,
		Command: "whois", Target: "linux", Platform: "linux/amd64", OS: "linux", Arch: "amd64",
		UploadURL: uploadURL, APIToken: FactoryTaskTokenPrefix + "tok", APIScopes: []string{ScopeSessionRead},
	}
	if err := fc.Validate(); err != nil {
		t.Fatalf("slim FactoryCommandRequest.Validate: %v", err)
	}
	raw, err := json.Marshal(fc)
	if err != nil {
		t.Fatalf("marshal slim FactoryCommandRequest: %v", err)
	}
	if strings.Contains(string(raw), `"session":`) || strings.Contains(string(raw), `"build":`) {
		t.Fatalf("slim FactoryCommandRequest unexpectedly serialized inline session/build: %s", raw)
	}

	// BuildRecord snapshot when original build was deleted.
	snap := BuildRecord{
		BuildID:       buildID,
		Target:        "linux",
		Platform:      "linux/amd64",
		SchemaVersion: 1,
		BuildDeleted:  true,
		Commands:      []string{"ping"},
		Envelope:      EnvelopeCBOR,
	}
	if err := snap.Validate(); err != nil {
		t.Fatalf("deleted BuildRecord.Validate: %v", err)
	}
}
