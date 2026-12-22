package protocol

import (
	"strings"
	"testing"
	"time"
)

func samplePureBundleSchema() BuildSchema {
	return BuildSchema{
		SchemaVersion: BuildSchemaV3,
		Version:       1,
		Fields: []FieldSpec{
			{Key: "comment", Type: FieldString, Label: "Comment", MaxLength: 128},
		},
		Metadata: []FieldSpec{
			{Key: "packer_version", Type: FieldString, Label: "Packer version"},
		},
		Targets: []BuildTarget{
			{
				ID:             "pic-to-exe",
				Kind:           BuildKindBundle,
				Label:          "PIC to Windows executable",
				Format:         FormatEXE,
				Platforms:      []string{"windows/amd64", "windows/386"},
				PlatformFrom:   "payload",
				OptionalTraits: []string{TraitSigned, TraitGUI, TraitConsole},
				Inputs: []BuildInput{
					{
						Key:      "payload",
						Label:    "Shellcode payload",
						Required: true,
						Accepts: &ArtifactAccepts{
							Formats:       []string{FormatBin},
							Platforms:     []string{"windows/amd64", "windows/386"},
							Traits:        []string{TraitPIC},
							ExcludeTraits: []string{TraitSigned},
							Metadata:      []string{MetadataEntryOffset},
						},
					},
				},
				Fields: []FieldSpec{
					{
						Key: "subsystem", Type: FieldEnum, Label: "Subsystem", Default: "gui",
						Options: []EnumOption{{Value: "gui"}, {Value: "console"}},
					},
				},
			},
			{
				ID:        "zip-archive",
				Kind:      BuildKindBundle,
				Label:     "ZIP archive",
				Format:    FormatZip,
				Platforms: []string{"any/any"},
				Inputs: []BuildInput{
					{
						Key:      "items",
						Label:    "Artifacts to pack",
						Required: true,
						Multiple: true,
						MaxItems: 8,
					},
				},
				Fields: []FieldSpec{
					{Key: "password", Type: FieldSecret, Label: "Password", MaxLength: 128},
				},
			},
		},
	}
}

func sampleMixedSchema() BuildSchema {
	return BuildSchema{
		SchemaVersion:     BuildSchemaV3,
		Version:           1,
		Crypto:            CryptoAES256CBCHMACSHA256,
		MinionConfig:      true,
		MaxTasks:          true,
		PersistedSessions: true,
		Channels: []BuildChannel{
			{
				ModuleName: "http",
				Num:        1,
				Versions:   []int{3},
				Kinds:      []BuildKind{{Kind: KindReverseCall}},
			},
		},
		Fields: []FieldSpec{
			{Key: "kill_date", Num: 1, Type: FieldDatetime, Label: "Kill date", Platforms: []string{"windows/any"}},
		},
		Targets: []BuildTarget{
			{
				ID:        "shellcode",
				Format:    FormatBin,
				Platforms: []string{"windows/amd64", "windows/386"},
				Traits:    []string{TraitPIC},
				Metadata: []FieldSpec{
					{Key: MetadataEntryOffset, Type: FieldInt, Label: "Entry offset"},
				},
			},
			{
				ID:           "pic-loader",
				Kind:         BuildKindBundle,
				Format:       FormatEXE,
				Platforms:    []string{"windows/amd64", "windows/386"},
				PlatformFrom: "payload",
				Inputs: []BuildInput{
					{
						Key:      "payload",
						Required: true,
						Accepts: &ArtifactAccepts{
							Formats: []string{FormatBin},
							Traits:  []string{TraitPIC},
						},
					},
				},
				Fields: []FieldSpec{
					// Same key name as a minion shared field is isolated on a mixed bundle target, and takes no Num.
					{Key: "stub_name", Type: FieldString, Label: "Stub name", Default: "loader"},
				},
			},
		},
		Commands: []BuildCommand{
			{ID: "sleep", Op: 1, Label: "Sleep", Required: true, Platforms: []string{"windows/any"}},
			{ID: "whoami", Op: 2, Label: "Whoami", Default: true},
			{ID: "recon", Composite: true, Uses: []string{"whoami"}},
		},
	}
}

func TestPureBundleSchemaValidation(t *testing.T) {
	s := samplePureBundleSchema()
	if !s.IsPureBundle() || s.HasMinionTargets() {
		t.Fatalf("expected pure-bundle schema")
	}
	if err := ValidateBuildSchema(s); err != nil {
		t.Fatalf("valid pure-bundle schema rejected: %v", err)
	}

	// Shared fields apply to targets in a pure-bundle schema.
	zipTarget, _ := s.Target("zip-archive")
	if got := len(s.TargetFields(zipTarget)); got != 2 {
		t.Fatalf("expected 2 target fields (shared + own) on pure-bundle target, got %d", got)
	}

	// Minion-only top-level declarations are refused on pure-bundle schemas.
	badCases := []struct {
		name   string
		mutate func(*BuildSchema)
		want   string
	}{
		{"channels", func(x *BuildSchema) {
			x.Channels = []BuildChannel{{ModuleName: "http", Num: 1, Versions: []int{1}, Kinds: []BuildKind{{Kind: KindReverseCall}}}}
		}, "channels:"},
		{"crypto", func(x *BuildSchema) { x.Crypto = CryptoAES256CBCHMACSHA256 }, "crypto:"},
		{"envelope", func(x *BuildSchema) { x.Envelope = EnvelopeJSON }, "envelope:"},
		{"codec", func(x *BuildSchema) { x.Codec = &BuildCodec{Growth: 120} }, "codec:"},
		{"commands", func(x *BuildSchema) { x.Commands = []BuildCommand{{ID: "ping", Op: 1}} }, "commands:"},
		{"factory_commands", func(x *BuildSchema) { x.FactoryCommands = []FactoryCommand{{ID: "whois"}} }, "factory_commands:"},
		{"error_codes", func(x *BuildSchema) { x.ErrorCodes = []ErrorCode{{Code: 1, Label: "err"}} }, "error_codes:"},
		{"failover", func(x *BuildSchema) { x.Failover = true }, "failover:"},
		{"max_tasks", func(x *BuildSchema) { x.MaxTasks = true }, "max_tasks:"},
		{"compression", func(x *BuildSchema) { x.Compression = []string{CompressionDeflate} }, "compression:"},
		{"persisted_sessions", func(x *BuildSchema) { x.PersistedSessions = true }, "persisted_sessions:"},
		{"minion_config", func(x *BuildSchema) { x.MinionConfig = true }, "minion_config:"},
		{"shared field num", func(x *BuildSchema) { x.Fields = []FieldSpec{{Key: "comment", Num: 1, Type: FieldString}} }, "take no num"},
		{"target field num", func(x *BuildSchema) {
			x.Targets = append([]BuildTarget(nil), x.Targets...)
			x.Targets[1].Fields = []FieldSpec{{Key: "password", Num: 2, Type: FieldSecret}}
		}, "take no num"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			cp := samplePureBundleSchema()
			tc.mutate(&cp)
			err := ValidateBuildSchema(cp)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestMixedSchemaValidation(t *testing.T) {
	s := sampleMixedSchema()
	if s.IsPureBundle() || !s.HasMinionTargets() {
		t.Fatalf("expected mixed schema")
	}
	if err := ValidateBuildSchema(s); err != nil {
		t.Fatalf("valid mixed schema rejected: %v", err)
	}

	minionT, _ := s.Target("shellcode")
	bundleT, _ := s.Target("pic-loader")
	if minionT.EffectiveKind() != BuildKindMinion || minionT.IsBundle() {
		t.Fatalf("unexpected minion target kind")
	}
	if bundleT.EffectiveKind() != BuildKindBundle || !bundleT.IsBundle() {
		t.Fatalf("unexpected bundle target kind")
	}

	// Shared numbered fields do NOT leak onto bundle targets in a mixed schema.
	if fields := s.TargetFields(bundleT); len(fields) != 1 || fields[0].Key != "stub_name" {
		t.Fatalf("bundle target fields leaked shared minion fields: %+v", fields)
	}
	if fields := s.TargetFields(minionT); len(fields) != 1 || fields[0].Key != "kill_date" {
		t.Fatalf("minion target fields missing shared field: %+v", fields)
	}
	if cmds := s.TargetCommands(bundleT); len(cmds) != 0 {
		t.Fatalf("bundle target should have no commands, got %+v", cmds)
	}
	if chs := s.TargetChannels(bundleT); len(chs) != 0 {
		t.Fatalf("bundle target should have no channels, got %+v", chs)
	}
	if codec := s.TargetCodec(bundleT); codec.Suite != "" || codec.Envelope != "" {
		t.Fatalf("bundle target should have empty codec, got %+v", codec)
	}
	if _, err := NewMinionConfig(s, BuildRequest{Target: "pic-loader", BuildID: "5b0c4f6e-8a1d-4c2b-9e7f-3d2a1b0c9e8f"}, nil); err == nil {
		t.Fatalf("expected NewMinionConfig to reject bundle target")
	}

	// Naming a bundle target in BuildCommand.Targets is refused.
	bad := sampleMixedSchema()
	bad.Commands = append([]BuildCommand(nil), bad.Commands...)
	bad.Commands[1].Targets = []string{"pic-loader"}
	if err := ValidateBuildSchema(bad); err == nil || !strings.Contains(err.Error(), "bundle target") {
		t.Fatalf("expected command targeting bundle target to fail, got %v", err)
	}

	// A minion stager target may also declare optional artifact inputs.
	stager := sampleMixedSchema()
	stager.Targets = append([]BuildTarget(nil), stager.Targets...)
	stager.Targets[0].Inputs = []BuildInput{{Key: "embedded", Accepts: &ArtifactAccepts{Formats: []string{FormatDLL}}}}
	if err := ValidateBuildSchema(stager); err != nil {
		t.Fatalf("minion target with optional inputs rejected: %v", err)
	}
}

func TestTargetInputsAndPlatformFromValidation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*BuildTarget)
		want   string
	}{
		{"invalid kind", func(bt *BuildTarget) { bt.Kind = "archive" }, "kind must be"},
		{"bundle no inputs", func(bt *BuildTarget) { bt.Inputs = nil }, "requires at least one input"},
		{"bundle with channels", func(bt *BuildTarget) {
			bt.Channels = []ChannelVersions{{ModuleName: "http", Versions: []int{3}}}
		}, "takes no channels"},
		{"bundle with opens", func(bt *BuildTarget) { bt.Opens = []string{OpenTCP} }, "takes no opens"},
		{"bundle with crypto", func(bt *BuildTarget) { bt.Crypto = CryptoAES256CBCHMACSHA256 }, "takes no crypto"},
		{"bundle with envelope", func(bt *BuildTarget) { bt.Envelope = EnvelopeJSON }, "takes no envelope"},
		{"duplicate input key", func(bt *BuildTarget) {
			bt.Inputs = append(bt.Inputs, BuildInput{Key: "payload"})
		}, "duplicate input key"},
		{"max_items on single", func(bt *BuildTarget) {
			bt.Inputs = []BuildInput{{Key: "payload", Required: true, MaxItems: 2}}
		}, "max_items applies only when multiple is true"},
		{"max_items too high", func(bt *BuildTarget) {
			bt.PlatformFrom = ""
			bt.Inputs = []BuildInput{{Key: "payload", Multiple: true, MaxItems: MaxBuildInputItems + 1}}
		}, "max_items must be"},
		{"overlapping traits and exclude_traits", func(bt *BuildTarget) {
			bt.Inputs = []BuildInput{{
				Key: "payload", Required: true,
				Accepts: &ArtifactAccepts{Traits: []string{TraitPIC}, ExcludeTraits: []string{TraitPIC}},
			}}
		}, "cannot be in both traits and exclude_traits"},
		{"platform_from unknown input", func(bt *BuildTarget) { bt.PlatformFrom = "missing" }, "not an input"},
		{"platform_from optional input", func(bt *BuildTarget) {
			bt.Inputs = []BuildInput{{Key: "payload", Required: false}}
		}, "must name a required single-build input"},
		{"platform_from multiple input", func(bt *BuildTarget) {
			bt.Inputs = []BuildInput{{Key: "payload", Required: true, Multiple: true}}
		}, "must name a required single-build input"},
		{"platform_from incompatible accepts.platforms", func(bt *BuildTarget) {
			bt.Inputs = []BuildInput{{
				Key: "payload", Required: true,
				Accepts: &ArtifactAccepts{Platforms: []string{"linux/amd64"}},
			}}
		}, "matches none its builds can be for"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := samplePureBundleSchema()
			bt := s.Targets[0]
			tc.mutate(&bt)
			s.Targets = []BuildTarget{bt}
			err := ValidateBuildSchema(s)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestArtifactAcceptsMatches(t *testing.T) {
	var anyAccepts *ArtifactAccepts
	art := BuildArtifact{
		Filename: "minion.bin",
		Size:     1024,
		SHA256:   strings.Repeat("a", 64),
		Format:   FormatBin,
		Platform: "windows/amd64",
		Traits:   []string{TraitPIC, TraitStatic},
		Metadata: map[string]any{
			MetadataEntryOffset: 0, // 0 is a valid present int value!
			"empty_str":         "",
			"empty_list":        []string{},
		},
	}
	if !anyAccepts.Accepts(art) {
		t.Fatalf("nil accepts should match any artifact")
	}

	okRule := &ArtifactAccepts{
		Formats:       []string{FormatBin, FormatDLL},
		Platforms:     []string{"windows/any"},
		Traits:        []string{TraitPIC},
		ExcludeTraits: []string{TraitSigned},
		Metadata:      []string{MetadataEntryOffset},
	}
	if err := okRule.Matches(art); err != nil {
		t.Fatalf("expected match, got %v", err)
	}

	failCases := []struct {
		name string
		rule ArtifactAccepts
		want string
	}{
		{"format mismatch", ArtifactAccepts{Formats: []string{FormatEXE}}, "format"},
		{"platform mismatch", ArtifactAccepts{Platforms: []string{"linux/any"}}, "platform"},
		{"missing trait", ArtifactAccepts{Traits: []string{TraitPIC, TraitExport}}, "lacks required trait"},
		{"excluded trait", ArtifactAccepts{ExcludeTraits: []string{TraitStatic}}, "has excluded trait"},
		{"missing metadata", ArtifactAccepts{Metadata: []string{"exports"}}, "lacks required metadata"},
		{"empty string metadata", ArtifactAccepts{Metadata: []string{"empty_str"}}, "lacks required metadata"},
		{"empty list metadata", ArtifactAccepts{Metadata: []string{"empty_list"}}, "lacks required metadata"},
	}
	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.rule.Matches(art)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestValidateBundleBuildRequest(t *testing.T) {
	// Test against a mixed schema (which has MinionConfig: true, Crypto, MaxTasks, etc.)
	// to verify bundle requests skip minion requirements and reject minion fields.
	s := sampleMixedSchema()
	srcID := "3a7d1e20-9c4b-4f8a-b1e2-7c6d5e4f3a2b"
	validReq := func() BuildRequest {
		return BuildRequest{
			BuildID:       "9d4e2b9b-3c1d-4e55-8a1d-4c2b9e7f3d2a",
			Target:        "pic-loader",
			Platform:      "windows/amd64",
			SchemaVersion: 1,
			Values:        map[string]any{"stub_name": "svc-host"},
			Inputs:        map[string][]string{"payload": {srcID}},
			InputArtifacts: map[string]BuildInputArtifact{
				srcID: {
					BuildID:  srcID,
					Factory:  "bob",
					Target:   "shellcode",
					Filename: "minion.bin",
					Size:     4096,
					SHA256:   strings.Repeat("b", 64),
					Format:   FormatBin,
					Platform: "windows/amd64",
					Traits:   []string{TraitPIC},
					Metadata: map[string]any{MetadataEntryOffset: 0},
					URL:      "/api/factory/builds/9d4e2b9b-3c1d-4e55-8a1d-4c2b9e7f3d2a/inputs/" + srcID + "?sig=abc",
				},
			},
			Artifact: ArtifactUpload{
				UploadURL: "/api/factory/builds/9d4e2b9b-3c1d-4e55-8a1d-4c2b9e7f3d2a/artifact?sig=abc",
				MaxSize:   256 << 20,
			},
			Deadline: time.Now().Add(10 * time.Minute),
		}
	}

	if problems := ValidateBuildRequest(s, validReq()); len(problems) > 0 {
		t.Fatalf("valid bundle request failed: %+v", problems)
	}

	// PlatformFrom mismatch fails under "platform".
	mismatch := validReq()
	mismatch.Platform = "windows/386"
	if problems := ValidateBuildRequest(s, mismatch); !strings.Contains(problems["platform"], "must match input") {
		t.Fatalf("expected platform_from mismatch problem, got %+v", problems)
	}

	// Trait mismatch fails under "inputs.payload".
	wrongFormat := validReq()
	art := wrongFormat.InputArtifacts[srcID]
	art.Format = FormatEXE
	wrongFormat.InputArtifacts[srcID] = art
	if problems := ValidateBuildRequest(s, wrongFormat); !strings.Contains(problems["inputs.payload"], "format") {
		t.Fatalf("expected inputs.payload format mismatch, got %+v", problems)
	}

	// Minion-only fields on a bundle request are flagged.
	withMinionFields := validReq()
	maxT := uint64(4)
	withMinionFields.Commands = []string{"sleep"}
	withMinionFields.Connections = []BuildConnection{{}}
	withMinionFields.Crypto = &BuildCrypto{Suite: CryptoAES256CBCHMACSHA256}
	withMinionFields.Envelope = EnvelopeJSON
	withMinionFields.MaxTasks = &maxT
	withMinionFields.Compression = CompressionDeflate
	withMinionFields.SessionID = srcID
	withMinionFields.MinionConfig = []byte{1, 2, 3}
	problems := ValidateBuildRequest(s, withMinionFields)
	for _, key := range []string{"connections", "commands", "crypto", "envelope", "max_tasks", "compression", "session_id", "minion_config"} {
		if problems[key] == "" {
			t.Fatalf("expected problem on %q, got %+v", key, problems)
		}
	}

	// Multi-input duplicate build ID within a slot is flagged.
	pure := samplePureBundleSchema()
	zipReq := BuildRequest{
		BuildID:       "9d4e2b9b-3c1d-4e55-8a1d-4c2b9e7f3d2a",
		Target:        "zip-archive",
		Platform:      "any/any",
		SchemaVersion: 1,
		Values:        map[string]any{},
		Inputs:        map[string][]string{"items": {srcID, srcID}},
		InputArtifacts: map[string]BuildInputArtifact{
			srcID: validReq().InputArtifacts[srcID],
		},
		Artifact: validReq().Artifact,
		Deadline: validReq().Deadline,
	}
	if problems := ValidateBuildRequest(pure, zipReq); !strings.Contains(problems["inputs.items[1]"], "listed twice") {
		t.Fatalf("expected duplicate input item problem, got %+v", problems)
	}
}

func TestBuildInputAllowFilesSchemaAndRequestValidation(t *testing.T) {
	validSchema := func() BuildSchema {
		return BuildSchema{
			SchemaVersion: BuildSchemaV3,
			Version:       1,
			Targets: []BuildTarget{
				{
					ID:           "pe-loader",
					Kind:         BuildKindBundle,
					Label:        "PE Loader",
					Format:       FormatEXE,
					Platforms:    []string{"windows/amd64", "windows/arm64"},
					PlatformFrom: "payload",
					Inputs: []BuildInput{
						{
							Key:                  "payload",
							Label:                "PIC Payload",
							Required:             true,
							AllowFiles:           true,
							RequireBuildFilename: true,
							AcceptFiles:          []string{".bin", "application/octet-stream"},
							MaxFileSize:          1 << 20,
							Accepts: &ArtifactAccepts{
								Formats:   []string{FormatBin},
								Platforms: []string{"windows/any"},
								Traits:    []string{TraitPIC},
								Metadata:  []string{"entry_offset"},
							},
							FileMetadata: []FieldSpec{
								{Key: "entry_offset", Type: FieldInt, Label: "Entry offset", Min: 0, Required: true},
								{Key: "note", Type: FieldString, Label: "Note", Default: "custom"},
							},
						},
					},
				},
			},
		}
	}
	if err := ValidateBuildSchema(validSchema()); err != nil {
		t.Fatalf("valid allow_files schema rejected: %v", err)
	}

	// File constraints without AllowFiles are rejected.
	noAllow := validSchema()
	noAllow.Targets[0].Inputs[0].AllowFiles = false
	if err := ValidateBuildSchema(noAllow); err == nil || !strings.Contains(err.Error(), "allow_files") {
		t.Fatalf("expected allow_files error, got %v", err)
	}

	// Missing required FileMetadata for accepts.metadata is rejected.
	missingMeta := validSchema()
	missingMeta.Targets[0].Inputs[0].FileMetadata = nil
	if err := ValidateBuildSchema(missingMeta); err == nil || !strings.Contains(err.Error(), "entry_offset") {
		t.Fatalf("expected accepts.metadata/file_metadata contract error, got %v", err)
	}

	// Non-required FileMetadata for accepts.metadata is rejected.
	optMeta := validSchema()
	optMeta.Targets[0].Inputs[0].FileMetadata[0].Required = false
	if err := ValidateBuildSchema(optMeta); err == nil || !strings.Contains(err.Error(), "required: true") {
		t.Fatalf("expected required: true error, got %v", err)
	}

	// Valid file input request passes.
	fileID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	req := BuildRequest{
		BuildID:       "9d4e2b9b-3c1d-4e55-8a1d-4c2b9e7f3d2a",
		Target:        "pe-loader",
		Platform:      "windows/amd64",
		SchemaVersion: 1,
		Values:        map[string]any{},
		Inputs:        map[string][]string{"payload": {fileID}},
		InputArtifacts: map[string]BuildInputArtifact{
			fileID: {
				Source:    BuildInputSourceFile,
				FileID:    fileID,
				Filename:  "custom.bin",
				Size:      1024,
				SHA256:    strings.Repeat("b", 64),
				MediaType: "application/octet-stream",
				Platform:  "windows/amd64",
				Metadata:  map[string]any{"entry_offset": 64, "note": "custom"},
				URL:       "/api/factory/builds/9d4e2b9b-3c1d-4e55-8a1d-4c2b9e7f3d2a/files/" + fileID + "?expires=1&sig=x",
			},
		},
		Artifact: ArtifactUpload{UploadURL: "/api/factory/builds/9d4e2b9b-3c1d-4e55-8a1d-4c2b9e7f3d2a/artifact?expires=1&sig=y", MaxSize: 1 << 20},
		Deadline: time.Now().Add(time.Minute),
	}
	if probs := ValidateBuildRequest(validSchema(), req); probs != nil {
		t.Fatalf("valid file input request rejected: %+v", probs)
	}

	// File input rejected when missing required file_metadata or wrong extension.
	bad := req
	badArt := req.InputArtifacts[fileID]
	badArt.Filename = "bad.txt"
	badArt.MediaType = "text/plain"
	badArt.Metadata = map[string]any{}
	bad.InputArtifacts = map[string]BuildInputArtifact{fileID: badArt}
	probs := ValidateBuildRequest(validSchema(), bad)
	if probs["inputs.payload"] == "" || probs["inputs.payload.metadata.entry_offset"] == "" {
		t.Fatalf("expected extension and metadata errors, got %+v", probs)
	}

	// Unreferenced entry in InputArtifacts is rejected.
	extraID := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	unreferenced := req
	unreferenced.InputArtifacts = map[string]BuildInputArtifact{
		fileID:  req.InputArtifacts[fileID],
		extraID: {Source: BuildInputSourceFile, FileID: extraID, Filename: "orphan.bin", Size: 1, SHA256: strings.Repeat("c", 64), Platform: "windows/amd64", URL: "/api/factory/builds/x"},
	}
	if probs := ValidateBuildRequest(validSchema(), unreferenced); probs["input_artifacts."+extraID] == "" {
		t.Fatalf("expected unreferenced input_artifacts error, got %+v", probs)
	}
}

func TestAllCanonicalFormatConstantsPassValidation(t *testing.T) {
	allFormats := []string{
		FormatEXE, FormatDLL, FormatELF, FormatSO, FormatMachO, FormatDylib, FormatBin,
		FormatPS1, FormatPHP, FormatJS, FormatPY, FormatSH, FormatBAT,
		FormatZip, FormatTarGZ, Format7z, FormatRAR, FormatMSI, FormatISO,
		FormatVHD, FormatVHDX, FormatHTML, FormatCRX, FormatXPI, FormatDMG, FormatDEB, FormatRPM,
	}
	for _, f := range allFormats {
		s := BuildSchema{
			SchemaVersion: BuildSchemaV3,
			Version:       1,
			Targets: []BuildTarget{{
				ID:        "wrap",
				Kind:      BuildKindBundle,
				Format:    f,
				Platforms: []string{"any/any"},
				Inputs: []BuildInput{{
					Key:      "src",
					Required: true,
					Accepts:  &ArtifactAccepts{Formats: []string{f}},
				}},
			}},
		}
		if err := ValidateBuildSchema(s); err != nil {
			t.Fatalf("format %q failed schema validation: %v", f, err)
		}
		art := BuildArtifact{
			Filename: "out." + f,
			Size:     12,
			SHA256:   strings.Repeat("a", 64),
			Format:   f,
			Platform: "any/any",
		}
		if err := ValidateBuildArtifact(s, "wrap", "any/any", art); err != nil {
			t.Fatalf("format %q failed artifact validation: %v", f, err)
		}
	}
}
