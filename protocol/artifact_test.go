package protocol_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/logoscore/logos-golang-protocol/protocol"
)

// Verbatim examples from logos-docs (contracts/minion-build.md, Artifact
// descriptor and metadata).
const docArtifactTargetJSON = `{
  "id": "windows-dll",
  "label": "Windows DLL",
  "format": "dll",
  "platforms": ["windows/amd64", "windows/386"],
  "traits": ["export"],
  "optional_traits": ["signed", "debug"],
  "metadata": [
    { "key": "exports", "type": "string_list", "label": "Exports", "required": true },
    { "key": "mutex", "type": "string", "label": "Mutex", "group": "Indicators", "order": 1 },
    { "key": "signer", "type": "string", "label": "Signer", "group": "Signature", "order": 2 },
    { "key": "invocation", "type": "string", "format": "multiline", "label": "Invocation", "order": 3 }
  ]
}`

const docArtifactResultJSON = `{
  "filename": "WinTelemetry.dll",
  "size": 184320,
  "sha256": "28afe4a10a4a7d593623dcd1eee11f519b056d2bfdda4c7b0bd7a57fc3a5fc8b",
  "media_type": "application/vnd.microsoft.portable-executable",
  "format": "dll",
  "platform": "windows/amd64",
  "traits": ["export", "signed"],
  "metadata": {
    "exports": ["StartTelemetry"],
    "mutex": "Global\\mtx_42b9c1",
    "signer": "CN=Example Corp",
    "invocation": "rundll32.exe WinTelemetry.dll,StartTelemetry"
  }
}`

func minimalArtifactSchema(targets ...protocol.BuildTarget) protocol.BuildSchema {
	return protocol.BuildSchema{
		SchemaVersion: protocol.BuildSchemaV3,
		Version:       1,
		Channels: []protocol.BuildChannel{{
			ModuleName: "http", Num: 1, Versions: []int{3},
			Kinds: []protocol.BuildKind{{Kind: protocol.KindReverseCall}},
		}},
		Targets: targets,
	}
}

func validArtifact() protocol.BuildArtifact {
	return protocol.BuildArtifact{
		Filename:  "WinTelemetry.dll",
		Size:      184320,
		SHA256:    "28afe4a10a4a7d593623dcd1eee11f519b056d2bfdda4c7b0bd7a57fc3a5fc8b",
		MediaType: "application/vnd.microsoft.portable-executable",
	}
}

func TestDocArtifactExamples(t *testing.T) {
	var target protocol.BuildTarget
	if err := json.Unmarshal([]byte(docArtifactTargetJSON), &target); err != nil {
		t.Fatalf("unmarshal target: %v", err)
	}
	schema := minimalArtifactSchema(target)
	if err := protocol.ValidateBuildSchema(schema); err != nil {
		t.Fatalf("ValidateBuildSchema: %v", err)
	}

	var art protocol.BuildArtifact
	if err := json.Unmarshal([]byte(docArtifactResultJSON), &art); err != nil {
		t.Fatalf("unmarshal artifact: %v", err)
	}
	res := protocol.BuildResult{
		BuildID:  "5b0c4f6e-8a1d-4c2b-9e7f-3d2a1b0c9e8f",
		Status:   protocol.BuildSucceeded,
		Artifact: &art,
	}
	if err := res.Validate(); err != nil {
		t.Fatalf("BuildResult.Validate: %v", err)
	}
	if err := protocol.ValidateBuildArtifact(schema, "windows-dll", "windows/amd64", art); err != nil {
		t.Fatalf("ValidateBuildArtifact: %v", err)
	}
}

func TestBuildSchemaMetadataValidation(t *testing.T) {
	baseTarget := func() protocol.BuildTarget {
		return protocol.BuildTarget{
			ID: "windows-exe", Format: protocol.FormatEXE,
			Platforms: []string{"windows/amd64", "windows/386"},
		}
	}

	t.Run("shared and target metadata with same key as input field", func(t *testing.T) {
		s := minimalArtifactSchema(baseTarget())
		s.Fields = []protocol.FieldSpec{{Key: "mutex", Num: 1, Type: protocol.FieldString}}
		s.Metadata = []protocol.FieldSpec{
			{Key: "mutex", Type: protocol.FieldString},
			{Key: "stager_key", Type: protocol.FieldSecret},
			{Key: "config_size", Type: protocol.FieldBytes},
			{Key: "built_at", Type: protocol.FieldDatetime},
			{Key: "tags", Type: protocol.FieldStringList},
			{Key: "hashes", Type: protocol.FieldStringMap},
			{Key: "only_x64", Type: protocol.FieldString, Platforms: []string{"windows/amd64"}},
		}
		s.Targets[0].Metadata = []protocol.FieldSpec{
			{Key: "imphash", Type: protocol.FieldString, Required: true},
		}
		if err := protocol.ValidateBuildSchema(s); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		got := s.PlatformMetadata(s.Targets[0], "windows/386")
		for _, f := range got {
			if f.Key == "only_x64" {
				t.Fatalf("PlatformMetadata(windows/386) should omit only_x64")
			}
		}
		if len(s.TargetMetadata(s.Targets[0])) != 8 {
			t.Fatalf("TargetMetadata count = %d, want 8", len(s.TargetMetadata(s.Targets[0])))
		}
	})

	cases := []struct {
		name   string
		mutate func(*protocol.BuildSchema)
		want   string
	}{
		{
			name: "num refused on metadata",
			mutate: func(s *protocol.BuildSchema) {
				s.Metadata = []protocol.FieldSpec{{Key: "mutex", Num: 1, Type: protocol.FieldString}}
			},
			want: "no num",
		},
		{
			name: "default refused on metadata",
			mutate: func(s *protocol.BuildSchema) {
				s.Metadata = []protocol.FieldSpec{{Key: "mutex", Type: protocol.FieldString, Default: "x"}}
			},
			want: "no default",
		},
		{
			name: "when refused on metadata",
			mutate: func(s *protocol.BuildSchema) {
				s.Metadata = []protocol.FieldSpec{{Key: "mutex", Type: protocol.FieldString, When: &protocol.FieldCondition{Key: "a", Values: []string{"b"}}}}
			},
			want: "when",
		},
		{
			name: "advanced refused on metadata",
			mutate: func(s *protocol.BuildSchema) {
				s.Metadata = []protocol.FieldSpec{{Key: "mutex", Type: protocol.FieldString, Advanced: true}}
			},
			want: "advanced",
		},
		{
			name: "file type refused on metadata",
			mutate: func(s *protocol.BuildSchema) {
				s.Metadata = []protocol.FieldSpec{{Key: "f", Type: protocol.FieldFile}}
			},
			want: "not allowed in artifact metadata",
		},
		{
			name: "stream type refused on metadata",
			mutate: func(s *protocol.BuildSchema) {
				s.Metadata = []protocol.FieldSpec{{Key: "f", Type: protocol.FieldStream}}
			},
			want: "not allowed in artifact metadata",
		},
		{
			name: "structured type refused on metadata",
			mutate: func(s *protocol.BuildSchema) {
				s.Metadata = []protocol.FieldSpec{{Key: "f", Type: protocol.FieldStructured}}
			},
			want: "not allowed in artifact metadata",
		},
		{
			name: "credential type refused on metadata",
			mutate: func(s *protocol.BuildSchema) {
				s.Metadata = []protocol.FieldSpec{{Key: "c", Type: protocol.FieldCredential}}
			},
			want: "not allowed in artifact metadata",
		},
		{
			name: "credential_list type refused on metadata",
			mutate: func(s *protocol.BuildSchema) {
				s.Metadata = []protocol.FieldSpec{{Key: "c", Type: protocol.FieldCredentialList}}
			},
			want: "not allowed in artifact metadata",
		},
		{
			name: "duplicate key across shared and target metadata",
			mutate: func(s *protocol.BuildSchema) {
				s.Metadata = []protocol.FieldSpec{{Key: "mutex", Type: protocol.FieldString}}
				s.Targets[0].Metadata = []protocol.FieldSpec{{Key: "mutex", Type: protocol.FieldString}}
			},
			want: "duplicate metadata key",
		},
		{
			name: "off-platform metadata field",
			mutate: func(s *protocol.BuildSchema) {
				s.Targets[0].Metadata = []protocol.FieldSpec{{Key: "elf_id", Type: protocol.FieldString, Platforms: []string{"linux/amd64"}}}
			},
			want: "matches none",
		},
		{
			name: "too many metadata fields",
			mutate: func(s *protocol.BuildSchema) {
				for i := range protocol.MaxBuildTargetMetadata + 1 {
					s.Targets[0].Metadata = append(s.Targets[0].Metadata, protocol.FieldSpec{
						Key: fmt.Sprintf("k_%d", i), Type: protocol.FieldString,
					})
				}
			},
			want: "too many metadata fields",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := minimalArtifactSchema(baseTarget())
			tc.mutate(&s)
			err := protocol.ValidateBuildSchema(s)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateBuildSchema = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestBuildSchemaTraitsAndContracts(t *testing.T) {
	base := func() protocol.BuildTarget {
		return protocol.BuildTarget{
			ID: "windows-dll", Format: protocol.FormatDLL,
			Platforms: []string{"windows/amd64", "windows/386"},
		}
	}

	cases := []struct {
		name   string
		mutate func(*protocol.BuildTarget)
		want   string
	}{
		{
			name:   "invalid trait slug",
			mutate: func(t *protocol.BuildTarget) { t.Traits = []string{"Bad Trait"} },
			want:   "must match",
		},
		{
			name:   "duplicate static trait",
			mutate: func(t *protocol.BuildTarget) { t.Traits = []string{protocol.TraitStatic, protocol.TraitStatic} },
			want:   "duplicate trait",
		},
		{
			name:   "duplicate optional trait",
			mutate: func(t *protocol.BuildTarget) { t.OptionalTraits = []string{protocol.TraitSigned, protocol.TraitSigned} },
			want:   "duplicate optional_trait",
		},
		{
			name: "overlap between traits and optional_traits",
			mutate: func(t *protocol.BuildTarget) {
				t.Traits = []string{protocol.TraitSigned}
				t.OptionalTraits = []string{protocol.TraitSigned}
			},
			want: "both traits and optional_traits",
		},
		{
			name: "too many traits combined",
			mutate: func(t *protocol.BuildTarget) {
				for i := range protocol.MaxBuildTargetTraits {
					t.Traits = append(t.Traits, fmt.Sprintf("t_%d", i))
				}
				t.OptionalTraits = []string{"extra"}
			},
			want: "too many traits",
		},
		{
			name:   "static export without exports metadata",
			mutate: func(t *protocol.BuildTarget) { t.Traits = []string{protocol.TraitExport} },
			want:   `requires metadata field "exports"`,
		},
		{
			name: "static export with non-required exports metadata",
			mutate: func(t *protocol.BuildTarget) {
				t.Traits = []string{protocol.TraitExport}
				t.Metadata = []protocol.FieldSpec{{Key: protocol.MetadataExports, Type: protocol.FieldStringList}}
			},
			want: "required: true",
		},
		{
			name: "static export with wrong type",
			mutate: func(t *protocol.BuildTarget) {
				t.Traits = []string{protocol.TraitExport}
				t.Metadata = []protocol.FieldSpec{{Key: protocol.MetadataExports, Type: protocol.FieldString, Required: true}}
			},
			want: "reserves metadata field",
		},
		{
			name: "static export missing on one platform",
			mutate: func(t *protocol.BuildTarget) {
				t.Traits = []string{protocol.TraitExport}
				t.Metadata = []protocol.FieldSpec{{
					Key: protocol.MetadataExports, Type: protocol.FieldStringList, Required: true,
					Platforms: []string{"windows/amd64"},
				}}
			},
			want: "missing windows/386",
		},
		{
			name:   "optional export without exports metadata",
			mutate: func(t *protocol.BuildTarget) { t.OptionalTraits = []string{protocol.TraitExport} },
			want:   `requires metadata field "exports"`,
		},
		{
			name: "pic reserves entry_offset as int",
			mutate: func(t *protocol.BuildTarget) {
				t.Traits = []string{protocol.TraitPIC}
				t.Metadata = []protocol.FieldSpec{{Key: protocol.MetadataEntryOffset, Type: protocol.FieldString}}
			},
			want: `reserves metadata field "entry_offset" as int`,
		},
		{
			name: "signed reserves signer as string",
			mutate: func(t *protocol.BuildTarget) {
				t.OptionalTraits = []string{protocol.TraitSigned}
				t.Metadata = []protocol.FieldSpec{{Key: protocol.MetadataSigner, Type: protocol.FieldInt}}
			},
			want: `reserves metadata field "signer" as string`,
		},
		{
			name: "service reserves service_name as string",
			mutate: func(t *protocol.BuildTarget) {
				t.Traits = []string{protocol.TraitService}
				t.Metadata = []protocol.FieldSpec{{Key: protocol.MetadataServiceName, Type: protocol.FieldBool}}
			},
			want: `reserves metadata field "service_name" as string`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target := base()
			tc.mutate(&target)
			err := protocol.ValidateBuildSchema(minimalArtifactSchema(target))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateBuildSchema = %v, want substring %q", err, tc.want)
			}
		})
	}

	t.Run("optional export without required true is valid", func(t *testing.T) {
		target := base()
		target.Traits = []string{protocol.TraitDLLMain, "custom-trait"}
		target.OptionalTraits = []string{protocol.TraitExport, protocol.TraitSigned}
		target.Metadata = []protocol.FieldSpec{
			{Key: protocol.MetadataExports, Type: protocol.FieldStringList},
		}
		if err := protocol.ValidateBuildSchema(minimalArtifactSchema(target)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestResolveArtifactTraits(t *testing.T) {
	target := protocol.BuildTarget{
		ID:             "windows-dll",
		Format:         protocol.FormatDLL,
		Platforms:      []string{"windows/amd64"},
		Traits:         []string{protocol.TraitExport, protocol.TraitStatic},
		OptionalTraits: []string{protocol.TraitSigned, protocol.TraitDebug},
	}
	s := minimalArtifactSchema(target)
	got := s.ResolveArtifactTraits(target, []string{protocol.TraitDebug, protocol.TraitExport, protocol.TraitSigned, "undeclared"})
	want := []string{protocol.TraitExport, protocol.TraitStatic, protocol.TraitSigned, protocol.TraitDebug}
	if !slices.Equal(got, want) {
		t.Fatalf("ResolveArtifactTraits = %v, want %v", got, want)
	}
}

func TestBuildArtifactStandaloneValidation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*protocol.BuildArtifact)
		want   string
	}{
		{
			name:   "invalid format",
			mutate: func(a *protocol.BuildArtifact) { a.Format = "Bad Format" },
			want:   "format",
		},
		{
			name:   "invalid platform",
			mutate: func(a *protocol.BuildArtifact) { a.Platform = "windows" },
			want:   "os/arch",
		},
		{
			name:   "invalid trait",
			mutate: func(a *protocol.BuildArtifact) { a.Traits = []string{"BAD"} },
			want:   "trait",
		},
		{
			name:   "duplicate trait",
			mutate: func(a *protocol.BuildArtifact) { a.Traits = []string{"signed", "signed"} },
			want:   "duplicate trait",
		},
		{
			name: "too many traits",
			mutate: func(a *protocol.BuildArtifact) {
				for i := range protocol.MaxBuildTargetTraits + 1 {
					a.Traits = append(a.Traits, fmt.Sprintf("t_%d", i))
				}
			},
			want: "too many traits",
		},
		{
			name: "metadata exceeds 64 KiB",
			mutate: func(a *protocol.BuildArtifact) {
				a.Metadata = map[string]any{"big": strings.Repeat("a", protocol.MaxArtifactMetadataBytes)}
			},
			want: "exceeds",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			art := validArtifact()
			tc.mutate(&art)
			res := protocol.BuildResult{
				BuildID:  "5b0c4f6e-8a1d-4c2b-9e7f-3d2a1b0c9e8f",
				Status:   protocol.BuildSucceeded,
				Artifact: &art,
			}
			err := res.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("BuildResult.Validate = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestValidateBuildArtifact(t *testing.T) {
	dllTarget := protocol.BuildTarget{
		ID:             "windows-dll",
		Format:         protocol.FormatDLL,
		Platforms:      []string{"windows/amd64", "windows/386"},
		Traits:         []string{protocol.TraitDLLMain},
		OptionalTraits: []string{protocol.TraitExport, protocol.TraitSigned},
		Metadata: []protocol.FieldSpec{
			{Key: protocol.MetadataExports, Type: protocol.FieldStringList},
			{Key: protocol.MetadataSigner, Type: protocol.FieldString},
			{Key: "x64_note", Type: protocol.FieldString, Platforms: []string{"windows/amd64"}},
		},
	}
	picTarget := protocol.BuildTarget{
		ID:        "windows-pic",
		Format:    protocol.FormatBin,
		Platforms: []string{"windows/amd64"},
		Traits:    []string{protocol.TraitPIC},
		Metadata: []protocol.FieldSpec{
			{Key: protocol.MetadataEntryOffset, Type: protocol.FieldInt},
		},
	}
	schema := minimalArtifactSchema(dllTarget, picTarget)
	schema.Metadata = []protocol.FieldSpec{
		{Key: "mutex", Type: protocol.FieldString},
	}
	if err := protocol.ValidateBuildSchema(schema); err != nil {
		t.Fatalf("ValidateBuildSchema: %v", err)
	}

	t.Run("omitted optional descriptor fields pass", func(t *testing.T) {
		if err := protocol.ValidateBuildArtifact(schema, "windows-dll", "windows/386", validArtifact()); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("optional export trait with exports passes", func(t *testing.T) {
		art := validArtifact()
		art.Format = protocol.FormatDLL
		art.Platform = "windows/amd64"
		art.Traits = []string{protocol.TraitExport, protocol.TraitSigned}
		art.Metadata = map[string]any{
			"exports":  []string{"Run"},
			"signer":   "CN=Example",
			"x64_note": "ok",
			"mutex":    "Global\\m1",
		}
		if err := protocol.ValidateBuildArtifact(schema, "windows-dll", "windows/amd64", art); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("pic entry_offset zero passes", func(t *testing.T) {
		art := validArtifact()
		art.Format = protocol.FormatBin
		art.Platform = "windows/amd64"
		art.Metadata = map[string]any{"entry_offset": 0}
		if err := protocol.ValidateBuildArtifact(schema, "windows-pic", "windows/amd64", art); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	cases := []struct {
		name     string
		target   string
		platform string
		mutate   func(*protocol.BuildArtifact)
		want     string
	}{
		{
			name:     "format mismatch",
			target:   "windows-dll",
			platform: "windows/amd64",
			mutate:   func(a *protocol.BuildArtifact) { a.Format = protocol.FormatEXE },
			want:     "does not match target",
		},
		{
			name:     "platform mismatch",
			target:   "windows-dll",
			platform: "windows/amd64",
			mutate:   func(a *protocol.BuildArtifact) { a.Platform = "windows/386" },
			want:     "does not match build platform",
		},
		{
			name:     "undeclared trait",
			target:   "windows-dll",
			platform: "windows/amd64",
			mutate:   func(a *protocol.BuildArtifact) { a.Traits = []string{protocol.TraitDebug} },
			want:     "not declared on target",
		},
		{
			name:     "off-platform metadata key",
			target:   "windows-dll",
			platform: "windows/386",
			mutate:   func(a *protocol.BuildArtifact) { a.Metadata = map[string]any{"x64_note": "nope"} },
			want:     "only for windows/amd64",
		},
		{
			name:     "undeclared metadata key",
			target:   "windows-dll",
			platform: "windows/amd64",
			mutate:   func(a *protocol.BuildArtifact) { a.Metadata = map[string]any{"unknown": "x"} },
			want:     "metadata.unknown",
		},
		{
			name:     "optional export trait missing exports",
			target:   "windows-dll",
			platform: "windows/amd64",
			mutate:   func(a *protocol.BuildArtifact) { a.Traits = []string{protocol.TraitExport} },
			want:     "requires at least one exported symbol",
		},
		{
			name:     "optional export trait empty exports",
			target:   "windows-dll",
			platform: "windows/amd64",
			mutate: func(a *protocol.BuildArtifact) {
				a.Traits = []string{protocol.TraitExport}
				a.Metadata = map[string]any{"exports": []string{}}
			},
			want: "requires at least one exported symbol",
		},
		{
			name:     "pic negative entry_offset",
			target:   "windows-pic",
			platform: "windows/amd64",
			mutate:   func(a *protocol.BuildArtifact) { a.Metadata = map[string]any{"entry_offset": -4} },
			want:     "non-negative integer",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			art := validArtifact()
			tc.mutate(&art)
			err := protocol.ValidateBuildArtifact(schema, tc.target, tc.platform, art)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateBuildArtifact = %v, want substring %q", err, tc.want)
			}
		})
	}
}
