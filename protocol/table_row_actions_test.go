package protocol

import (
	"strings"
	"testing"
)

func baseRowActionSchema() BuildSchema {
	return BuildSchema{
		SchemaVersion: BuildSchemaV3,
		Version:       1,
		Channels:      []BuildChannel{{ModuleName: "logos-http-channel", Num: 1, Versions: []int{1}, Kinds: []BuildKind{{Kind: KindReverseCall}}}},
		Targets:       []BuildTarget{{ID: "linux-elf", Format: FormatELF, Platforms: []string{"linux/amd64"}}},
		Commands: []BuildCommand{
			{
				ID:     "audio_inputs",
				Op:     1,
				Label:  "List audio inputs",
				Result: ResultTable,
				RowActions: []TableRowAction{{
					ID:      "listen",
					Label:   "Listen",
					Command: "microphone",
					Params: []TableRowParam{
						{Param: "device", Columns: []string{"name", "input"}},
						{Param: "rate", Column: "rate"},
					},
				}},
			},
			{
				ID:     "microphone",
				Op:     2,
				Label:  "Listen to the microphone",
				Result: ResultMediaStream,
				Params: []FieldSpec{
					{Key: "device", Num: 1, Type: FieldString, Label: "Input"},
					{Key: "rate", Num: 2, Type: FieldEnum, Label: "Rate", Default: "16000", Options: []EnumOption{{Value: "16000", Label: "16 kHz"}, {Value: "48000", Label: "48 kHz"}}},
				},
			},
			{
				ID:     "legacy_cmd",
				Op:     3,
				Legacy: true,
			},
			{
				ID: "shell",
				Op: 4,
				Params: []FieldSpec{
					{Key: "command", Num: 1, Type: FieldString, Required: true},
				},
			},
			{
				ID:     "upload",
				Op:     5,
				Result: ResultFileUpload,
				Params: []FieldSpec{
					{Key: "file", Num: 1, Type: FieldFile, Required: true},
				},
			},
		},
	}
}

func TestValidateTableRowActions(t *testing.T) {
	sc := baseRowActionSchema()
	if err := ValidateBuildSchema(sc); err != nil {
		t.Fatalf("valid schema rejected: %v", err)
	}
	if got := sc.Commands[0].RowActions[0].EffectiveMode(); got != RowActionPrefill {
		t.Fatalf("EffectiveMode() = %q, want %q", got, RowActionPrefill)
	}

	cases := []struct {
		name   string
		mutate func(*BuildSchema)
		want   string
	}{
		{
			name: "non-table result rejected",
			mutate: func(s *BuildSchema) {
				s.Commands[0].Result = ""
			},
			want: `requires result "table"`,
		},
		{
			name: "unknown target command",
			mutate: func(s *BuildSchema) {
				s.Commands[0].RowActions[0].Command = "missing"
			},
			want: `unknown target command "missing"`,
		},
		{
			name: "legacy target command",
			mutate: func(s *BuildSchema) {
				s.Commands[0].RowActions[0].Command = "legacy_cmd"
			},
			want: `is legacy`,
		},
		{
			name: "unknown param on target command",
			mutate: func(s *BuildSchema) {
				s.Commands[0].RowActions[0].Params = []TableRowParam{{Param: "nope", Column: "input"}}
			},
			want: `has no param "nope"`,
		},
		{
			name: "both column and columns set",
			mutate: func(s *BuildSchema) {
				s.Commands[0].RowActions[0].Params = []TableRowParam{{Param: "device", Column: "input", Columns: []string{"name"}}}
			},
			want: `set column or columns, not both`,
		},
		{
			name: "file param binding rejected",
			mutate: func(s *BuildSchema) {
				s.Commands[0].RowActions[0].Command = "upload"
				s.Commands[0].RowActions[0].Params = []TableRowParam{{Param: "file", Column: "path"}}
			},
			want: `cannot be bound from a table cell`,
		},
		{
			name: "run mode missing required param without default",
			mutate: func(s *BuildSchema) {
				s.Commands[0].RowActions[0].Command = "shell"
				s.Commands[0].RowActions[0].Mode = RowActionRun
				s.Commands[0].RowActions[0].Params = nil
			},
			want: `must bind required param "command"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := baseRowActionSchema()
			s.Commands = append([]BuildCommand(nil), s.Commands...)
			s.Commands[0].RowActions = append([]TableRowAction(nil), s.Commands[0].RowActions...)
			tc.mutate(&s)
			err := ValidateBuildSchema(s)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got err=%v, want substring %q", err, tc.want)
			}
		})
	}
}
