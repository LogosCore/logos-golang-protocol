package protocol

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

func dynamicTestSchema() BuildSchema {
	return BuildSchema{
		SchemaVersion: BuildSchemaV3,
		Version:       1,
		MinionConfig:  true,
		Crypto:        CryptoAES256CBCHMACSHA256,
		DynamicCommands: &BuildDynamicCommands{
			Add:    true,
			Remove: true,
		},
		Channels: []BuildChannel{
			{
				ModuleName: "http",
				Num:        1,
				Versions:   []int{1},
				Kinds:      []BuildKind{{Kind: KindReverseCall}},
			},
		},
		Targets: []BuildTarget{
			{
				ID:        "windows-exe",
				Format:    "exe",
				Platforms: []string{"windows/amd64"},
			},
			{
				ID:        "linux-static",
				Format:    "elf",
				Platforms: []string{"linux/amd64"},
				DynamicCommands: &DynamicCommandsOverride{
					Add:    Bool(false),
					Remove: Bool(false),
				},
			},
			{
				ID:        "zip-bundle",
				Kind:      BuildKindBundle,
				Format:    "zip",
				Platforms: []string{"any/any"},
				Inputs:    []BuildInput{{Key: "payload", Required: true}},
			},
		},
		Commands: []BuildCommand{
			{ID: "sleep", Op: 1, Required: true},
			{ID: "exit", Op: 2, Required: true},
			{ID: "ls", Op: 3, Default: true},
			{ID: "download", Op: 4},
			{ID: "rm", Op: 5},
			{
				ID: "early-hook",
				Op: 6,
				DynamicCommands: &DynamicCommandsOverride{
					Add:    Bool(false),
					Remove: Bool(false),
				},
			},
			{
				ID: "bof",
				Op: 7,
				DynamicCommands: &DynamicCommandsOverride{
					RemovePrepare: Bool(true),
				},
			},
			{
				ID:     "old-cmd",
				Op:     8,
				Legacy: true,
			},
			{
				ID:        "archive",
				Composite: true,
				Uses:      []string{"ls", "download", "rm"},
			},
			{
				ID:        "stage-run",
				Op:        9,
				Composite: true,
				Uses:      []string{"ls", "early-hook"},
			},
		},
	}
}

func TestDynamicCommandsSchemaCascadeAndValidation(t *testing.T) {
	s := dynamicTestSchema()
	if err := ValidateBuildSchema(s); err != nil {
		t.Fatalf("valid schema rejected: %v", err)
	}
	if !s.NeedsCommandPreparer() {
		t.Fatal("expected NeedsCommandPreparer to be true")
	}

	win, _ := s.Target("windows-exe")
	lin, _ := s.Target("linux-static")
	bun, _ := s.Target("zip-bundle")

	if !s.TargetHasCommandLoader(win) {
		t.Fatal("windows-exe should support command loader")
	}
	if add, rem := s.TargetSupportsCommandLoader(win); !add || !rem {
		t.Fatalf("windows-exe loader = (%v, %v), want (true, true)", add, rem)
	}
	if s.TargetHasCommandLoader(lin) {
		t.Fatal("linux-static disabled dynamic commands and should have no loader")
	}
	if s.TargetHasCommandLoader(bun) {
		t.Fatal("bundle target must never have command loader")
	}

	// Required clamps Remove to false.
	sleepCmd, _ := s.Command("sleep")
	if eff := s.CommandDynamicCommands(win, sleepCmd); eff.Remove || eff.RemovePrepare {
		t.Fatalf("required command effective dynamic = %+v, want Remove=false", eff)
	}
	// Legacy clamps Add to false, keeps Remove true.
	oldCmd, _ := s.Command("old-cmd")
	if eff := s.CommandDynamicCommands(win, oldCmd); eff.Add || !eff.Remove {
		t.Fatalf("legacy command effective dynamic = %+v, want Add=false Remove=true", eff)
	}
	// Static override on command.
	hookCmd, _ := s.Command("early-hook")
	if eff := s.CommandDynamicCommands(win, hookCmd); eff.Add || eff.Remove {
		t.Fatalf("early-hook effective dynamic = %+v, want false/false", eff)
	}
	// RemovePrepare inherited with Remove=true.
	bofCmd, _ := s.Command("bof")
	if eff := s.CommandDynamicCommands(win, bofCmd); !eff.Add || !eff.Remove || !eff.RemovePrepare {
		t.Fatalf("bof effective dynamic = %+v, want Add/Remove/RemovePrepare all true", eff)
	}
	// Op-less composite resolves to all false.
	archCmd, _ := s.Command("archive")
	if eff := s.CommandDynamicCommands(win, archCmd); eff != (BuildDynamicCommands{}) {
		t.Fatalf("op-less composite effective dynamic = %+v, want zero", eff)
	}

	// Core commands "load" and "unload" cannot be declared by a schema.
	for _, reserved := range []string{CommandLoad, CommandUnload} {
		bad := dynamicTestSchema()
		bad.Commands = append(bad.Commands, BuildCommand{ID: reserved, Op: 99})
		if err := ValidateBuildSchema(bad); err == nil || !strings.Contains(err.Error(), "core's own command") {
			t.Fatalf("expected %q to be rejected as core command, got %v", reserved, err)
		}
	}

	// Invalid declarations.
	t.Run("required cannot explicitly allow remove", func(t *testing.T) {
		bad := dynamicTestSchema()
		bad.Commands[0].DynamicCommands = &DynamicCommandsOverride{Remove: Bool(true)}
		if err := ValidateBuildSchema(bad); err == nil || !strings.Contains(err.Error(), "required command cannot allow remove") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("legacy cannot explicitly allow add", func(t *testing.T) {
		bad := dynamicTestSchema()
		idx := slices.IndexFunc(bad.Commands, func(c BuildCommand) bool { return c.ID == "old-cmd" })
		bad.Commands[idx].DynamicCommands = &DynamicCommandsOverride{Add: Bool(true)}
		if err := ValidateBuildSchema(bad); err == nil || !strings.Contains(err.Error(), "legacy command cannot allow add") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("op-less composite cannot declare dynamic_commands", func(t *testing.T) {
		bad := dynamicTestSchema()
		idx := slices.IndexFunc(bad.Commands, func(c BuildCommand) bool { return c.ID == "archive" })
		bad.Commands[idx].DynamicCommands = &DynamicCommandsOverride{Add: Bool(true)}
		if err := ValidateBuildSchema(bad); err == nil || !strings.Contains(err.Error(), "composite with no op") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("remove_prepare without remove", func(t *testing.T) {
		bad := dynamicTestSchema()
		bad.DynamicCommands = &BuildDynamicCommands{Add: true, Remove: false, RemovePrepare: true}
		if err := ValidateBuildSchema(bad); err == nil || !strings.Contains(err.Error(), "remove_prepare requires remove") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("bundle target rejects dynamic_commands", func(t *testing.T) {
		bad := dynamicTestSchema()
		idx := slices.IndexFunc(bad.Targets, func(tg BuildTarget) bool { return tg.ID == "zip-bundle" })
		bad.Targets[idx].DynamicCommands = &DynamicCommandsOverride{Add: Bool(true)}
		if err := ValidateBuildSchema(bad); err == nil || !strings.Contains(err.Error(), "bundle target has no sessions") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("pure bundle schema rejects dynamic_commands", func(t *testing.T) {
		pure := BuildSchema{
			SchemaVersion:   BuildSchemaV3,
			Version:         1,
			DynamicCommands: &BuildDynamicCommands{Add: true},
			Targets: []BuildTarget{{
				ID:        "zip",
				Kind:      BuildKindBundle,
				Format:    "zip",
				Platforms: []string{"any/any"},
				Inputs:    []BuildInput{{Key: "in", Required: true}},
			}},
		}
		if err := ValidateBuildSchema(pure); err == nil || !strings.Contains(err.Error(), "dynamic_commands") {
			t.Fatalf("got %v", err)
		}
	})
}

func TestExpandLoadAndResolveUnload(t *testing.T) {
	s := dynamicTestSchema()
	win, _ := s.Target("windows-exe")

	// Loading op-less composite "archive" when only sleep, exit, ls are active
	// expands to missing dependencies download (op 4) and rm (op 5).
	cmds, ops, err := s.ExpandLoadCommands(win, "windows/amd64", []string{"sleep", "exit", "ls"}, []string{"archive"})
	if err != nil {
		t.Fatalf("ExpandLoadCommands(archive): %v", err)
	}
	if !slices.Equal(cmds, []string{"download", "rm"}) || !slices.Equal(ops, []int{4, 5}) {
		t.Fatalf("got cmds=%v ops=%v, want [download rm] [4 5]", cmds, ops)
	}

	// Loading composite "stage-run" fails when its dependency "early-hook" is
	// not active and cannot be dynamically added.
	if _, _, err := s.ExpandLoadCommands(win, "windows/amd64", []string{"sleep", "exit"}, []string{"stage-run"}); err == nil || !strings.Contains(err.Error(), "early-hook") {
		t.Fatalf("expected missing static dependency error, got %v", err)
	}
	// Once "early-hook" was baked in, loading "stage-run" loads both "ls" and "stage-run".
	cmds, ops, err = s.ExpandLoadCommands(win, "windows/amd64", []string{"sleep", "exit", "early-hook"}, []string{"stage-run"})
	if err != nil {
		t.Fatalf("ExpandLoadCommands(stage-run with early-hook active): %v", err)
	}
	if !slices.Equal(cmds, []string{"ls", "stage-run"}) || !slices.Equal(ops, []int{3, 9}) {
		t.Fatalf("got cmds=%v ops=%v, want [ls stage-run] [3 9]", cmds, ops)
	}

	// Unload checks: required rejected, non-removable rejected, remove_prepare detected.
	if _, _, _, err := s.ResolveUnloadCommands(win, "windows/amd64", []string{"sleep", "exit", "ls"}, []string{"sleep"}); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("expected required unload error, got %v", err)
	}
	if _, _, _, err := s.ResolveUnloadCommands(win, "windows/amd64", []string{"sleep", "exit", "early-hook"}, []string{"early-hook"}); err == nil || !strings.Contains(err.Error(), "cannot be unloaded") {
		t.Fatalf("expected static command unload error, got %v", err)
	}
	cmds, ops, prep, err := s.ResolveUnloadCommands(win, "windows/amd64", []string{"sleep", "exit", "ls", "bof"}, []string{"bof", "ls"})
	if err != nil {
		t.Fatalf("ResolveUnloadCommands: %v", err)
	}
	if !prep || !slices.Equal(cmds, []string{"ls", "bof"}) || !slices.Equal(ops, []int{3, 7}) {
		t.Fatalf("got cmds=%v ops=%v prep=%v", cmds, ops, prep)
	}

	// CommandsForOps resolves known ops in schema order and ignores unknown ones.
	if got := s.CommandsForOps([]uint64{7, 1, 999, 2}); !slices.Equal(got, []string{"sleep", "exit", "bof"}) {
		t.Fatalf("CommandsForOps = %v", got)
	}
}

func TestBuildRequestAndMinionConfigCommandLoader(t *testing.T) {
	s := configSchema()
	s.DynamicCommands = &BuildDynamicCommands{Add: true, Remove: true}
	s.Targets = append(s.Targets, BuildTarget{
		ID:              "static-elf",
		Format:          "elf",
		Platforms:       []string{"linux/amd64"},
		DynamicCommands: &DynamicCommandsOverride{Add: Bool(false), Remove: Bool(false)},
	})
	if err := ValidateBuildSchema(s); err != nil {
		t.Fatal(err)
	}

	req := configRequest(t)
	req.CommandLoader = true
	cfgBytes, err := EncodeMinionConfig(s, req, configChannels)
	if err != nil {
		t.Fatalf("EncodeMinionConfig: %v", err)
	}
	req.MinionConfig = cfgBytes
	if probs := ValidateBuildRequest(s, req); probs != nil {
		t.Fatalf("unexpected problems: %v", probs)
	}
	decoded, err := ReadMinionConfig(cfgBytes)
	if err != nil {
		t.Fatalf("ReadMinionConfig: %v", err)
	}
	if !decoded.CommandLoader {
		t.Fatal("expected decoded MinionConfig.CommandLoader to be true")
	}
	if keys := keysOfCBOR(t, cfgBytes); !slices.Contains(keys, uint64(11)) {
		t.Fatalf("expected key 11 in MinionConfig CBOR, got %v", keys)
	}

	// Mismatched MinionConfig.CommandLoader is caught.
	reqOff := req
	reqOff.CommandLoader = false
	if probs := ValidateBuildRequest(s, reqOff); probs["minion_config"] == "" {
		t.Fatalf("expected minion_config mismatch problem, got %v", probs)
	}

	// Target without dynamic commands rejects CommandLoader=true.
	reqStatic := req
	reqStatic.Target = "static-elf"
	cfgStatic, err := EncodeMinionConfig(s, reqStatic, configChannels)
	if err != nil {
		t.Fatal(err)
	}
	reqStatic.MinionConfig = cfgStatic
	if probs := ValidateBuildRequest(s, reqStatic); probs["command_loader"] == "" {
		t.Fatalf("expected command_loader problem on static-elf, got %v", probs)
	}
}

func TestPrepareCommandsRPCValidation(t *testing.T) {
	s := dynamicTestSchema()
	req := PrepareCommandsRequest{
		TaskID:          "7c9e6679-7425-40de-944b-e07fc1f90ae7",
		OperationID:     "6a1f3c0e-2d4b-4e8f-9a7c-5b3d1e0f2a9c",
		SessionID:       "1b4e28ba-2fa1-41d2-883f-0016d3cca427",
		BuildID:         "5b0c4f6e-8a1d-4c2b-9e7f-3d2a1b0c9e8f",
		Deadline:        time.Now().Add(5 * time.Minute),
		Action:          PrepareActionAdd,
		Commands:        []string{"ls", "bof"},
		Ops:             []int{3, 7},
		CurrentCommands: []string{"sleep", "exit"},
		CurrentOps:      []int{1, 2},
		Target:          "windows-exe",
		Platform:        "windows/amd64",
		OS:              "windows",
		Arch:            "amd64",
		Build:           PrepareCommandsBuild{SchemaVersion: 1, FactoryVersion: "0.1.0"},
		UploadURL:       "/api/factory/tasks/7c9e6679-7425-40de-944b-e07fc1f90ae7/payload?sig=abc",
	}
	if err := req.ValidateFor(s); err != nil {
		t.Fatalf("valid add request rejected: %v", err)
	}

	// Remove succeeds when at least one command declares remove_prepare (bof).
	reqRem := req
	reqRem.Action = PrepareActionRemove
	if err := reqRem.ValidateFor(s); err != nil {
		t.Fatalf("valid remove request rejected: %v", err)
	}

	// Remove without any remove_prepare command is rejected by ValidateFor.
	reqNoPrep := reqRem
	reqNoPrep.Commands = []string{"ls"}
	reqNoPrep.Ops = []int{3}
	if err := reqNoPrep.ValidateFor(s); err == nil || !strings.Contains(err.Error(), "remove_prepare") {
		t.Fatalf("expected remove_prepare error, got %v", err)
	}

	// Reply checks.
	if err := (PrepareCommandsReply{Payload: []byte("tiny")}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (PrepareCommandsReply{PayloadUploaded: true}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (PrepareCommandsReply{}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (PrepareCommandsReply{Payload: []byte("x"), PayloadUploaded: true}).Validate(); err == nil {
		t.Fatal("expected inline+uploaded exclusivity error")
	}
	if err := (PrepareCommandsReply{Payload: make([]byte, MaxPreparePayloadInline+1)}).Validate(); err == nil {
		t.Fatal("expected inline size limit error")
	}
}

func TestDynamicCommandWireItemsAndEnvelopes(t *testing.T) {
	taskID := bytes.Repeat([]byte{0x42}, 16)
	xferID := bytes.Repeat([]byte{0x99}, 16)
	sha := bytes.Repeat([]byte{0xab}, 32)

	// 1. HelloItem.Ops: nil (absent), empty slice (0 commands), populated slice.
	for _, tc := range []struct {
		name    string
		ops     *[]uint64
		wantNil bool
	}{
		{"absent", nil, true},
		{"empty", &[]uint64{}, false},
		{"populated", &[]uint64{1, 2, 7}, false},
	} {
		t.Run("hello_"+tc.name, func(t *testing.T) {
			h := HelloItem{T: ItemHello, OS: "linux", Arch: "amd64", Ops: tc.ops}
			if err := h.Validate(); err != nil {
				t.Fatal(err)
			}
			for _, env := range []MessageEnvelope{CBOREnvelope, JSONEnvelope} {
				rawItem, err := MarshalCBOR(h)
				if err != nil {
					t.Fatal(err)
				}
				msgCBOR, err := MarshalCBOR(MinionMessage{V: MinionMessageV3, ID: taskID, Items: []cbor.RawMessage{rawItem}})
				if err != nil {
					t.Fatal(err)
				}
				wire, err := env.WriteMessage(msgCBOR)
				if err != nil {
					t.Fatal(err)
				}
				backMsgCBOR, err := env.ReadMessage(wire)
				if err != nil {
					t.Fatal(err)
				}
				var mm MinionMessage
				if err := UnmarshalCBOR(backMsgCBOR, &mm); err != nil {
					t.Fatal(err)
				}
				var back HelloItem
				if err := UnmarshalCBOR(mm.Items[0], &back); err != nil {
					t.Fatal(err)
				}
				if tc.wantNil {
					if back.Ops != nil {
						t.Fatalf("%s: expected nil Ops, got %v", env.Name(), *back.Ops)
					}
				} else {
					if back.Ops == nil || !slices.Equal(*back.Ops, *tc.ops) {
						t.Fatalf("%s: got %v, want %v", env.Name(), back.Ops, *tc.ops)
					}
				}
			}
		})
	}

	// Duplicate or 0 op in HelloItem.Ops fails validation.
	if err := (HelloItem{T: ItemHello, OS: "linux", Arch: "amd64", Ops: &[]uint64{1, 1}}).Validate(); err == nil {
		t.Fatal("duplicate op in hello passed")
	}

	// 2. CommandUpdateItem & CommandCtlItem round-trip across CBOR, JSON, and PackIn/UnpackIn.
	upd := CommandUpdateItem{T: ItemCommandUpdate, Ops: []uint64{}}
	if err := upd.Validate(); err != nil {
		t.Fatal(err)
	}
	ctlInline := CommandCtlItem{
		T:       ItemCommandCtl,
		Task:    taskID,
		Action:  CommandActionAdd,
		Ops:     []uint64{3, 7},
		Payload: bytes.Repeat([]byte("module-code-"), 40),
	}
	if err := ctlInline.Validate(); err != nil {
		t.Fatal(err)
	}
	ctlFile := CommandCtlItem{
		T:      ItemCommandCtl,
		Task:   taskID,
		Action: CommandActionAdd,
		Ops:    []uint64{7},
		File:   &FileOffer{Xfer: xferID, Name: "bof.bin", Size: 65536, SHA256: sha},
	}
	if err := ctlFile.Validate(); err != nil {
		t.Fatal(err)
	}

	for _, env := range []MessageEnvelope{CBOREnvelope, JSONEnvelope} {
		rawCtl, err := MarshalCBOR(ctlInline)
		if err != nil {
			t.Fatal(err)
		}
		packed, didPack, err := PackIn(env, rawCtl)
		if err != nil || !didPack {
			t.Fatalf("%s PackIn: packed=%v err=%v", env.Name(), didPack, err)
		}
		unpacked, err := UnpackIn(env, packed, MaxMinionMessageSize)
		if err != nil {
			t.Fatalf("%s UnpackIn: %v", env.Name(), err)
		}
		var back CommandCtlItem
		if err := UnmarshalCBOR(unpacked, &back); err != nil || back.Validate() != nil {
			t.Fatalf("%s decode CommandCtlItem: %v", env.Name(), err)
		}
		if !bytes.Equal(back.Payload, ctlInline.Payload) || !slices.Equal(back.Ops, ctlInline.Ops) {
			t.Fatalf("%s mismatch: %+v", env.Name(), back)
		}

		rawUpd, err := MarshalCBOR(upd)
		if err != nil {
			t.Fatal(err)
		}
		writtenUpd, err := env.WriteItem(rawUpd)
		if err != nil {
			t.Fatal(err)
		}
		readUpd, err := env.ReadItem(writtenUpd)
		if err != nil {
			t.Fatal(err)
		}
		var backUpd CommandUpdateItem
		if err := UnmarshalCBOR(readUpd, &backUpd); err != nil || backUpd.Validate() != nil || len(backUpd.Ops) != 0 {
			t.Fatalf("%s empty CommandUpdateItem round-trip: %+v %v", env.Name(), backUpd, err)
		}
	}

	// Invalid CommandCtlItem cases.
	for name, bad := range map[string]CommandCtlItem{
		"bad task":          {T: ItemCommandCtl, Task: []byte{1}, Action: CommandActionAdd, Ops: []uint64{1}},
		"bad action":        {T: ItemCommandCtl, Task: taskID, Action: 3, Ops: []uint64{1}},
		"empty ops":         {T: ItemCommandCtl, Task: taskID, Action: CommandActionRemove},
		"both payload+file": {T: ItemCommandCtl, Task: taskID, Action: CommandActionAdd, Ops: []uint64{3}, Payload: []byte{1}, File: ctlFile.File},
		"stream file":       {T: ItemCommandCtl, Task: taskID, Action: CommandActionAdd, Ops: []uint64{3}, File: &FileOffer{Xfer: xferID, Name: "s.bin", Stream: true}},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("%s: unexpectedly valid", name)
		}
	}
}
