package protocol

import (
	"bytes"
	"strings"
	"testing"
)

func TestNormalizeRegPath(t *testing.T) {
	cases := []struct {
		in         string
		wantNorm   string
		wantParent string
		wantErr    bool
	}{
		{"HKLM", "HKLM", "", false},
		{"HKEY_LOCAL_MACHINE\\", "HKLM", "", false},
		{`hkey_current_user\Software\Microsoft\`, `HKCU\Software\Microsoft`, `HKCU\Software`, false},
		{`HKEY_CLASSES_ROOT\CLSID`, `HKCR\CLSID`, `HKCR`, false},
		{`HKEY_USERS\.DEFAULT`, `HKU\.DEFAULT`, `HKU`, false},
		{`HKEY_CURRENT_CONFIG\System`, `HKCC\System`, `HKCC`, false},
		{"", "", "", true},
		{`\`, "", "", true},
		{`HKXX\Foo`, "", "", true},
		{`HKLM\Software\\Bar`, "", "", true},
	}
	for _, tc := range cases {
		norm, parent, err := NormalizeRegPath(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("%q: err=%v, wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && (norm != tc.wantNorm || parent != tc.wantParent) {
			t.Errorf("%q: got (%q, %q), want (%q, %q)", tc.in, norm, parent, tc.wantNorm, tc.wantParent)
		}
	}
}

func TestRegPieceWireAndNamed(t *testing.T) {
	mod := int64(1793347920)
	sz := uint64(12)
	bigSz := uint64(32768)
	item := ResultItem{
		T:    ItemResult,
		Task: bytes.Repeat([]byte{7}, 16),
		Seq:  0,
		Done: true,
		OK:   &[]bool{true}[0],
		Reg: []RegPieceWire{{
			ID:       0,
			Part:     0,
			Last:     true,
			Path:     `HKEY_CURRENT_USER\Software\App`,
			Modified: &mod,
			SID:      "S-1-5-21-1000",
			User:     `CORP\alice`,
			Subkeys:  []RegSubkeyWire{{Name: "Sub", Modified: &mod}},
			Values: []RegValueWire{
				{Name: "", Type: RegTypeSZ, Size: &sz, Data: "hello"},
				{Name: "Count", Type: RegTypeDWORD, Size: &[]uint64{4}[0], Data: uint64(42)},
				{Name: "Big", Type: RegTypeBinary, Size: &bigSz, Data: bytes.Repeat([]byte{0xab}, 64), Truncated: true},
				{Name: "Custom", Type: 99, Size: &[]uint64{2}[0], Data: []byte{1, 2}},
			},
		}},
	}
	b, err := MarshalCBOR(item)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("subkeys")) || bytes.Contains(b, []byte("truncated")) {
		t.Fatalf("wire names leaked: %x", b)
	}
	var back ResultItem
	if err := UnmarshalCBOR(b, &back); err != nil {
		t.Fatal(err)
	}
	if err := back.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	named := back.Reg[0].Named()
	if named.Path != `HKCU\Software\App` || named.SID != "S-1-5-21-1000" || named.User != `CORP\alice` || len(named.Subkeys) != 1 || len(named.Values) != 4 {
		t.Fatalf("named: %+v", named)
	}
	if named.Values[0].Type != "sz" || named.Values[1].Type != "dword" || !named.Values[2].Truncated {
		t.Fatalf("values: %+v", named.Values)
	}
	if named.Values[3].Type != RegTypeOther || named.Values[3].RawType == nil || *named.Values[3].RawType != 99 {
		t.Fatalf("custom type: %+v", named.Values[3])
	}

	for name, bad := range map[string]RegPieceWire{
		"no path on part 0":    {Part: 0},
		"path on part 1":       {Part: 1, Path: "HKLM"},
		"sid on part 1":        {Part: 1, SID: "S-1-5-18"},
		"user on part 1":       {Part: 1, User: `CORP\alice`},
		"msg without err":      {Part: 0, Path: "HKLM", Last: true, ErrMsg: "x"},
		"err with subkeys":     {Part: 0, Path: "HKLM", Last: true, Err: ListingErrDenied, Subkeys: []RegSubkeyWire{{Name: "a"}}},
		"err not last":         {Part: 0, Path: "HKLM", Err: ListingErrDenied},
		"subkey with slash":    {Part: 0, Path: "HKLM", Last: true, Subkeys: []RegSubkeyWire{{Name: `a\b`}}},
		"oversized inline str": {Part: 0, Path: "HKLM", Last: true, Values: []RegValueWire{{Name: "x", Type: RegTypeSZ, Data: strings.Repeat("a", MaxRegValueInline+1)}}},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
	}
}

func TestRegKeyAndRegWalkResultData(t *testing.T) {
	k := RegKey{
		Path:    `HKEY_CURRENT_USER\SOFTWARE\Test`,
		Parent:  `HKCU\SOFTWARE`,
		SID:     "S-1-5-21-1001",
		User:    `CORP\alice`,
		Subkeys: []RegSubkey{{Name: "Child"}},
		Values:  []RegValue{{Name: "", Type: "sz", Data: "ok"}},
	}
	raw, err := ResultData(k)
	if err != nil {
		t.Fatal(err)
	}
	gotKey, err := ReadRegKey(0, raw)
	if err != nil || gotKey.Path != `HKCU\SOFTWARE\Test` || gotKey.SID != "S-1-5-21-1001" || gotKey.User != `CORP\alice` || len(gotKey.Subkeys) != 1 || len(gotKey.Values) != 1 {
		t.Fatalf("ReadRegKey: %+v %v", gotKey, err)
	}

	w := RegWalk{Root: `HKCU\SOFTWARE`, Keys: 120, Values: 540, Matches: 3, Unread: 1, Current: `HKCU\SOFTWARE\Classes`, SID: "S-1-5-21-1001", User: `CORP\alice`}
	wire, err := WireResultData(w)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(wire, []byte("matches")) || bytes.Contains(wire, []byte("current")) || bytes.Contains(wire, []byte("sid")) {
		t.Fatalf("wire names leaked: %x", wire)
	}
	named, err := NamedResultData(ResultRegWalk, wire)
	if err != nil {
		t.Fatal(err)
	}
	gotWalk, err := ReadRegWalk(0, named)
	if err != nil || gotWalk.Keys != 120 || gotWalk.Matches != 3 || gotWalk.Current != `HKCU\SOFTWARE\Classes` || gotWalk.SID != "S-1-5-21-1001" || gotWalk.User != `CORP\alice` {
		t.Fatalf("ReadRegWalk: %+v %v", gotWalk, err)
	}

	users := RegUsers{
		Users: []RegUser{
			{SID: "S-1-5-18", User: `NT AUTHORITY\SYSTEM`, ProfilePath: `C:\Windows\system32\config\systemprofile`, Loaded: true},
			{SID: "S-1-5-21-1001", User: `CORP\alice`, ProfilePath: `C:\Users\alice`, Loaded: false},
		},
	}
	uWire, err := WireResultData(users)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(uWire, []byte("profile_path")) || bytes.Contains(uWire, []byte("loaded")) {
		t.Fatalf("wire names leaked: %x", uWire)
	}
	uNamed, err := NamedResultData(ResultRegUsers, uWire)
	if err != nil {
		t.Fatal(err)
	}
	gotUsers, err := ReadRegUsers(0, uNamed)
	if err != nil || len(gotUsers.Users) != 2 || gotUsers.Users[0].SID != "S-1-5-18" || !gotUsers.Users[0].Loaded || gotUsers.Users[1].Loaded || gotUsers.Users[1].ProfilePath != `C:\Users\alice` {
		t.Fatalf("ReadRegUsers: %+v %v", gotUsers, err)
	}
	badUsers, _ := WireResultData(RegUsers{Users: []RegUser{{User: `CORP\noname`, Loaded: true}}})
	badNamed, _ := NamedResultData(ResultRegUsers, badUsers)
	if _, err := ReadRegUsers(0, badNamed); err == nil {
		t.Fatal("ReadRegUsers: expected error for missing sid")
	}
}

func TestRegActionsAndRegValueFormat(t *testing.T) {
	cmds := []BuildCommand{
		{ID: "reg_users", Action: ActionListRegUsers, Result: ResultRegUsers},
		{ID: "reg_ls", Action: ActionListRegKey, Result: ResultRegKey, Params: []FieldSpec{
			{Key: "path", Num: 1, Type: FieldString, Required: true},
			{Key: "user", Num: 2, Type: FieldString, Default: ""},
		}},
		{ID: "reg_walk", Action: ActionWalkReg, Result: ResultRegWalk, Params: []FieldSpec{
			{Key: "path", Num: 1, Type: FieldString, Required: true},
			{Key: "user", Num: 2, Type: FieldString, Default: ""},
		}},
		{ID: "reg_find", Action: ActionSearchReg, Result: ResultRegWalk, Params: []FieldSpec{
			{Key: "path", Num: 1, Type: FieldString, Required: true},
			{Key: "query", Num: 2, Type: FieldString, Required: true},
			{Key: "user", Num: 3, Type: FieldString, Default: ""},
		}},
		{ID: "reg_mkdir", Action: ActionCreateRegKey, Params: []FieldSpec{
			{Key: "path", Num: 1, Type: FieldString, Required: true},
			{Key: "user", Num: 2, Type: FieldString, Default: ""},
		}},
		{ID: "reg_rmdir", Action: ActionDeleteRegKey, Params: []FieldSpec{
			{Key: "path", Num: 1, Type: FieldString, Required: true},
			{Key: "recursive", Num: 2, Type: FieldBool, Default: false},
			{Key: "user", Num: 3, Type: FieldString, Default: ""},
		}},
		{ID: "reg_set", Action: ActionSetRegValue, Params: []FieldSpec{
			{Key: "path", Num: 1, Type: FieldString, Required: true},
			{Key: "name", Num: 2, Type: FieldString, Default: ""},
			{Key: "value", Num: 3, Type: FieldStructured, Required: true, Format: FormatRegValue},
			{Key: "user", Num: 4, Type: FieldString, Default: ""},
		}},
		{ID: "reg_delval", Action: ActionDeleteRegValue, Params: []FieldSpec{
			{Key: "path", Num: 1, Type: FieldString, Required: true},
			{Key: "name", Num: 2, Type: FieldString, Default: ""},
			{Key: "user", Num: 3, Type: FieldString, Default: ""},
		}},
	}
	for _, c := range cmds {
		if err := validateBuildCommand(c, nil); err != nil {
			t.Errorf("%s: %v", c.ID, err)
		}
	}
	if err := validateBuildCommand(BuildCommand{
		ID: "reg_ls_missing_user", Action: ActionListRegKey, Result: ResultRegKey,
		Params: []FieldSpec{{Key: "path", Num: 1, Type: FieldString, Required: true}},
	}, nil); err == nil {
		t.Error("expected error when list_reg_key omits user param")
	}

	// Test ParseRegValueArg + ArgRegValue roundtrip.
	valid := []struct {
		in       map[string]any
		wantType uint64
		wantData any
	}{
		{map[string]any{"type": "sz", "data": "abc"}, RegTypeSZ, "abc"},
		{map[string]any{"type": "expand_sz"}, RegTypeExpandSZ, ""},
		{map[string]any{"type": "multi_sz", "data": []any{"a", "b"}}, RegTypeMultiSZ, []string{"a", "b"}},
		{map[string]any{"type": "dword", "data": "0x1f90"}, RegTypeDWORD, uint64(0x1f90)},
		{map[string]any{"type": "dword_be", "data": float64(42)}, RegTypeDWORDBE, uint64(42)},
		{map[string]any{"type": "qword", "data": "18446744073709551615"}, RegTypeQWORD, ^uint64(0)},
		{map[string]any{"type": "binary", "data": "deadbeef"}, RegTypeBinary, []byte{0xde, 0xad, 0xbe, 0xef}},
		{map[string]any{"type": "none", "data": map[string]any{"$bytes": "AQID"}}, RegTypeNone, []byte{1, 2, 3}},
	}
	for _, tc := range valid {
		arg, err := ParseRegValueArg(tc.in)
		if err != nil {
			t.Fatalf("%v: %v", tc.in, err)
		}
		if arg.Type != tc.wantType {
			t.Fatalf("%v: type %d, want %d", tc.in, arg.Type, tc.wantType)
		}
		wire := Args{3: arg}
		b, err := MarshalCBOR(wire)
		if err != nil {
			t.Fatal(err)
		}
		var back Args
		if err := UnmarshalCBOR(b, &back); err != nil {
			t.Fatal(err)
		}
		got, err := ArgRegValue(back, uint64(3))
		if err != nil || got == nil || got.Type != tc.wantType {
			t.Fatalf("ArgRegValue %v: got=%+v err=%v", tc.in, got, err)
		}
	}

	invalid := []any{
		"not an object",
		map[string]any{"type": "sz", "extra": 1},
		map[string]any{"type": "sz", "data": "a\x00b"},
		map[string]any{"type": "dword"},
		map[string]any{"type": "dword", "data": int64(1 << 33)},
		map[string]any{"type": "qword", "data": -1},
		map[string]any{"type": "binary", "data": "abc"},
		map[string]any{"type": "unknown", "data": "x"},
	}
	for _, bad := range invalid {
		if _, err := ParseRegValueArg(bad); err == nil {
			t.Errorf("expected error for %#v", bad)
		}
	}
}
