package protocol

import (
	"errors"
	"fmt"
	"strings"

	"github.com/fxamacker/cbor/v2"
)

// Windows registry listings and values (docs: contracts/registry-browser.md,
// contracts/minion-messages/tasks-and-results/, Registry listings).

// MaxRegValueInline is the inline cap (16 KiB) for a registry value's data
// on a reg-piece or reg_key result.
const MaxRegValueInline = 16 << 10

// Win32 REG_* value type constants used on RegValueWire.Type and RegValueArg.Type.
const (
	RegTypeNone                     uint64 = 0
	RegTypeSZ                       uint64 = 1
	RegTypeExpandSZ                 uint64 = 2
	RegTypeBinary                   uint64 = 3
	RegTypeDWORD                    uint64 = 4
	RegTypeDWORDBE                  uint64 = 5
	RegTypeLink                     uint64 = 6
	RegTypeMultiSZ                  uint64 = 7
	RegTypeResourceList             uint64 = 8
	RegTypeFullResourceDescriptor   uint64 = 9
	RegTypeResourceRequirementsList uint64 = 10
	RegTypeQWORD                    uint64 = 11
)

// RegTypeOther is the named type for a Win32 dwType this version does not name;
// RawType carries the numeric value.
const RegTypeOther = "other"

var regTypeNames = map[uint64]string{
	RegTypeNone:                     "none",
	RegTypeSZ:                       "sz",
	RegTypeExpandSZ:                 "expand_sz",
	RegTypeBinary:                   "binary",
	RegTypeDWORD:                    "dword",
	RegTypeDWORDBE:                  "dword_be",
	RegTypeLink:                     "link",
	RegTypeMultiSZ:                  "multi_sz",
	RegTypeResourceList:             "resource_list",
	RegTypeFullResourceDescriptor:   "full_resource_descriptor",
	RegTypeResourceRequirementsList: "resource_requirements_list",
	RegTypeQWORD:                    "qword",
}

var regTypeCodes = map[string]uint64{
	"none":                       RegTypeNone,
	"sz":                         RegTypeSZ,
	"expand_sz":                  RegTypeExpandSZ,
	"binary":                     RegTypeBinary,
	"dword":                      RegTypeDWORD,
	"dword_be":                   RegTypeDWORDBE,
	"link":                       RegTypeLink,
	"multi_sz":                   RegTypeMultiSZ,
	"resource_list":              RegTypeResourceList,
	"full_resource_descriptor":   RegTypeFullResourceDescriptor,
	"resource_requirements_list": RegTypeResourceRequirementsList,
	"qword":                      RegTypeQWORD,
}

// RegTypeName returns the named registry value type for a Win32 dwType, or
// RegTypeOther ("other") for one this version does not name.
func RegTypeName(t uint64) string {
	if name, ok := regTypeNames[t]; ok {
		return name
	}
	return RegTypeOther
}

// RegTypeCode returns the Win32 REG_* code for a named registry value type.
func RegTypeCode(name string) (uint64, bool) {
	code, ok := regTypeCodes[name]
	return code, ok
}

var regHiveAliases = map[string]string{
	"HKCR":                  "HKCR",
	"HKEY_CLASSES_ROOT":     "HKCR",
	"HKCU":                  "HKCU",
	"HKEY_CURRENT_USER":     "HKCU",
	"HKLM":                  "HKLM",
	"HKEY_LOCAL_MACHINE":    "HKLM",
	"HKU":                   "HKU",
	"HKEY_USERS":            "HKU",
	"HKCC":                  "HKCC",
	"HKEY_CURRENT_CONFIG":   "HKCC",
}

// NormalizeRegPath normalizes a Windows registry key path: its leading hive is
// mapped to its short uppercase form (HKCR, HKCU, HKLM, HKU, HKCC), trailing
// backslashes are trimmed, and empty path segments are rejected. It returns the
// normalized path and its parent key (empty at a hive root).
func NormalizeRegPath(path string) (normalized, parent string, err error) {
	if path == "" {
		return "", "", errors.New("registry path is empty")
	}
	trimmed := strings.TrimRight(path, `\`)
	if trimmed == "" {
		return "", "", errors.New("registry path has no hive")
	}
	hive, rest, hasRest := strings.Cut(trimmed, `\`)
	shortHive, ok := regHiveAliases[strings.ToUpper(hive)]
	if !ok {
		return "", "", fmt.Errorf("registry path %q does not start with a known hive", path)
	}
	if !hasRest {
		return shortHive, "", nil
	}
	parts := strings.Split(rest, `\`)
	for _, seg := range parts {
		if seg == "" {
			return "", "", fmt.Errorf("registry path %q has an empty key segment", path)
		}
	}
	normalized = shortHive + `\` + strings.Join(parts, `\`)
	if len(parts) == 1 {
		parent = shortHive
	} else {
		parent = shortHive + `\` + strings.Join(parts[:len(parts)-1], `\`)
	}
	return normalized, parent, nil
}

// RegPieceWire is a piece of a Windows registry key listing as it travels on
// ResultItem.Reg (numbered throughout). Core turns it into a RegPiece (Named).
type RegPieceWire struct {
	ID       uint64          `cbor:"1,keyasint"`
	Part     uint64          `cbor:"2,keyasint"`
	Last     bool            `cbor:"3,keyasint,omitempty"`
	Path     string          `cbor:"4,keyasint,omitempty"`
	Modified *int64          `cbor:"5,keyasint,omitempty"`
	Subkeys  []RegSubkeyWire `cbor:"6,keyasint,omitempty"`
	Values   []RegValueWire  `cbor:"7,keyasint,omitempty"`
	Partial  bool            `cbor:"8,keyasint,omitempty"`
	Err      int             `cbor:"9,keyasint,omitempty"`
	ErrMsg   string          `cbor:"10,keyasint,omitempty"`
	SID      string          `cbor:"11,keyasint,omitempty"`
	User     string          `cbor:"12,keyasint,omitempty"`
}

// RegSubkeyWire is a subkey entry as it travels in a RegPieceWire.
type RegSubkeyWire struct {
	Name     string         `cbor:"1,keyasint"`
	Modified *int64         `cbor:"2,keyasint,omitempty"`
	X        map[string]any `cbor:"3,keyasint,omitempty"`
}

// RegValueWire is a value entry as it travels in a RegPieceWire.
type RegValueWire struct {
	Name      string         `cbor:"1,keyasint"`
	Type      uint64         `cbor:"2,keyasint"`
	Size      *uint64        `cbor:"3,keyasint,omitempty"`
	Data      any            `cbor:"4,keyasint,omitempty"`
	Truncated bool           `cbor:"5,keyasint,omitempty"`
	X         map[string]any `cbor:"6,keyasint,omitempty"`
}

// Validate checks the wire piece and its named form.
func (p RegPieceWire) Validate() error {
	if p.Err < 0 {
		return fmt.Errorf("reg listing %d: err is a code", p.ID)
	}
	if p.Err == 0 && p.ErrMsg != "" {
		return fmt.Errorf("reg listing %d: err_msg comes with err", p.ID)
	}
	if p.Part == 0 && p.Path != "" {
		if _, _, err := NormalizeRegPath(p.Path); err != nil {
			return fmt.Errorf("reg listing %d: %w", p.ID, err)
		}
	}
	return p.Named().Validate()
}

// Named turns the wire piece into the named RegPiece core keeps.
func (p RegPieceWire) Named() RegPiece {
	path := p.Path
	if norm, _, err := NormalizeRegPath(p.Path); err == nil {
		path = norm
	}
	out := RegPiece{
		ID:       p.ID,
		Part:     p.Part,
		Last:     p.Last,
		Path:     path,
		Modified: p.Modified,
		Partial:  p.Partial,
		Err:      listingErrText(p.Err, p.ErrMsg),
		SID:      p.SID,
		User:     p.User,
	}
	if p.Subkeys != nil {
		out.Subkeys = make([]RegSubkey, len(p.Subkeys))
		for i, sk := range p.Subkeys {
			out.Subkeys[i] = RegSubkey(sk)
		}
	}
	if p.Values != nil {
		out.Values = make([]RegValue, len(p.Values))
		for i, v := range p.Values {
			typeName := RegTypeName(v.Type)
			var rawType *uint64
			if typeName == RegTypeOther {
				t := v.Type
				rawType = &t
			}
			out.Values[i] = RegValue{
				Name:      v.Name,
				Type:      typeName,
				RawType:   rawType,
				Size:      v.Size,
				Data:      v.Data,
				Truncated: v.Truncated,
				X:         v.X,
			}
		}
	}
	return out
}

// RegPiece is a piece of what a task saw of a Windows host's registry, as core
// keeps it.
type RegPiece struct {
	ID       uint64
	Part     uint64
	Last     bool
	Path     string
	Modified *int64
	Subkeys  []RegSubkey
	Values   []RegValue
	Partial  bool
	Err      string
	SID      string
	User     string
}

// Validate checks a named registry listing piece.
func (p RegPiece) Validate() error {
	if p.Part == 0 {
		if _, _, err := NormalizeRegPath(p.Path); err != nil {
			return fmt.Errorf("reg listing %d: %w", p.ID, err)
		}
	} else if p.Path != "" || p.Modified != nil || p.SID != "" || p.User != "" {
		return fmt.Errorf("reg listing %d: only the first piece has path, modified, sid and user", p.ID)
	}
	if p.Err != "" && (p.Part != 0 || !p.Last || len(p.Subkeys) > 0 || len(p.Values) > 0) {
		return fmt.Errorf("reg listing %d: an unreadable key is one last piece, without subkeys or values", p.ID)
	}
	if err := validateRegSubkeys(p.Subkeys); err != nil {
		return fmt.Errorf("reg listing %d: %w", p.ID, err)
	}
	if err := validateRegValues(p.Values); err != nil {
		return fmt.Errorf("reg listing %d: %w", p.ID, err)
	}
	return nil
}

// RegKey is a reg_key part's data: one registry key's subkeys and values.
type RegKey struct {
	Path     string      `cbor:"path" json:"path"`
	Parent   string      `cbor:"parent,omitempty" json:"parent,omitempty"`
	Modified *int64      `cbor:"modified,omitempty" json:"modified,omitempty"`
	SID      string      `cbor:"sid,omitempty" json:"sid,omitempty"`
	User     string      `cbor:"user,omitempty" json:"user,omitempty"`
	Subkeys  []RegSubkey `cbor:"subkeys" json:"subkeys"`
	Values   []RegValue  `cbor:"values" json:"values"`
}

// RegSubkey is a subkey of a RegKey or RegPiece.
type RegSubkey struct {
	Name     string         `cbor:"name" json:"name"`
	Modified *int64         `cbor:"modified,omitempty" json:"modified,omitempty"`
	X        map[string]any `cbor:"x,omitempty" json:"x,omitempty"`
}

// RegValue is a value of a RegKey or RegPiece.
type RegValue struct {
	Name      string         `cbor:"name" json:"name"`
	Type      string         `cbor:"type" json:"type"`
	RawType   *uint64        `cbor:"raw_type,omitempty" json:"raw_type,omitempty"`
	Size      *uint64        `cbor:"size,omitempty" json:"size,omitempty"`
	Data      any            `cbor:"data,omitempty" json:"data,omitempty"`
	Truncated bool           `cbor:"truncated,omitempty" json:"truncated,omitempty"`
	X         map[string]any `cbor:"x,omitempty" json:"x,omitempty"`
}

// ReadRegKey decodes a reg_key part's data and checks it.
func ReadRegKey(seq uint64, data cbor.RawMessage) (*RegKey, error) {
	var k RegKey
	if err := cborDec.Unmarshal(data, &k); err != nil {
		return nil, fmt.Errorf("reg_key: %w", err)
	}
	if seq == 0 {
		norm, _, err := NormalizeRegPath(k.Path)
		if err != nil {
			return nil, fmt.Errorf("reg_key: %w", err)
		}
		k.Path = norm
	} else if k.Path != "" || k.Parent != "" || k.Modified != nil || k.SID != "" || k.User != "" {
		return nil, errors.New("reg_key: only the first part has path, parent, modified, sid and user")
	}
	if err := validateRegSubkeys(k.Subkeys); err != nil {
		return nil, fmt.Errorf("reg_key: %w", err)
	}
	if err := validateRegValues(k.Values); err != nil {
		return nil, fmt.Errorf("reg_key: %w", err)
	}
	return &k, nil
}

// RegWalk is a reg_walk part's data: where a walk or host-side search stands.
type RegWalk struct {
	Root    string         `cbor:"root" json:"root"`
	Keys    uint64         `cbor:"keys" json:"keys"`
	Values  uint64         `cbor:"values" json:"values"`
	Matches uint64         `cbor:"matches,omitempty" json:"matches,omitempty"`
	Unread  uint64         `cbor:"unread,omitempty" json:"unread,omitempty"`
	Skipped uint64         `cbor:"skipped,omitempty" json:"skipped,omitempty"`
	Current string         `cbor:"current,omitempty" json:"current,omitempty"`
	X       map[string]any `cbor:"x,omitempty" json:"x,omitempty"`
	SID     string         `cbor:"sid,omitempty" json:"sid,omitempty"`
	User    string         `cbor:"user,omitempty" json:"user,omitempty"`
}

// ReadRegWalk decodes a reg_walk part's data and checks it.
func ReadRegWalk(_ uint64, data cbor.RawMessage) (*RegWalk, error) {
	var w RegWalk
	if err := cborDec.Unmarshal(data, &w); err != nil {
		return nil, fmt.Errorf("reg_walk: %w", err)
	}
	if w.Root == "" {
		return nil, errors.New("reg_walk: root names the key walked or searched")
	}
	return &w, nil
}

// RegUsers is a reg_users part's data: Windows user profiles and whether their
// HKCU registry hives are currently mounted.
type RegUsers struct {
	Users []RegUser      `cbor:"users,omitempty" json:"users,omitempty"`
	X     map[string]any `cbor:"x,omitempty" json:"x,omitempty"`
}

// RegUser is one Windows user profile entry of RegUsers.
type RegUser struct {
	SID         string         `cbor:"sid" json:"sid"`
	User        string         `cbor:"user,omitempty" json:"user,omitempty"`
	ProfilePath string         `cbor:"profile_path,omitempty" json:"profile_path,omitempty"`
	Loaded      bool           `cbor:"loaded" json:"loaded"`
	X           map[string]any `cbor:"x,omitempty" json:"x,omitempty"`
}

// ReadRegUsers decodes a reg_users part's data and checks it.
func ReadRegUsers(_ uint64, data cbor.RawMessage) (*RegUsers, error) {
	var u RegUsers
	if err := cborDec.Unmarshal(data, &u); err != nil {
		return nil, fmt.Errorf("reg_users: %w", err)
	}
	for i, user := range u.Users {
		if user.SID == "" {
			return nil, fmt.Errorf("reg_users: user %d: sid is required", i)
		}
	}
	return &u, nil
}

func validateRegSubkeys(subkeys []RegSubkey) error {
	for i, sk := range subkeys {
		if sk.Name == "" || strings.Contains(sk.Name, `\`) {
			return fmt.Errorf(`subkey %d: name must be non-empty without "\"`, i)
		}
	}
	return nil
}

func validateRegValues(values []RegValue) error {
	for i, v := range values {
		if v.Type == "" {
			return fmt.Errorf("value %d (%q): missing type", i, v.Name)
		}
		if v.Type == RegTypeOther {
			if v.RawType == nil {
				return fmt.Errorf("value %d (%q): other type requires raw_type", i, v.Name)
			}
		} else if _, ok := RegTypeCode(v.Type); !ok {
			return fmt.Errorf("value %d (%q): unknown type %q", i, v.Name, v.Type)
		}
		if err := validateRegData(v.Data); err != nil {
			return fmt.Errorf("value %d (%q): %w", i, v.Name, err)
		}
	}
	return nil
}

func validateRegData(data any) error {
	if data == nil {
		return nil
	}
	switch d := data.(type) {
	case string:
		if len(d) > MaxRegValueInline {
			return fmt.Errorf("inline string data exceeds %d bytes", MaxRegValueInline)
		}
	case []byte:
		if len(d) > MaxRegValueInline {
			return fmt.Errorf("inline binary data exceeds %d bytes", MaxRegValueInline)
		}
	case uint64:
	case int64:
		if d < 0 {
			return errors.New("integer data cannot be negative")
		}
	case []string:
		total := 0
		for _, s := range d {
			total += len(s) + 1
		}
		if total > MaxRegValueInline {
			return fmt.Errorf("inline multi_sz data exceeds %d bytes", MaxRegValueInline)
		}
	case []any:
		total := 0
		for _, item := range d {
			s, ok := item.(string)
			if !ok {
				return fmt.Errorf("multi_sz element has type %T, want string", item)
			}
			total += len(s) + 1
		}
		if total > MaxRegValueInline {
			return fmt.Errorf("inline multi_sz data exceeds %d bytes", MaxRegValueInline)
		}
	default:
		return fmt.Errorf("unsupported reg-data type %T", data)
	}
	return nil
}
