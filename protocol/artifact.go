package protocol

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Artifact descriptor and metadata limits (contracts/minion-build.md,
// Artifact descriptor and metadata).
const (
	MaxBuildTargetMetadata   = 64       // shared plus target metadata fields
	MaxBuildTargetTraits     = 32       // traits and optional_traits together
	MaxArtifactMetadataBytes = 64 << 10 // 64 KiB JSON limit for BuildArtifact.Metadata
)

// Canonical artifact format slugs (BuildTarget.Format, BuildArtifact.Format).
// Formats are validated by slug form so a custom format needs no protocol
// release; modules use these names wherever one fits.
const (
	// Native binaries and machine code.
	FormatEXE   = "exe"
	FormatDLL   = "dll"
	FormatELF   = "elf"
	FormatSO    = "so"
	FormatMachO = "macho"
	FormatDylib = "dylib"
	FormatBin   = "bin" // raw position-independent shellcode

	// Scripts.
	FormatPS1 = "ps1"
	FormatPHP = "php"
	FormatJS  = "js"
	FormatPY  = "py"
	FormatSH  = "sh"
	FormatBAT = "bat"

	// Packages, installers and archives.
	FormatZip   = "zip"
	FormatTarGZ = "tar-gz"
	Format7z    = "7z"
	FormatRAR   = "rar"
	FormatMSI   = "msi"
	FormatISO   = "iso"
	FormatVHD   = "vhd"
	FormatVHDX  = "vhdx"
	FormatHTML  = "html"
	FormatCRX   = "crx"
	FormatXPI   = "xpi"
	FormatDMG   = "dmg"
	FormatDEB   = "deb"
	FormatRPM   = "rpm"
)

// Well-known artifact capability and ABI traits (BuildTarget.Traits,
// BuildTarget.OptionalTraits, BuildArtifact.Traits). Any valid slug may be
// used; these are the protocol's shared vocabulary.
const (
	TraitPIC     = "pic"     // position-independent raw code executable in memory
	TraitExport  = "export"  // shared library invoked via exported symbol(s)
	TraitDLLMain = "dllmain" // shared library whose entrypoint runs on load
	TraitService = "service" // OS service binary (e.g. Windows SCM)
	TraitSigned  = "signed"  // code-signed artifact
	TraitStatic  = "static"  // statically linked native binary
	TraitConsole = "console" // console subsystem binary
	TraitGUI     = "gui"     // graphical subsystem binary
	TraitBrowser = "browser" // browser JS runtime
	TraitNode    = "node"    // Node.js runtime
	TraitESM     = "esm"     // ECMAScript module
	TraitDebug   = "debug"   // debug build
)

// Standard artifact metadata keys bound to well-known traits.
const (
	MetadataEntryOffset = "entry_offset" // TraitPIC: int, >= 0 (byte offset, 0 when omitted)
	MetadataExports     = "exports"      // TraitExport: string_list, required
	MetadataServiceName = "service_name" // TraitService: string
	MetadataSigner      = "signer"       // TraitSigned: string
)

type traitContract struct {
	key      string
	typ      FieldType
	required bool // must be declared on the target (and Required when trait is static)
}

var traitContracts = map[string]traitContract{
	TraitPIC:     {key: MetadataEntryOffset, typ: FieldInt},
	TraitExport:  {key: MetadataExports, typ: FieldStringList, required: true},
	TraitService: {key: MetadataServiceName, typ: FieldString},
	TraitSigned:  {key: MetadataSigner, typ: FieldString},
}

// TargetMetadata returns the output metadata fields declared for artifacts of
// t: the schema's shared ones, then the target's own.
func (s BuildSchema) TargetMetadata(t BuildTarget) []FieldSpec {
	out := make([]FieldSpec, 0, len(s.Metadata)+len(t.Metadata))
	return append(append(out, s.Metadata...), t.Metadata...)
}

// PlatformMetadata returns the output metadata fields declared for artifacts
// of t built for platform: its TargetMetadata that apply there
// (FieldSpec.OnPlatform).
func (s BuildSchema) PlatformMetadata(t BuildTarget, platform string) []FieldSpec {
	out := []FieldSpec{}
	for _, f := range s.TargetMetadata(t) {
		if f.OnPlatform(platform) {
			out = append(out, f)
		}
	}
	return out
}

// ResolveArtifactTraits returns the stored traits for a build of t that
// reported extra traits in factory.build.result: the deduplicated union
// t.Traits ∪ reported, in target-declaration order (t.Traits first, then
// t.OptionalTraits present in reported). Any reported trait outside t's
// declared traits is ignored (ValidateBuildArtifact rejects it).
func (s BuildSchema) ResolveArtifactTraits(t BuildTarget, reported []string) []string {
	out := make([]string, 0, len(t.Traits)+len(reported))
	out = append(out, t.Traits...)
	for _, tr := range t.OptionalTraits {
		if slices.Contains(reported, tr) {
			out = append(out, tr)
		}
	}
	return out
}

// validateTargetTraits checks t.Traits and t.OptionalTraits: valid slugs,
// unique within each list, disjoint from each other, and within
// MaxBuildTargetTraits in all.
func validateTargetTraits(t BuildTarget) error {
	total := len(t.Traits) + len(t.OptionalTraits)
	if total > MaxBuildTargetTraits {
		return fmt.Errorf("too many traits (%d > %d)", total, MaxBuildTargetTraits)
	}
	seen := make(map[string]bool, total)
	for _, tr := range t.Traits {
		if !targetIDPattern.MatchString(tr) {
			return fmt.Errorf("trait %q must match %s", tr, targetIDPattern)
		}
		if seen[tr] {
			return fmt.Errorf("duplicate trait %q", tr)
		}
		seen[tr] = true
	}
	for _, tr := range t.OptionalTraits {
		if !targetIDPattern.MatchString(tr) {
			return fmt.Errorf("optional_trait %q must match %s", tr, targetIDPattern)
		}
		if seen[tr] {
			if slices.Contains(t.Traits, tr) {
				return fmt.Errorf("trait %q cannot be in both traits and optional_traits", tr)
			}
			return fmt.Errorf("duplicate optional_trait %q", tr)
		}
		seen[tr] = true
	}
	return nil
}

// validateMetadataFields checks artifact metadata field specs and that their
// keys are unique, also against taken. platforms are what the builds can be
// for: a field's Platforms must each match one.
func validateMetadataFields(fields []FieldSpec, taken map[string]bool, platforms []string) (map[string]bool, error) {
	keys := make(map[string]bool, len(taken)+len(fields))
	for k := range taken {
		keys[k] = true
	}
	for _, f := range fields {
		if len(f.Platforms) > 0 {
			if err := checkFieldPlatforms(f.Platforms, platforms); err != nil {
				return nil, fmt.Errorf("metadata %q: %w", f.Key, err)
			}
			f.Platforms = nil
		}
		if err := validateMetadataFieldSpec(f); err != nil {
			return nil, fmt.Errorf("metadata %q: %w", f.Key, err)
		}
		if keys[f.Key] {
			return nil, fmt.Errorf("duplicate metadata key %q", f.Key)
		}
		keys[f.Key] = true
	}
	return keys, nil
}

// validateMetadataFieldSpec checks one artifact metadata FieldSpec: no num, no
// default, no when/advanced, and only value types (plus secret).
func validateMetadataFieldSpec(f FieldSpec) error {
	return validateAuxFieldSpec(f, "metadata", "artifact metadata", false)
}

func validateAuxFieldSpec(f FieldSpec, noun, where string, allowDefault bool) error {
	if f.Num != 0 {
		return fmt.Errorf("%s fields take no num", noun)
	}
	if !allowDefault && f.Default != nil {
		return fmt.Errorf("%s fields have no default", noun)
	}
	if err := notParam(f); err != nil {
		return err
	}
	switch f.Type {
	case FieldFile, FieldStream, FieldStructured, FieldCredential, FieldCredentialList:
		return fmt.Errorf("type %s is not allowed in %s", f.Type, where)
	}
	return checkFieldSpec(f, scopeModule)
}

// validateTraitContracts checks that any well-known trait on t satisfies its
// metadata contract across all platforms of t.
func validateTraitContracts(t BuildTarget, sharedMetadata []FieldSpec) error {
	effective := make(map[string]FieldSpec, len(sharedMetadata)+len(t.Metadata))
	for _, f := range sharedMetadata {
		effective[f.Key] = f
	}
	for _, f := range t.Metadata {
		effective[f.Key] = f
	}
	check := func(tr string, static bool) error {
		tc, ok := traitContracts[tr]
		if !ok {
			return nil
		}
		f, declared := effective[tc.key]
		if !declared {
			if tc.required {
				return fmt.Errorf("trait %q requires metadata field %q (%s)", tr, tc.key, tc.typ)
			}
			return nil
		}
		if f.Type != tc.typ {
			return fmt.Errorf("trait %q reserves metadata field %q as %s, got %s", tr, tc.key, tc.typ, f.Type)
		}
		if tc.required {
			for _, p := range t.Platforms {
				if !f.OnPlatform(p) {
					return fmt.Errorf("trait %q requires metadata field %q on every platform of target %q (missing %s)", tr, tc.key, t.ID, p)
				}
			}
			if static && !f.Required {
				return fmt.Errorf("static trait %q requires metadata field %q to have required: true", tr, tc.key)
			}
		}
		return nil
	}
	for _, tr := range t.Traits {
		if err := check(tr, true); err != nil {
			return err
		}
	}
	for _, tr := range t.OptionalTraits {
		if err := check(tr, false); err != nil {
			return err
		}
	}
	return nil
}

// ValidateBuildArtifact checks a reported BuildArtifact against the schema,
// target and platform it was built for: its structural fields, optional format
// and platform match, traits within target.Traits ∪ target.OptionalTraits,
// metadata values against PlatformMetadata(target, platform), and dynamic
// trait contracts (such as TraitExport requiring non-empty exports).
func ValidateBuildArtifact(s BuildSchema, target, platform string, a BuildArtifact) error {
	if err := a.validate(); err != nil {
		return err
	}
	t, ok := s.Target(target)
	if !ok {
		return fmt.Errorf("target %q is not a target of this factory", target)
	}
	if !t.HasPlatform(platform) {
		return fmt.Errorf("platform %q is not a platform of target %q", platform, target)
	}
	if a.Format != "" && a.Format != t.Format {
		return fmt.Errorf("format %q does not match target %q (%q)", a.Format, t.ID, t.Format)
	}
	if a.Platform != "" && a.Platform != platform {
		return fmt.Errorf("platform %q does not match build platform %q", a.Platform, platform)
	}
	for _, tr := range a.Traits {
		if !slices.Contains(t.Traits, tr) && !slices.Contains(t.OptionalTraits, tr) {
			return fmt.Errorf("trait %q is not declared on target %q", tr, t.ID)
		}
	}
	// Check off-platform metadata keys first so the error names the platforms.
	for _, f := range s.TargetMetadata(t) {
		if v, exists := a.Metadata[f.Key]; exists && v != nil && !f.OnPlatform(platform) {
			return fmt.Errorf("metadata.%s: only for %s", f.Key, strings.Join(f.Platforms, ", "))
		}
	}
	fields := s.PlatformMetadata(t, platform)
	if problems := ValidateFieldValues(fields, a.Metadata); len(problems) > 0 {
		keys := make([]string, 0, len(problems))
		for k := range problems {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		return fmt.Errorf("metadata.%s: %s", keys[0], problems[keys[0]])
	}
	effectiveTraits := s.ResolveArtifactTraits(t, a.Traits)
	if slices.Contains(effectiveTraits, TraitExport) {
		items, err := stringItems(a.Metadata[MetadataExports])
		if err != nil || len(items) == 0 {
			return fmt.Errorf("metadata.%s: trait %q requires at least one exported symbol", MetadataExports, TraitExport)
		}
		for _, sym := range items {
			if strings.TrimSpace(sym) == "" {
				return fmt.Errorf("metadata.%s: exported symbol must not be empty", MetadataExports)
			}
		}
	}
	if slices.Contains(effectiveTraits, TraitPIC) {
		if v, exists := a.Metadata[MetadataEntryOffset]; exists && v != nil {
			if n, ok := AsInt64(v); !ok || n < 0 {
				return fmt.Errorf("metadata.%s: must be a non-negative integer", MetadataEntryOffset)
			}
		}
	}
	for _, f := range fields {
		if f.Required && !hasPresentMetadata(a.Metadata, f.Key) {
			return fmt.Errorf("metadata.%s: value is required", f.Key)
		}
	}
	return nil
}

// validateArtifactDescriptor checks the standalone structural constraints of
// BuildArtifact's optional descriptor and metadata fields.
func (a BuildArtifact) validateDescriptor() error {
	if a.Format != "" && !formatPattern.MatchString(a.Format) {
		return fmt.Errorf("format %q must match %s", a.Format, formatPattern)
	}
	if a.Platform != "" && !platformPattern.MatchString(a.Platform) {
		return fmt.Errorf("platform %q must be os/arch, e.g. windows/amd64", a.Platform)
	}
	if len(a.Traits) > MaxBuildTargetTraits {
		return fmt.Errorf("too many traits (%d > %d)", len(a.Traits), MaxBuildTargetTraits)
	}
	for i, tr := range a.Traits {
		if !targetIDPattern.MatchString(tr) {
			return fmt.Errorf("trait %q must match %s", tr, targetIDPattern)
		}
		if slices.Contains(a.Traits[:i], tr) {
			return fmt.Errorf("duplicate trait %q", tr)
		}
	}
	if len(a.Metadata) > 0 {
		raw, err := json.Marshal(a.Metadata)
		if err != nil {
			return fmt.Errorf("metadata: %w", err)
		}
		if len(raw) > MaxArtifactMetadataBytes {
			return fmt.Errorf("metadata exceeds %d bytes (%d)", MaxArtifactMetadataBytes, len(raw))
		}
	}
	return nil
}
