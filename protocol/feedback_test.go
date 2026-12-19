package protocol

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Feedback travels as {0: 18, 1: id, 2: level, 3: msg, ...}; a level a later
// version adds reads as a warning.
func TestFeedback(t *testing.T) {
	in := FeedbackItem{T: ItemFeedback, ID: bytes.Repeat([]byte{7}, 8), Level: FeedbackError, Msg: "the disk is full",
		Code: "disk_full", Task: bytes.Repeat([]byte{1}, 16), At: 1_800_000_000, Count: 3}
	data, err := MarshalCBOR(in)
	if err != nil {
		t.Fatal(err)
	}
	var got FeedbackItem
	if err := UnmarshalCBOR(data, &got); err != nil || got.Validate() != nil || got.Msg != in.Msg || got.Count != 3 ||
		ItemType(data) != ItemFeedback || ItemName(ItemFeedback) != "feedback" {
		t.Fatalf("%+v %v", got, err)
	}
	if FeedbackLevelName(FeedbackError) != "error" || FeedbackLevelName(FeedbackWarning) != "warning" ||
		FeedbackLevelName(FeedbackInfo) != "info" || FeedbackLevelName(9) != "warning" {
		t.Fatal("level names")
	}
	if FeedbackWarning != 1 || FeedbackError != 2 || FeedbackInfo != 3 {
		t.Fatal("level numbers: the docs' (wire format, Registry)")
	}
	info := FeedbackItem{ID: make([]byte, 8), Level: FeedbackInfo, Msg: "a fallback taken"}
	if info.Validate() != nil {
		t.Fatal("info refused")
	}
	ok := FeedbackItem{ID: make([]byte, 8), Level: 9, Msg: "a later level"}
	if ok.Validate() != nil {
		t.Fatal("a later level refused")
	}
	for name, bad := range map[string]FeedbackItem{
		"id":       {ID: make([]byte, 4), Level: 1, Msg: "x"},
		"level":    {ID: make([]byte, 8), Msg: "x"},
		"no msg":   {ID: make([]byte, 8), Level: 1},
		"long msg": {ID: make([]byte, 8), Level: 1, Msg: strings.Repeat("x", MaxFeedbackMsg+1)},
		"not utf8": {ID: make([]byte, 8), Level: 1, Msg: "\xff"},
		"code":     {ID: make([]byte, 8), Level: 1, Msg: "x", Code: "Disk Full"},
		"task":     {ID: make([]byte, 8), Level: 1, Msg: "x", Task: []byte{1}},
	} {
		if bad.Validate() == nil {
			t.Errorf("%s passed", name)
		}
	}
}

func TestDefaultFeedbackIgnores(t *testing.T) {
	// Valid schema-level and target-level codes, deduplicated in order.
	s := sampleMixedSchema()
	s.DefaultFeedbackIgnores = []string{"core.restart", "checkin_failed"}
	s.Targets[0].DefaultFeedbackIgnores = []string{"checkin_failed", "dns_retry-1"}
	if err := ValidateBuildSchema(s); err != nil {
		t.Fatalf("expected valid schema, got %v", err)
	}
	want := []string{"core.restart", "checkin_failed", "dns_retry-1"}
	if got := s.TargetDefaultFeedbackIgnores(s.Targets[0]); !slices.Equal(got, want) {
		t.Fatalf("TargetDefaultFeedbackIgnores = %v, want %v", got, want)
	}
	// Bundle target gets nil.
	if got := s.TargetDefaultFeedbackIgnores(s.Targets[1]); got != nil {
		t.Fatalf("bundle TargetDefaultFeedbackIgnores = %v, want nil", got)
	}

	// Reject on pure-bundle schema.
	pure := samplePureBundleSchema()
	pure.DefaultFeedbackIgnores = []string{"core.restart"}
	if err := ValidateBuildSchema(pure); err == nil {
		t.Fatal("expected pure-bundle schema with default_feedback_ignores to fail")
	}

	// Reject on bundle target in a mixed schema.
	mixedBundle := sampleMixedSchema()
	mixedBundle.Targets[1].DefaultFeedbackIgnores = []string{"core.restart"}
	if err := ValidateBuildSchema(mixedBundle); err == nil {
		t.Fatal("expected bundle target with default_feedback_ignores to fail")
	}

	// Reject invalid code, empty code, duplicate within list, too long, and > MaxDefaultFeedbackIgnores.
	tooMany := make([]string, MaxDefaultFeedbackIgnores+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("code_%d", i)
	}
	for name, codes := range map[string][]string{
		"empty":     {""},
		"uppercase": {"Core.Restart"},
		"space":     {"bad code"},
		"duplicate": {"a", "a"},
		"too long":  {strings.Repeat("a", MaxFeedbackCode+1)},
		"too many":  tooMany,
	} {
		bad := sampleMixedSchema()
		bad.DefaultFeedbackIgnores = codes
		if err := ValidateBuildSchema(bad); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}

	// Reject when merged schema + target exceeds MaxDefaultFeedbackIgnores.
	overflow := sampleMixedSchema()
	for i := range 20 {
		overflow.DefaultFeedbackIgnores = append(overflow.DefaultFeedbackIgnores, fmt.Sprintf("s_%d", i))
		overflow.Targets[0].DefaultFeedbackIgnores = append(overflow.Targets[0].DefaultFeedbackIgnores, fmt.Sprintf("t_%d", i))
	}
	if err := ValidateBuildSchema(overflow); err == nil {
		t.Fatal("expected merged default_feedback_ignores > max to fail")
	}
}
