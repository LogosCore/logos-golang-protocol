package protocol

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// The JSON examples of contracts/file-distribution.md, verbatim: change one
// there, change it here.
const (
	docDistributionSchema = `{
  "fields": [
    { "key": "path", "num": 1, "type": "string", "format": "path", "label": "Path", "description": "Where the file is served, e.g. /updates/setup.exe.", "required": true, "pattern": "^/" },
    { "key": "save_as", "num": 2, "type": "string", "label": "Saved as", "description": "The name the download is saved under. Empty: the file's own." }
  ],
  "summary": ["path"]
}`
	docDistributionStrategy = `{
  "strategy_id": "3b241101-e2bb-4255-8caf-4136c566a962",
  "params": { "path": "/updates/setup.exe" }
}`
	docDistributionSync = `{
  "strategies": [
    { "strategy_id": "3b241101-e2bb-4255-8caf-4136c566a962", "params": { "path": "/updates/setup.exe" } },
    { "strategy_id": "7c9e6679-7425-40de-944b-e07fc1f90ae7", "params": { "path": "/tools/agent.zip", "save_as": "agent.zip" } }
  ]
}`
	docDistributionUpdate = `{
  "strategies": [
    { "strategy_id": "f47ac10b-58cc-4372-a567-0e02b2c3d479", "params": { "path": "/updates/setup-beta.exe" } }
  ],
  "removed": ["7c9e6679-7425-40de-944b-e07fc1f90ae7"]
}`
	docDistributionFetch = `{
  "strategy_id": "3b241101-e2bb-4255-8caf-4136c566a962",
  "recipient": {
    "address": "203.0.113.7",
    "details": {
      "method": "GET",
      "path": "/updates/setup.exe",
      "headers": { "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "Accept-Language": "en-US" }
    }
  }
}`
	docDistributionFetchReply = `{
  "file": { "name": "setup.exe", "size": 1048576, "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "content_type": "application/vnd.microsoft.portable-executable" },
  "url": "/api/channel/distribution/3b241101-e2bb-4255-8caf-4136c566a962/16fd2706-8baf-433b-82eb-8c7fada847da?expires=1795695000&sig=2c6e…",
  "expires_at": "2026-11-26T12:10:00Z"
}`
)

func decodeDistDoc[T any](t *testing.T, name, doc string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(doc), &v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return v
}

// sameJSON checks that v, encoded, is doc: the same keys and values, none
// more, none fewer.
func sameJSON(t *testing.T, name, doc string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var want, got any
	if err := json.Unmarshal([]byte(doc), &want); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s encodes as %s, the page shows %s", name, raw, doc)
	}
}

func TestDistributionDocExamples(t *testing.T) {
	schema := decodeDistDoc[DistributionSchema](t, "schema", docDistributionSchema)
	if err := ValidateDistributionSchema(schema); err != nil {
		t.Fatal(err)
	}
	if len(schema.Fields) != 2 || schema.Fields[0].Key != "path" || schema.Fields[0].Num != 1 || !schema.Fields[0].Required ||
		schema.Fields[1].Key != "save_as" || len(schema.Summary) != 1 || schema.Summary[0] != "path" {
		t.Fatalf("schema decoded: %+v", schema)
	}

	s := decodeDistDoc[DistributionStrategy](t, "strategy", docDistributionStrategy)
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if s.StrategyID != "3b241101-e2bb-4255-8caf-4136c566a962" || len(s.Params) != 1 || s.Params["path"] != "/updates/setup.exe" {
		t.Fatalf("strategy decoded: %+v", s)
	}

	sync := decodeDistDoc[DistributionSyncRequest](t, "sync", docDistributionSync)
	if err := sync.Validate(); err != nil || len(sync.Strategies) != 2 || sync.Strategies[0].StrategyID != s.StrategyID ||
		sync.Strategies[1].Params["save_as"] != "agent.zip" {
		t.Fatalf("sync: %+v, %v", sync, err)
	}
	update := decodeDistDoc[DistributionUpdateRequest](t, "update", docDistributionUpdate)
	if err := update.Validate(); err != nil || len(update.Strategies) != 1 || update.Strategies[0].Params["path"] != "/updates/setup-beta.exe" ||
		len(update.Removed) != 1 || update.Removed[0] != sync.Strategies[1].StrategyID {
		t.Fatalf("update: %+v, %v", update, err)
	}
	// The page's strategies have params the page's schema takes.
	for _, st := range append(append([]DistributionStrategy{s}, sync.Strategies...), update.Strategies...) {
		if problems := ValidateDistributionParams(schema, st.Params); problems != nil {
			t.Fatalf("%s's params: %v", st.StrategyID, problems)
		}
	}

	fetch := decodeDistDoc[DistributionFetchRequest](t, "fetch", docDistributionFetch)
	if err := fetch.Validate(); err != nil || fetch.StrategyID != s.StrategyID || fetch.Recipient == nil ||
		fetch.Recipient.Address != "203.0.113.7" || len(fetch.Recipient.Details) != 3 || fetch.Recipient.Details["path"] != "/updates/setup.exe" ||
		fetch.Recipient.Details["headers"].(map[string]any)["Accept-Language"] != "en-US" {
		t.Fatalf("fetch: %+v, %v", fetch, err)
	}
	reply := decodeDistDoc[DistributionFetchReply](t, "fetch reply", docDistributionFetchReply)
	if err := reply.Validate(); err != nil {
		t.Fatal(err)
	}
	if reply.File.Name != "setup.exe" || reply.File.Size != 1048576 || !strings.HasPrefix(reply.URL, "/api/channel/distribution/"+s.StrategyID+"/") ||
		!reply.ExpiresAt.Equal(time.Date(2026, 11, 26, 12, 10, 0, 0, time.UTC)) || !strings.Contains(reply.URL, "expires=1795695000&") {
		t.Fatalf("fetch reply decoded: %+v", reply)
	}

	// Each message is what the page shows, no more: a field the types gain
	// that the page does not show fails here.
	sameJSON(t, "the strategy", docDistributionStrategy, s)
	sameJSON(t, "the sync", docDistributionSync, sync)
	sameJSON(t, "the update", docDistributionUpdate, update)
	sameJSON(t, "the fetch", docDistributionFetch, fetch)
	sameJSON(t, "the fetch reply", docDistributionFetchReply, reply)
}

// distField is a valid distribution param, numbered num.
func distField(key string, num int) FieldSpec {
	return FieldSpec{Key: key, Type: FieldString, Num: num}
}

func TestValidateDistributionSchema(t *testing.T) {
	mode := FieldSpec{Key: "mode", Type: FieldEnum, Num: 3, Options: []EnumOption{{Value: "path"}, {Value: "query"}}}
	tooMany := make([]FieldSpec, MaxDistributionFields+1)
	for i := range tooMany {
		tooMany[i] = distField("f"+strings.Repeat("x", i), i+1)
	}
	cases := []struct {
		name   string
		schema DistributionSchema
		want   string // "" when it is valid
	}{
		{"no params", DistributionSchema{}, ""},
		{"params, a condition and a summary", DistributionSchema{
			Fields:  []FieldSpec{distField("path", 1), {Key: "query", Type: FieldString, Num: 2, When: &FieldCondition{Key: "mode", Values: []string{"query"}}}, mode},
			Summary: []string{"path", "mode"},
		}, ""},
		{"too many", DistributionSchema{Fields: tooMany}, "32 at most"},
		{"a credential", DistributionSchema{Fields: []FieldSpec{{Key: "login", Type: FieldCredential, Num: 1}}}, "no credentials"},
		{"a file", DistributionSchema{Fields: []FieldSpec{{Key: "icon", Type: FieldFile, Num: 1}}}, "only for build schemas"},
		{"advanced", DistributionSchema{Fields: []FieldSpec{{Key: "path", Type: FieldString, Num: 1, Advanced: true}}}, "advanced"},
		{"no num", DistributionSchema{Fields: []FieldSpec{{Key: "path", Type: FieldString}}}, "a num is required"},
		{"a num past the limit", DistributionSchema{Fields: []FieldSpec{distField("path", MaxFieldNumber+1)}}, "num must be 1 to"},
		{"a num twice", DistributionSchema{Fields: []FieldSpec{distField("path", 1), distField("name", 1)}}, `num 1 is "path"'s`},
		{"a key twice", DistributionSchema{Fields: []FieldSpec{distField("path", 1), distField("path", 2)}}, "duplicate field key"},
		{"a condition on a string", DistributionSchema{Fields: []FieldSpec{
			distField("path", 1), {Key: "query", Type: FieldString, Num: 2, When: &FieldCondition{Key: "path", Values: []string{"x"}}},
		}}, "a condition names an enum"},
		{"a bad default", DistributionSchema{Fields: []FieldSpec{{Key: "n", Type: FieldInt, Num: 1, Min: 1, Default: 0}}}, "default"},
		{"a summary of a secret", DistributionSchema{Fields: []FieldSpec{{Key: "token", Type: FieldSecret, Num: 1}}, Summary: []string{"token"}}, "never shown"},
		{"a summary of no field", DistributionSchema{Fields: []FieldSpec{distField("path", 1)}, Summary: []string{"name"}}, "none of its fields"},
		{"a summary twice", DistributionSchema{Fields: []FieldSpec{distField("path", 1)}, Summary: []string{"path", "path"}}, "twice"},
		{"a long summary", DistributionSchema{
			Fields:  []FieldSpec{distField("a", 1), distField("b", 2), distField("c", 3), distField("d", 4), distField("e", 5)},
			Summary: []string{"a", "b", "c", "d", "e"},
		}, "4 fields at most"},
	}
	for _, c := range cases {
		err := ValidateDistributionSchema(c.schema)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
}

func TestDistributionParams(t *testing.T) {
	s := DistributionSchema{Fields: []FieldSpec{
		{Key: "path", Type: FieldString, Num: 1, Required: true},
		{Key: "mode", Type: FieldEnum, Num: 2, Default: "inline", Options: []EnumOption{{Value: "inline"}, {Value: "attachment"}}},
		{Key: "save_as", Type: FieldString, Num: 3, When: &FieldCondition{Key: "mode", Values: []string{"attachment"}}},
		{Key: "limit", Type: FieldInt, Num: 4, Default: 3},
	}}
	if p := ValidateDistributionParams(s, map[string]any{"path": "/x"}); p != nil {
		t.Fatalf("valid params: %v", p)
	}
	p := ValidateDistributionParams(s, map[string]any{"save_as": "a.exe", "other": 1})
	if p["path"] != "value is required" || !strings.Contains(p["save_as"], "only when mode is attachment") ||
		!strings.Contains(p["other"], "not a param") {
		t.Fatalf("problems: %v", p)
	}
	got := ResolveDistributionParams(s, map[string]any{"path": "/x", "mode": "attachment", "save_as": "a.exe"})
	if len(got) != 4 || got["path"] != "/x" || got["mode"] != "attachment" || got["save_as"] != "a.exe" || got["limit"] != 3 {
		t.Fatalf("resolved: %v", got)
	}
	// A field whose condition does not hold goes, its value too.
	if got := ResolveDistributionParams(s, map[string]any{"path": "/x", "save_as": "a.exe"}); len(got) != 3 || got["save_as"] != nil {
		t.Fatalf("resolved with inline: %v", got)
	}
}

func TestDistributionCallsValidate(t *testing.T) {
	good := decodeDistDoc[DistributionStrategy](t, "strategy", docDistributionStrategy)
	for name, s := range map[string]DistributionStrategy{
		"no strategy id":         {Params: good.Params},
		"a strategy id":          {StrategyID: "x", Params: good.Params},
		"an upper-case id":       {StrategyID: strings.ToUpper(good.StrategyID), Params: good.Params},
		"a UUID of another kind": {StrategyID: "3b241101-e2bb-1255-8caf-4136c566a962", Params: good.Params},
	} {
		if err := (DistributionSyncRequest{Strategies: []DistributionStrategy{s}}).Validate(); err == nil {
			t.Errorf("a sync with %s: no error", name)
		}
	}
	if err := (DistributionSyncRequest{Strategies: []DistributionStrategy{good, good}}).Validate(); err == nil {
		t.Error("a strategy twice in a sync: no error")
	}
	if err := (DistributionSyncRequest{}).Validate(); err != nil {
		t.Errorf("an empty sync (no strategy serves): %v", err)
	}
	// A channel that declares no params gets strategies with none.
	if err := (DistributionSyncRequest{Strategies: []DistributionStrategy{{StrategyID: good.StrategyID}}}).Validate(); err != nil {
		t.Errorf("a strategy with no params: %v", err)
	}
	if err := (DistributionUpdateRequest{}).Validate(); err == nil {
		t.Error("an update of nothing: no error")
	}
	if err := (DistributionUpdateRequest{Strategies: []DistributionStrategy{good}, Removed: []string{good.StrategyID}}).Validate(); err == nil {
		t.Error("a strategy changed and removed at once: no error")
	}
	if err := (DistributionUpdateRequest{Removed: []string{"7C9E6679-7425-40DE-944B-E07FC1F90AE7"}}).Validate(); err == nil {
		t.Error("a removed id in upper case: no error")
	}
	if err := (DistributionUpdateRequest{Removed: []string{good.StrategyID}}).Validate(); err != nil {
		t.Errorf("an update that only removes: %v", err)
	}
	if err := (DistributionFetchRequest{}).Validate(); err == nil {
		t.Error("a fetch of no strategy: no error")
	}
	if err := (DistributionFetchRequest{StrategyID: good.StrategyID}).Validate(); err != nil {
		t.Errorf("a fetch for no one in particular: %v", err)
	}
	if err := (DistributionFetchRequest{StrategyID: good.StrategyID, Recipient: &DistributionRecipient{Address: "host.example"}}).Validate(); err == nil {
		t.Error("a fetch whose recipient's address is a name: no error")
	}
	reply := decodeDistDoc[DistributionFetchReply](t, "fetch reply", docDistributionFetchReply)
	badFile := func(change func(*DistributedFile)) DistributionFetchReply {
		r := reply
		change(&r.File)
		return r
	}
	for name, r := range map[string]DistributionFetchReply{
		"url":         {File: reply.File, URL: "//elsewhere/file", ExpiresAt: reply.ExpiresAt},
		"expires_at":  {File: reply.File, URL: reply.URL},
		"file":        {URL: reply.URL, ExpiresAt: reply.ExpiresAt},
		"file name":   badFile(func(f *DistributedFile) { f.Name = "" }),
		"file size":   badFile(func(f *DistributedFile) { f.Size = -1 }),
		"file sha256": badFile(func(f *DistributedFile) { f.SHA256 = strings.ToUpper(f.SHA256) }),
	} {
		if err := r.Validate(); err == nil {
			t.Errorf("a grant with a bad %s: no error", name)
		}
	}
}

func TestDistributionRecipient(t *testing.T) {
	many := map[string]any{}
	for i := range MaxLogAttrs - 1 {
		many[fmt.Sprintf("k%03d", i)] = "v"
	}
	many["nested"] = map[string]any{"deeper": map[string]any{"last": 1.5}}
	for _, good := range []DistributionRecipient{
		{},
		{Address: "203.0.113.7"},
		{Address: "2001:db8::1"},
		{Address: "fe80::1%eth0"},
		{Details: map[string]any{"User-Agent": "", "uri": "/x?y=1", "n": 3.0, "ok": true, "list": []any{"a", 1.0}, "none": nil}},
		{Details: many},
		{Details: map[string]any{"k": strings.Repeat("é", MaxLogValueBytes/2)}},
	} {
		if err := good.Validate(); err != nil {
			t.Errorf("%+v: %v", good.Details["k"] != nil, err)
		}
	}
	tooMany := maps.Clone(many)
	tooMany["zzz"] = "v"
	long := make([]any, MaxLogValueBytes)
	for i := range long {
		long[i] = 1.0
	}
	for name, bad := range map[string]DistributionRecipient{
		"a name for an address":     {Address: "host.example"},
		"an address and port":       {Address: "203.0.113.7:443"},
		"too many values":           {Details: tooMany},
		"an empty key":              {Details: map[string]any{"": "v"}},
		"an empty nested key":       {Details: map[string]any{"headers": map[string]any{"": "v"}}},
		"a key not UTF-8":           {Details: map[string]any{"\xff": "v"}},
		"a long value":              {Details: map[string]any{"k": strings.Repeat("v", MaxLogValueBytes+1)}},
		"a long nested value":       {Details: map[string]any{"h": map[string]any{"k": strings.Repeat("v", MaxLogValueBytes+1)}}},
		"a value not UTF-8":         {Details: map[string]any{"k": "\xff"}},
		"a list whose JSON is long": {Details: map[string]any{"k": long}},
		"a value not JSON":          {Details: map[string]any{"k": func() {}}},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("%s: no error", name)
		}
		if err := bad.Fit().Validate(); err != nil {
			t.Errorf("%s, fitted: %v", name, err)
		}
	}

	// Fit keeps what fits as it is, and cuts the rest.
	fitted := DistributionRecipient{
		Address: "2001:DB8::0:1",
		Details: map[string]any{"ok": "v", "": "dropped", "n": 2.0, "long": strings.Repeat("é", MaxLogValueBytes), "bad": "a\xffb",
			"headers": map[string]any{"Accept": "*/*", "": "x"}, "empty": map[string]any{"": "x"}, "list": long},
	}.Fit()
	d := fitted.Details
	if fitted.Address != "2001:db8::1" || d["ok"] != "v" || d["n"] != 2.0 || d["bad"] != "a\uFFFDb" || len(d) != 6 ||
		!reflect.DeepEqual(d["headers"], map[string]any{"Accept": "*/*"}) || d["empty"] != nil {
		t.Fatalf("fitted: %+v", d)
	}
	if v := d["long"].(string); len(v) != MaxLogValueBytes || !utf8.ValidString(v) {
		t.Fatalf("a long value cut to %d bytes, valid %v", len(v), utf8.ValidString(v))
	}
	if v, ok := d["list"].(string); !ok || len(v) > MaxLogValueBytes || !strings.HasPrefix(v, "[1,1,") {
		t.Fatalf("a list with long JSON: %T", d["list"])
	}
	if v := (DistributionRecipient{Details: map[string]any{"k": "a" + strings.Repeat("é", MaxLogValueBytes/2)}}).Fit().Details["k"].(string); len(v) != MaxLogValueBytes-1 || !utf8.ValidString(v) {
		t.Fatalf("cut inside a character: %d bytes, valid %v", len(v), utf8.ValidString(v))
	}
	// Past the limit, the values whose keys sort last go (nested ones count).
	tooMany["aaa"] = "v"
	f := DistributionRecipient{Details: tooMany}.Fit()
	if err := f.Validate(); err != nil || f.Details["aaa"] != "v" || f.Details["zzz"] != nil || f.Details["k126"] != "v" || f.Details["nested"] != nil {
		t.Fatalf("too many, fitted: %d details, %v", len(f.Details), err)
	}
	if f := (DistributionRecipient{Address: "nope", Details: map[string]any{"": "x"}}).Fit(); f.Address != "" || f.Details != nil {
		t.Fatalf("nothing that fits: %+v", f)
	}
}
