package protocol

import (
	"strings"
	"testing"
)

// An event sequence's numbers, as they travel: title 1, types 2, events 3,
// dropped 4, x 5; a type's key 1, label 2, fields 3 (a table's columns, by
// their numbers), x 4. The docs' battery monitor, numbered, reads back
// named.
func TestEventSequenceWire(t *testing.T) {
	wire, err := MarshalCBOR(map[int]any{1: "Battery", 4: uint64(3), 5: map[string]any{"poll": "5s"}, 2: []any{
		map[int]any{1: "battery_level", 2: "Battery level", 3: []any{
			map[int]any{1: "level", 3: uint64(2), 4: "%"}, map[int]any{1: "charging", 3: uint64(4)}}},
		map[int]any{1: "power", 2: "Power source", 3: []any{map[int]any{1: "source", 3: uint64(1)}}, 4: map[string]any{"k": "v"}},
		map[int]any{1: "lid_closed"},
	}, 3: []any{
		[]any{uint64(1796139043120), "battery_level", uint64(80), false},
		[]any{uint64(1796139651007), "power", "ac"},
		[]any{uint64(1796139700000), "lid_closed"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	named, err := NamedResultData(ResultEventSequence, wire)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ReadEventSequence(0, named)
	if err != nil || s.Title != "Battery" || s.Dropped != 3 || s.X["poll"] != "5s" || len(s.Types) != 3 || len(s.Events) != 3 {
		t.Fatalf("read %+v %v", s, err)
	}
	level, power := s.Types[0], s.Types[1]
	if level.Key != "battery_level" || level.Label != "Battery level" || len(level.Fields) != 2 || level.Fields[0].Type != FieldInt ||
		level.Fields[0].Unit != "%" || level.Fields[1].Type != FieldBool || power.Fields[0].Type != FieldString || power.X["k"] != "v" ||
		len(s.Types[2].Fields) != 0 {
		t.Fatalf("types %+v", s.Types)
	}
	ms, typ, cells, err := ReadEvent(s.Events[0])
	if err != nil || ms != 1796139043120 || typ != "battery_level" || len(cells) != 2 || level.CheckCells(cells) != nil {
		t.Fatalf("event %d %q %v %v", ms, typ, cells, err)
	}
	// Back on the wire, as a minion sends it.
	again, err := WireResultData(*s)
	if err != nil {
		t.Fatal(err)
	}
	if renamed, err := NamedResultData(ResultEventSequence, again); err != nil || string(renamed) != string(named) {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := WireResultData(EventSequence{Types: []EventType{{Key: "a", Fields: []TableColumn{{Key: "s", Type: FieldSecret}}}}}); err == nil {
		t.Fatal("a secret field went on the wire")
	}
}

// A part's shape is checked; its events are read one by one and checked
// against their types, so one that does not fit is not the part's.
func TestReadEventSequence(t *testing.T) {
	read := func(seq uint64, s EventSequence) error {
		t.Helper()
		data, err := ResultData(s)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ReadEventSequence(seq, data)
		return err
	}
	good := EventSequence{Title: "t", Types: []EventType{{Key: "a", Fields: []TableColumn{{Key: "n", Type: FieldInt}}}, {Key: "b"}},
		Events: [][]any{{uint64(1), "a", int64(5)}, {"not a time"}, {}}}
	if err := read(0, good); err != nil {
		t.Fatalf("a good first part: %v", err)
	}
	if err := read(4, EventSequence{Types: good.Types, Dropped: 7}); err != nil {
		t.Fatalf("types in a later part: %v", err)
	}
	for name, c := range map[string]struct {
		seq  uint64
		s    EventSequence
		want string
	}{
		"a title later":     {1, EventSequence{Title: "x"}, "only the first part"},
		"a title too long":  {0, EventSequence{Title: strings.Repeat("t", 201)}, "200 bytes"},
		"a key of capitals": {0, EventSequence{Types: []EventType{{Key: "Power"}}}, "is not ^[a-z]"},
		"a key twice":       {1, EventSequence{Types: []EventType{{Key: "a"}, {Key: "a"}}}, "twice"},
		"a label too long":  {0, EventSequence{Types: []EventType{{Key: "a", Label: strings.Repeat("l", 121)}}}, "120 bytes"},
		"too many types":    {0, EventSequence{Types: make([]EventType, 65)}, "64 types"},
		"a field twice": {0, EventSequence{Types: []EventType{{Key: "a", Fields: []TableColumn{{Key: "f", Type: FieldInt},
			{Key: "f", Type: FieldInt}}}}}, `type "a": field 1: key "f" twice`},
		"a secret field": {0, EventSequence{Types: []EventType{{Key: "a", Fields: []TableColumn{{Key: "f", Type: FieldSecret}}}}},
			"not a column type"},
		"too many fields": {0, EventSequence{Types: []EventType{{Key: "a", Fields: make([]TableColumn, 65)}}}, "64 fields"},
	} {
		if err := read(c.seq, c.s); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// An event: [time, type, cells...].
	for name, c := range map[string]struct {
		e    []any
		typ  string
		want string
	}{
		"too short":        {[]any{uint64(1)}, "", "not [time, type"},
		"a type not text":  {[]any{uint64(1), uint64(2)}, "", "type is not text"},
		"a negative time":  {[]any{int64(-1), "a"}, "a", "not unix milliseconds"},
		"a time as text":   {[]any{"now", "a"}, "a", "not unix milliseconds"},
		"a float for time": {[]any{1.5, "a"}, "a", "not unix milliseconds"},
	} {
		_, typ, _, err := ReadEvent(c.e)
		if err == nil || !strings.Contains(err.Error(), c.want) || typ != c.typ {
			t.Errorf("%s: %q %v, want %q", name, typ, err, c.want)
		}
	}
	a := good.Types[0]
	if err := a.CheckCells([]any{nil}); err != nil {
		t.Fatalf("an empty cell: %v", err)
	}
	if err := a.CheckCells([]any{"five"}); err == nil || !strings.Contains(err.Error(), `field "n": not an integer`) {
		t.Errorf("text in an int: %v", err)
	}
	if err := a.CheckCells([]any{int64(1), int64(2)}); err == nil || !strings.Contains(err.Error(), "more than its type's 1 fields") {
		t.Errorf("a cell too many: %v", err)
	}
	if err := good.Types[1].CheckCells(nil); err != nil {
		t.Errorf("a type with no fields, no cells: %v", err)
	}
}
