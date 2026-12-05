package protocol

import (
	"errors"
	"fmt"
)

// EventSequence is an event sequence part's data (docs:
// contracts/task-results-and-actions.md, event_sequence): things that
// happened on the host, each at its time, of types the data names itself.
// The first part (seq 0) may carry the title; any part may carry types,
// each key once a task, and events, which core keeps apart from the task's
// data, in seq order and then each part's own.
type EventSequence struct {
	// Title says what the sequence is: first part only.
	Title string `cbor:"title,omitempty" json:"title,omitempty"`
	// Types are some of its event types: in the part of a type's first
	// event, or before it.
	Types []EventType `cbor:"types,omitempty" json:"types,omitempty"`
	// Events are some of its events, in order: each [time, type, cells...]
	// (ReadEvent).
	Events [][]any `cbor:"events,omitempty" json:"events,omitempty"`
	// Dropped counts the events the minion dropped before this part's,
	// unsent: it had no room for them.
	Dropped uint64 `cbor:"dropped,omitempty" json:"dropped,omitempty"`
	// X holds a factory's own fields.
	X map[string]any `cbor:"x,omitempty" json:"x,omitempty"`
}

// EventType is a kind of event: its events' cells are its fields', each a
// table's column.
type EventType struct {
	// Key names it: ^[a-z][a-z0-9_]{0,62}$, unique in the task.
	Key string `cbor:"key" json:"key"`
	// Label is its name, shown; the key when empty.
	Label string `cbor:"label,omitempty" json:"label,omitempty"`
	// Fields are its fields, in order: none for an event that only
	// happened.
	Fields []TableColumn  `cbor:"fields,omitempty" json:"fields,omitempty"`
	X      map[string]any `cbor:"x,omitempty" json:"x,omitempty"`
}

// MaxEventTypes is how many types a task's events may have.
const MaxEventTypes = 64

// ReadEventSequence decodes an event sequence part's data, as core keeps it
// (named), and checks its shape: a title only in the first part (seq 0),
// MaxTableTitle bytes at most; MaxEventTypes types at most, each key unique
// in the part and of the pattern, its label MaxTableLabel bytes at most, its
// fields checked as a table's columns are. The events are not checked here:
// each is read on its own (ReadEvent) and checked against its type
// (EventType.CheckCells), so one that does not fit is kept and marked
// rather than the part refused. Keys it does not know are ignored.
func ReadEventSequence(seq uint64, data []byte) (*EventSequence, error) {
	var s EventSequence
	if err := cborDec.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("event_sequence: %w", err)
	}
	if seq > 0 && s.Title != "" {
		return nil, errors.New("event_sequence: only the first part has the title")
	}
	if len(s.Title) > MaxTableTitle {
		return nil, fmt.Errorf("event_sequence: a title of %d bytes at most", MaxTableTitle)
	}
	if err := CheckEventTypes(s.Types); err != nil {
		return nil, fmt.Errorf("event_sequence: %w", err)
	}
	return &s, nil
}

// CheckEventTypes checks event types: MaxEventTypes at most, each key
// unique and of the pattern, its label MaxTableLabel bytes at most, its
// fields as a table's columns.
func CheckEventTypes(types []EventType) error {
	if len(types) > MaxEventTypes {
		return fmt.Errorf("%d types at most", MaxEventTypes)
	}
	seen := make(map[string]bool, len(types))
	for i, t := range types {
		switch {
		case !tableColumnKey.MatchString(t.Key):
			return fmt.Errorf("type %d: key %q is not ^[a-z][a-z0-9_]{0,62}$", i, t.Key)
		case seen[t.Key]:
			return fmt.Errorf("type %d: key %q twice", i, t.Key)
		case len(t.Label) > MaxTableLabel:
			return fmt.Errorf("type %q: a label of %d bytes at most", t.Key, MaxTableLabel)
		}
		if err := checkColumns(t.Fields, "field"); err != nil {
			return fmt.Errorf("type %q: %w", t.Key, err)
		}
		seen[t.Key] = true
	}
	return nil
}

// ReadEvent reads an event, [time, type, cells...]: its time (unix
// milliseconds by the minion's clock), its type's key and its cells. type
// is "" when the event does not read that far; err says what is wrong. The
// cells are not checked against the type's fields: CheckCells does.
func ReadEvent(e []any) (ms int64, typ string, cells []any, err error) {
	if len(e) < 2 {
		return 0, "", nil, errors.New("not [time, type, cells...]")
	}
	typ, ok := e[1].(string)
	if !ok {
		return 0, "", nil, errors.New("its type is not text")
	}
	n, ok := CellInt(e[0])
	if !ok || n < 0 {
		return 0, typ, e[2:], errors.New("its time is not unix milliseconds")
	}
	return n, typ, e[2:], nil
}

// CheckCells checks an event's cells against its type's fields: no more
// cells than fields, each nil or of its field's type.
func (t EventType) CheckCells(cells []any) error {
	if len(cells) > len(t.Fields) {
		return fmt.Errorf("%d cells, more than its type's %d fields", len(cells), len(t.Fields))
	}
	for i, c := range cells {
		if err := CheckCell(t.Fields[i].Type, c); err != nil {
			return fmt.Errorf("field %q: %w", t.Fields[i].Key, err)
		}
	}
	return nil
}
