package protocol

import (
	"math"
	"strings"
	"testing"
)

// The first part has the columns and its rows fit them; a later part has
// rows alone, each cell a plain value; every check names what is wrong.
func TestReadTable(t *testing.T) {
	cols := []TableColumn{{Key: "name", Type: FieldString}, {Key: "size", Type: FieldBytes}, {Key: "on", Type: FieldBool},
		{Key: "at", Type: FieldDatetime}, {Key: "took", Type: FieldDuration}, {Key: "rate", Type: FieldNumber}, {Key: "n", Type: FieldInt},
		{Key: "link", Type: FieldURL}, {Key: "later", Type: "type 12"}}
	read := func(seq uint64, tb Table) error {
		t.Helper()
		data, err := ResultData(tb)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ReadTable(seq, data)
		return err
	}
	good := Table{Title: "t", Columns: cols, Rows: [][]any{
		{"a", uint64(10), true, int64(-5), uint64(1500), 0.25, int64(-3), "https://example.com/x", []any{1}[0]},
		{nil, nil, nil, nil, nil, uint64(7), nil, nil, nil},
		{"short"},
		{},
	}}
	if err := read(0, good); err != nil {
		t.Fatalf("a good first part: %v", err)
	}
	if err := read(3, Table{Rows: [][]any{{"x", uint64(1), 2.5, false, nil}}}); err != nil {
		t.Fatalf("a good later part: %v", err)
	}
	for name, c := range map[string]struct {
		seq  uint64
		tb   Table
		want string
	}{
		"no columns":            {0, Table{Rows: [][]any{{"a"}}}, "has the columns"},
		"columns later":         {1, Table{Columns: cols}, "only the first part"},
		"a title later":         {1, Table{Title: "x"}, "only the first part"},
		"a key of capitals":     {0, Table{Columns: []TableColumn{{Key: "Name", Type: FieldString}}}, "is not ^[a-z]"},
		"a key twice":           {0, Table{Columns: []TableColumn{{Key: "a", Type: FieldString}, {Key: "a", Type: FieldInt}}}, "twice"},
		"a type not a column's": {0, Table{Columns: []TableColumn{{Key: "a", Type: FieldSecret}}}, "not a column type"},
		"a label too long":      {0, Table{Columns: []TableColumn{{Key: "a", Type: FieldString, Label: strings.Repeat("l", 121)}}}, "120 bytes"},
		"a title too long":      {0, Table{Title: strings.Repeat("t", 201), Columns: cols}, "200 bytes"},
		"too many columns":      {0, Table{Columns: make([]TableColumn, 65)}, "64 columns"},
		"a row too long":        {0, Table{Columns: cols[:1], Rows: [][]any{{"a", "b"}}}, "more than the 1 columns"},
		"text in a bytes":       {0, Table{Columns: cols[:2], Rows: [][]any{{"a", "10"}}}, `column "size": not an integer 0 or more`},
		"a negative bytes":      {0, Table{Columns: cols[:2], Rows: [][]any{{"a", int64(-1)}}}, "0 or more"},
		"a number in a bool":    {0, Table{Columns: cols[:3], Rows: [][]any{{"a", nil, uint64(1)}}}, "not true or false"},
		"a float in an int":     {0, Table{Columns: cols[:7], Rows: [][]any{{nil, nil, nil, nil, nil, nil, 1.5}}}, "not an integer"},
		"a relative url":        {0, Table{Columns: cols[:8], Rows: [][]any{{nil, nil, nil, nil, nil, nil, nil, "/x"}}}, "absolute URL"},
		"a list in a cell":      {2, Table{Rows: [][]any{{[]any{"a"}}}}, "a list, not a plain value"},
		"a map in a cell":       {0, Table{Columns: cols, Rows: [][]any{{nil, nil, nil, nil, nil, nil, nil, nil, map[string]any{"a": 1}}}}, "a map"},
		"bytes in a cell":       {2, Table{Rows: [][]any{{[]byte{1}}}}, "a byte string"},
		"text too long":         {2, Table{Rows: [][]any{{strings.Repeat("a", MaxTableCellText+1)}}}, "over 65536"},
		"a later row too long":  {2, Table{Rows: [][]any{make([]any, 65)}}, "more than a table's 64 columns"},
	} {
		if err := read(c.seq, c.tb); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// A float that is no number: CBOR carries it, the check refuses it.
	for _, f := range []float64{math.NaN(), math.Inf(1)} {
		if err := CheckCell(FieldNumber, f); err == nil {
			t.Errorf("%v taken", f)
		}
	}
	// A later part's rows against the first part's columns.
	head := Table{Columns: cols[:2]}
	if err := head.CheckRows([][]any{{"a", uint64(1)}, {nil}}); err != nil {
		t.Fatalf("rows that fit: %v", err)
	}
	if err := head.CheckRows([][]any{{"a", "b"}}); err == nil {
		t.Fatal("a later part's text in a bytes column passed")
	}
}
