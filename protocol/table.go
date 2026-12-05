package protocol

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
)

// Table is a table part's data (docs: contracts/task-results-and-actions.md,
// table): rows of values under columns the data names itself, for data core
// only shows. The first part (seq 0) carries the columns, and the title if
// there is one; every part may carry rows, which core appends in seq order.
// A row is an array of cells in the columns' order, a cell nil when empty,
// and a row shorter than the columns leaves the rest empty.
type Table struct {
	// Title says what the table is: first part only.
	Title string `cbor:"title,omitempty" json:"title,omitempty"`
	// Columns are its columns, in order: first part only, required there.
	Columns []TableColumn `cbor:"columns,omitempty" json:"columns,omitempty"`
	// Rows are some of its rows, in order.
	Rows [][]any `cbor:"rows,omitempty" json:"rows,omitempty"`
	// X holds a factory's own fields.
	X map[string]any `cbor:"x,omitempty" json:"x,omitempty"`
}

// TableColumn is one column of a table: its cells are of Type, one of the
// field types (TableColumnTypes), and show as a field of that type does.
type TableColumn struct {
	// Key names the column: ^[a-z][a-z0-9_]{0,62}$, unique in the table.
	Key string `cbor:"key" json:"key"`
	// Label is its header; the key when empty.
	Label string `cbor:"label,omitempty" json:"label,omitempty"`
	// Type is its cells' type by name (FieldString, ...): "type 9" for one
	// this version does not know, whose cells show as text.
	Type FieldType `cbor:"type" json:"type"`
	// Unit is shown after an int's or a number's value: "ms", "%".
	Unit string         `cbor:"unit,omitempty" json:"unit,omitempty"`
	X    map[string]any `cbor:"x,omitempty" json:"x,omitempty"`
}

// Table limits.
const (
	MaxTableColumns  = 64
	MaxTableTitle    = 200
	MaxTableLabel    = 120
	MaxTableCellText = 64 << 10
)

// TableColumnTypes are the types a column may be, by their numbers on the
// wire, from 1: the field types whose values are plain.
var TableColumnTypes = []FieldType{1: FieldString, 2: FieldInt, 3: FieldNumber, 4: FieldBool, 5: FieldBytes, 6: FieldDuration,
	7: FieldDatetime, 8: FieldURL}

// TableColumnTypeName is a column type's name by its number: "type 9" for
// one this version does not know.
func TableColumnTypeName(n uint64) FieldType {
	if n > 0 && n < uint64(len(TableColumnTypes)) {
		return TableColumnTypes[n]
	}
	return FieldType("type " + strconv.FormatUint(n, 10))
}

// tableColumnTypeNumber is a column type's number by its name: false for one
// this version does not take.
func tableColumnTypeNumber(t FieldType) (uint64, bool) {
	i := slices.Index(TableColumnTypes, t)
	return uint64(max(i, 0)), i > 0
}

// unknownColumnType matches a type a later version adds, as core keeps it.
var unknownColumnType = regexp.MustCompile(`^type [0-9]+$`)

var tableColumnKey = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// ReadTable decodes a table part's data, as core keeps it (named), and
// checks it: the first part (seq 0) has the columns, 1 to MaxTableColumns,
// each key unique and of the pattern, each type one of TableColumnTypes (or
// one a later version adds), its rows checked against them; a later part
// has rows alone, each no longer than MaxTableColumns, each cell a plain
// value (CheckRows checks them against the first part's columns). Keys it
// does not know are ignored.
func ReadTable(seq uint64, data cbor.RawMessage) (*Table, error) {
	var t Table
	if err := cborDec.Unmarshal(data, &t); err != nil {
		return nil, fmt.Errorf("table: %w", err)
	}
	if seq == 0 {
		if err := checkTableHead(t); err != nil {
			return nil, fmt.Errorf("table: %w", err)
		}
		if err := t.CheckRows(t.Rows); err != nil {
			return nil, fmt.Errorf("table: %w", err)
		}
		return &t, nil
	}
	if t.Title != "" || len(t.Columns) > 0 {
		return nil, errors.New("table: only the first part has title and columns")
	}
	for i, row := range t.Rows {
		if len(row) > MaxTableColumns {
			return nil, fmt.Errorf("table: row %d: %d cells, more than a table's %d columns", i, len(row), MaxTableColumns)
		}
		for j, cell := range row {
			if err := plainCell(cell); err != nil {
				return nil, fmt.Errorf("table: row %d, cell %d: %w", i, j, err)
			}
		}
	}
	return &t, nil
}

// checkTableHead checks a table's first part: its title and its columns.
func checkTableHead(t Table) error {
	if len(t.Title) > MaxTableTitle {
		return fmt.Errorf("a title of %d bytes at most", MaxTableTitle)
	}
	if len(t.Columns) == 0 {
		return errors.New("the first part has the columns")
	}
	return checkColumns(t.Columns, "column")
}

// checkColumns checks a table's columns, or an event type's fields (what
// names one): MaxTableColumns at most, each key unique and of the pattern,
// its label and unit MaxTableLabel bytes at most, its type a column type
// (or one a later version adds).
func checkColumns(cols []TableColumn, what string) error {
	if len(cols) > MaxTableColumns {
		return fmt.Errorf("%d %ss at most", MaxTableColumns, what)
	}
	seen := make(map[string]bool, len(cols))
	for i, c := range cols {
		switch {
		case !tableColumnKey.MatchString(c.Key):
			return fmt.Errorf("%s %d: key %q is not ^[a-z][a-z0-9_]{0,62}$", what, i, c.Key)
		case seen[c.Key]:
			return fmt.Errorf("%s %d: key %q twice", what, i, c.Key)
		case len(c.Label) > MaxTableLabel || len(c.Unit) > MaxTableLabel:
			return fmt.Errorf("%s %q: a label and a unit of %d bytes at most", what, c.Key, MaxTableLabel)
		}
		if _, known := tableColumnTypeNumber(c.Type); !known && !unknownColumnType.MatchString(string(c.Type)) {
			return fmt.Errorf("%s %q: type %q is not a column type", what, c.Key, c.Type)
		}
		seen[c.Key] = true
	}
	return nil
}

// CheckRows checks rows against the table's columns: no more cells than
// columns, each cell nil or of its column's type.
func (t Table) CheckRows(rows [][]any) error {
	for i, row := range rows {
		if len(row) > len(t.Columns) {
			return fmt.Errorf("row %d: %d cells, more than the %d columns", i, len(row), len(t.Columns))
		}
		for j, cell := range row {
			if err := CheckCell(t.Columns[j].Type, cell); err != nil {
				return fmt.Errorf("row %d, column %q: %w", i, t.Columns[j].Key, err)
			}
		}
	}
	return nil
}

// CheckCell checks a cell against its column's type: nil (empty) fits any;
// a type a later version adds takes any plain value.
func CheckCell(typ FieldType, cell any) error {
	if cell == nil {
		return nil
	}
	if err := plainCell(cell); err != nil {
		return err
	}
	switch typ {
	case FieldString:
		if _, ok := cell.(string); !ok {
			return errors.New("not text")
		}
	case FieldURL:
		s, ok := cell.(string)
		if !ok {
			return errors.New("not text")
		}
		if u, err := url.Parse(s); err != nil || u.Scheme == "" || u.Host == "" {
			return errors.New("not an absolute URL")
		}
	case FieldInt, FieldDatetime:
		if _, ok := CellInt(cell); !ok {
			return errors.New("not an integer")
		}
	case FieldBytes, FieldDuration:
		if n, ok := CellInt(cell); !ok || n < 0 {
			return errors.New("not an integer 0 or more")
		}
	case FieldNumber:
		if _, ok := CellNumber(cell); !ok {
			return errors.New("not a number")
		}
	case FieldBool:
		if _, ok := cell.(bool); !ok {
			return errors.New("not true or false")
		}
	}
	return nil
}

// plainCell checks a cell is a plain value: text (of MaxTableCellText bytes
// at most), an integer, a float that is a number, a boolean, or nil.
func plainCell(cell any) error {
	switch c := cell.(type) {
	case nil, bool, uint64, int64:
		return nil
	case string:
		if len(c) > MaxTableCellText {
			return fmt.Errorf("text of %d bytes, over %d", len(c), MaxTableCellText)
		}
		if !utf8.ValidString(c) {
			return errors.New("text that is not UTF-8")
		}
		return nil
	case float64:
		if math.IsNaN(c) || math.IsInf(c, 0) {
			return errors.New("a float that is no number")
		}
		return nil
	case float32:
		return plainCell(float64(c))
	}
	return fmt.Errorf("a %s, not a plain value", cellKind(cell))
}

// cellKind names what a cell that is not plain is.
func cellKind(cell any) string {
	switch cell.(type) {
	case []byte:
		return "byte string"
	case []any:
		return "list"
	case map[string]any, map[any]any:
		return "map"
	}
	return strings.TrimPrefix(fmt.Sprintf("%T", cell), "*")
}

// CellInt is an integer cell's value: false for one that is not an
// integer, or past int64.
func CellInt(cell any) (int64, bool) {
	switch c := cell.(type) {
	case int64:
		return c, true
	case uint64:
		if c > math.MaxInt64 {
			return 0, false
		}
		return int64(c), true
	case int:
		return int64(c), true
	}
	return 0, false
}

// CellNumber is a number cell's value, an integer's or a float's: false for
// one that is neither, or no number.
func CellNumber(cell any) (float64, bool) {
	switch c := cell.(type) {
	case float64:
		return c, !math.IsNaN(c) && !math.IsInf(c, 0)
	case float32:
		return CellNumber(float64(c))
	case uint64:
		return float64(c), true
	}
	if n, ok := CellInt(cell); ok {
		return float64(n), true
	}
	return 0, false
}
