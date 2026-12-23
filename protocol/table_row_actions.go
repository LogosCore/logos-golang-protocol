package protocol

import (
	"fmt"
	"slices"
)

// Table row action limits and modes.
const (
	MaxTableRowActions = 16
	MaxRowParamColumns = 8

	RowActionPrefill = "prefill"
	RowActionRun     = "run"
)

// TableRowAction is a follow-up action declared on a ResultTable command
// (BuildCommand.RowActions, FactoryCommand.RowActions): each row of the table
// offers it to prefill (or immediately queue) another command of the session
// with values taken from the row's cells (for example audio_inputs ->
// microphone, video_inputs -> webcam). If the session's build omitted the
// target command, the web app hides the action.
type TableRowAction struct {
	// ID names the action within the command, unique: ^[a-z][a-z0-9_-]{0,62}$.
	ID string `json:"id"`
	// Label is what the row button and context menu show; defaults to the
	// target command's label (or id) when empty.
	Label string `json:"label,omitempty"`
	// Command is the target BuildCommand.ID or FactoryCommand.ID in the same
	// BuildSchema (never legacy, and never a core command).
	Command string `json:"command"`
	// Mode is "prefill" (default when empty: opens the session's command form
	// prefilled from the row so the operator can review or adjust before
	// running) or "run" (queues the command immediately with the row's bound
	// params and the command's defaults).
	Mode string `json:"mode,omitempty"`
	// Params binds target command parameters to one or more columns of the
	// table.
	Params []TableRowParam `json:"params,omitempty"`
}

// EffectiveMode returns RowActionRun when Mode is "run", else RowActionPrefill.
func (a TableRowAction) EffectiveMode() string {
	if a.Mode == RowActionRun {
		return RowActionRun
	}
	return RowActionPrefill
}

// TableRowParam binds one parameter of a TableRowAction's target command to a
// column of the table (or the first non-empty column in Columns).
type TableRowParam struct {
	// Param is the target command's FieldSpec.Key.
	Param string `json:"param"`
	// Column is a single table column key (TableColumn.Key). Mutually
	// exclusive with Columns.
	Column string `json:"column,omitempty"`
	// Columns lists fallback table column keys in priority order: the first
	// column present in the table whose cell in the row is non-empty supplies
	// the parameter's value. Mutually exclusive with Column.
	Columns []string `json:"columns,omitempty"`
}

// ColumnKeys returns the column keys in priority order, whether declared via
// Column or Columns.
func (p TableRowParam) ColumnKeys() []string {
	if p.Column != "" {
		return []string{p.Column}
	}
	return p.Columns
}

func validateTableRowActions(s BuildSchema) error {
	type targetCmd struct {
		params []FieldSpec
		action string
		legacy bool
	}
	targets := make(map[string]targetCmd, len(s.Commands)+len(s.FactoryCommands))
	for _, c := range s.Commands {
		targets[c.ID] = targetCmd{params: c.Params, action: c.Action, legacy: c.Legacy}
	}
	for _, fc := range s.FactoryCommands {
		targets[fc.ID] = targetCmd{params: fc.Params}
	}

	check := func(kind, ownerID, result string, actions []TableRowAction) error {
		if len(actions) == 0 {
			return nil
		}
		if result != ResultTable {
			return fmt.Errorf("%s %q: row_actions requires result %q", kind, ownerID, ResultTable)
		}
		if len(actions) > MaxTableRowActions {
			return fmt.Errorf("%s %q: too many row_actions (%d > %d)", kind, ownerID, len(actions), MaxTableRowActions)
		}
		seenIDs := make(map[string]bool, len(actions))
		for _, a := range actions {
			if !commandIDPattern.MatchString(a.ID) {
				return fmt.Errorf("%s %q: row_action %q: id must match %s", kind, ownerID, a.ID, commandIDPattern)
			}
			if seenIDs[a.ID] {
				return fmt.Errorf("%s %q: duplicate row_action %q", kind, ownerID, a.ID)
			}
			seenIDs[a.ID] = true
			if err := validateText(a.Label, ""); err != nil {
				return fmt.Errorf("%s %q: row_action %q: %w", kind, ownerID, a.ID, err)
			}
			if a.Mode != "" && a.Mode != RowActionPrefill && a.Mode != RowActionRun {
				return fmt.Errorf("%s %q: row_action %q: mode must be %q or %q", kind, ownerID, a.ID, RowActionPrefill, RowActionRun)
			}
			tc, ok := targets[a.Command]
			if !ok {
				return fmt.Errorf("%s %q: row_action %q: unknown target command %q", kind, ownerID, a.ID, a.Command)
			}
			if tc.legacy {
				return fmt.Errorf("%s %q: row_action %q: target command %q is legacy", kind, ownerID, a.ID, a.Command)
			}
			if a.EffectiveMode() == RowActionRun && (tc.action == ActionTunnel || tc.action == ActionReverseTunnel || tc.action == ActionDelegate || tc.action == ActionReverseDelegate) {
				return fmt.Errorf("%s %q: row_action %q: mode %q cannot target %s command %q (use %q)", kind, ownerID, a.ID, RowActionRun, tc.action, a.Command, RowActionPrefill)
			}

			paramSpecs := make(map[string]FieldSpec, len(tc.params))
			for _, p := range tc.params {
				paramSpecs[p.Key] = p
			}
			if len(a.Params) > MaxCommandParams {
				return fmt.Errorf("%s %q: row_action %q: too many params (%d > %d)", kind, ownerID, a.ID, len(a.Params), MaxCommandParams)
			}
			bound := make(map[string]bool, len(a.Params))
			for _, b := range a.Params {
				spec, exists := paramSpecs[b.Param]
				if !exists {
					return fmt.Errorf("%s %q: row_action %q: command %q has no param %q", kind, ownerID, a.ID, a.Command, b.Param)
				}
				if spec.Type == FieldFile || spec.Type == FieldStream {
					return fmt.Errorf("%s %q: row_action %q: param %q is a %s param and cannot be bound from a table cell", kind, ownerID, a.ID, b.Param, spec.Type)
				}
				if bound[b.Param] {
					return fmt.Errorf("%s %q: row_action %q: duplicate param %q", kind, ownerID, a.ID, b.Param)
				}
				bound[b.Param] = true

				switch {
				case b.Column != "" && len(b.Columns) > 0:
					return fmt.Errorf("%s %q: row_action %q: param %q: set column or columns, not both", kind, ownerID, a.ID, b.Param)
				case b.Column == "" && len(b.Columns) == 0:
					return fmt.Errorf("%s %q: row_action %q: param %q: column or columns is required", kind, ownerID, a.ID, b.Param)
				case len(b.Columns) > MaxRowParamColumns:
					return fmt.Errorf("%s %q: row_action %q: param %q: too many columns (%d > %d)", kind, ownerID, a.ID, b.Param, len(b.Columns), MaxRowParamColumns)
				}
				cols := b.ColumnKeys()
				for i, col := range cols {
					if !tableColumnKey.MatchString(col) {
						return fmt.Errorf("%s %q: row_action %q: param %q: column %q must match %s", kind, ownerID, a.ID, b.Param, col, tableColumnKey)
					}
					if slices.Contains(cols[:i], col) {
						return fmt.Errorf("%s %q: row_action %q: param %q: duplicate column %q", kind, ownerID, a.ID, b.Param, col)
					}
				}
			}

			if a.EffectiveMode() == RowActionRun {
				for _, p := range tc.params {
					if (p.Type == FieldFile || p.Type == FieldStream) && p.Required {
						return fmt.Errorf("%s %q: row_action %q: mode %q cannot target command %q with required %s param %q", kind, ownerID, a.ID, RowActionRun, a.Command, p.Type, p.Key)
					}
					if p.Required && p.Default == nil && !bound[p.Key] {
						return fmt.Errorf("%s %q: row_action %q: mode %q must bind required param %q of %q (or use %q)", kind, ownerID, a.ID, RowActionRun, p.Key, a.Command, RowActionPrefill)
					}
				}
			}
		}
		return nil
	}

	for _, c := range s.Commands {
		if err := check("command", c.ID, c.Result, c.RowActions); err != nil {
			return err
		}
	}
	for _, fc := range s.FactoryCommands {
		if err := check("factory command", fc.ID, fc.Result, fc.RowActions); err != nil {
			return err
		}
	}
	return nil
}
