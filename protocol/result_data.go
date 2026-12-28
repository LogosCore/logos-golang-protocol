package protocol

import (
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// The data of the results this package defines travels numbered, as every
// protocol map does: a minion encodes it with WireResultData, and core turns
// it into the named shape (NamedResultData) when it takes the part, so what
// core keeps, shows and serves keeps the names. A result a factory shapes
// itself, and every x, keeps text keys.

type fileDownloadWire struct {
	Xfer   []byte         `cbor:"1,keyasint"`
	Path   string         `cbor:"2,keyasint"`
	Size   uint64         `cbor:"3,keyasint"`
	SHA256 []byte         `cbor:"4,keyasint"`
	X      map[string]any `cbor:"5,keyasint,omitempty"`
}

type massFileDownloadWire struct {
	Root       string         `cbor:"1,keyasint,omitempty"`
	Matched    uint64         `cbor:"2,keyasint"`
	Downloaded uint64         `cbor:"3,keyasint"`
	Bytes      uint64         `cbor:"4,keyasint"`
	Failed     uint64         `cbor:"5,keyasint,omitempty"`
	Skipped    uint64         `cbor:"6,keyasint,omitempty"`
	Folders    uint64         `cbor:"7,keyasint,omitempty"`
	Entries    uint64         `cbor:"8,keyasint,omitempty"`
	Unread     uint64         `cbor:"9,keyasint,omitempty"`
	Current    string         `cbor:"10,keyasint,omitempty"`
	X          map[string]any `cbor:"11,keyasint,omitempty"`
}

type fileUploadWire struct {
	Xfer   []byte         `cbor:"1,keyasint"`
	Path   string         `cbor:"2,keyasint"`
	Size   uint64         `cbor:"3,keyasint"`
	SHA256 []byte         `cbor:"4,keyasint"`
	X      map[string]any `cbor:"5,keyasint,omitempty"`
}

type fileStreamWire struct {
	Xfer   []byte         `cbor:"1,keyasint"`
	Path   string         `cbor:"2,keyasint"`
	Size   uint64         `cbor:"3,keyasint"`
	SHA256 []byte         `cbor:"4,keyasint,omitempty"`
	X      map[string]any `cbor:"5,keyasint,omitempty"`
}

type screenshotWire struct {
	Xfer    []byte         `cbor:"1,keyasint"`
	Size    uint64         `cbor:"2,keyasint"`
	SHA256  []byte         `cbor:"3,keyasint"`
	Width   uint64         `cbor:"4,keyasint"`
	Height  uint64         `cbor:"5,keyasint"`
	Display string         `cbor:"6,keyasint,omitempty"`
	X       map[string]any `cbor:"7,keyasint,omitempty"`
}

type dirWalkWire struct {
	Root    string         `cbor:"1,keyasint"`
	Folders uint64         `cbor:"2,keyasint"`
	Entries uint64         `cbor:"3,keyasint"`
	Unread  uint64         `cbor:"4,keyasint,omitempty"`
	Skipped uint64         `cbor:"5,keyasint,omitempty"`
	Current string         `cbor:"6,keyasint,omitempty"`
	X       map[string]any `cbor:"7,keyasint,omitempty"`
}

type regWalkWire struct {
	Root    string         `cbor:"1,keyasint"`
	Keys    uint64         `cbor:"2,keyasint"`
	Values  uint64         `cbor:"3,keyasint"`
	Matches uint64         `cbor:"4,keyasint,omitempty"`
	Unread  uint64         `cbor:"5,keyasint,omitempty"`
	Skipped uint64         `cbor:"6,keyasint,omitempty"`
	Current string         `cbor:"7,keyasint,omitempty"`
	X       map[string]any `cbor:"8,keyasint,omitempty"`
	SID     string         `cbor:"9,keyasint,omitempty"`
	User    string         `cbor:"10,keyasint,omitempty"`
}

type regUsersWire struct {
	Users []regUserWire  `cbor:"1,keyasint,omitempty"`
	X     map[string]any `cbor:"2,keyasint,omitempty"`
}

type regUserWire struct {
	SID         string         `cbor:"1,keyasint"`
	User        string         `cbor:"2,keyasint,omitempty"`
	ProfilePath string         `cbor:"3,keyasint,omitempty"`
	Loaded      bool           `cbor:"4,keyasint"`
	X           map[string]any `cbor:"5,keyasint,omitempty"`
}

type volumesWire struct {
	Sep     string         `cbor:"1,keyasint"`
	Volumes []volumeWire   `cbor:"2,keyasint,omitempty"`
	X       map[string]any `cbor:"3,keyasint,omitempty"`
}

type volumeWire struct {
	Path     string         `cbor:"1,keyasint"`
	Kind     string         `cbor:"2,keyasint"`
	Device   string         `cbor:"3,keyasint,omitempty"`
	Label    string         `cbor:"4,keyasint,omitempty"`
	FS       string         `cbor:"5,keyasint,omitempty"`
	Size     *uint64        `cbor:"6,keyasint,omitempty"`
	Free     *uint64        `cbor:"7,keyasint,omitempty"`
	ReadOnly bool           `cbor:"8,keyasint,omitempty"`
	NoMedia  bool           `cbor:"9,keyasint,omitempty"`
	X        map[string]any `cbor:"10,keyasint,omitempty"`
}

type processListWire struct {
	Sep       string         `cbor:"1,keyasint"`
	Processes []processWire  `cbor:"2,keyasint,omitempty"`
	X         map[string]any `cbor:"3,keyasint,omitempty"`
}

// processWire is a process as it travels: its integrity and its state by
// number (the hello's levels; ProcessRunning 1, ...), its pid a pointer so
// one that came without is told from pid 0.
type processWire struct {
	PID       *uint64        `cbor:"1,keyasint"`
	PPID      *uint64        `cbor:"2,keyasint,omitempty"`
	Name      string         `cbor:"3,keyasint"`
	Path      string         `cbor:"4,keyasint,omitempty"`
	Cmdline   string         `cbor:"5,keyasint,omitempty"`
	User      string         `cbor:"6,keyasint,omitempty"`
	Started   *int64         `cbor:"7,keyasint,omitempty"`
	Session   *uint64        `cbor:"8,keyasint,omitempty"`
	Integrity uint64         `cbor:"9,keyasint,omitempty"`
	Arch      string         `cbor:"10,keyasint,omitempty"`
	Threads   *uint64        `cbor:"11,keyasint,omitempty"`
	Memory    *uint64        `cbor:"12,keyasint,omitempty"`
	CPUTime   *uint64        `cbor:"13,keyasint,omitempty"`
	State     uint64         `cbor:"14,keyasint,omitempty"`
	X         map[string]any `cbor:"15,keyasint,omitempty"`
}

func (l ProcessList) wire() (processListWire, error) {
	w := processListWire{Sep: l.Sep, X: l.X}
	for i, p := range l.Processes {
		pid := p.PID
		pw := processWire{PID: &pid, PPID: p.PPID, Name: p.Name, Path: p.Path, Cmdline: p.Cmdline, User: p.User, Started: p.Started,
			Session: p.Session, Arch: p.Arch, Threads: p.Threads, Memory: p.Memory, CPUTime: p.CPUTime, X: p.X}
		if p.Integrity != "" {
			n, ok := integrityNumber(p.Integrity)
			if !ok {
				return w, fmt.Errorf("process_list: process %d (pid %d): integrity %q is not a level", i, p.PID, p.Integrity)
			}
			pw.Integrity = n
		}
		if p.State != "" {
			n, ok := processStateNumber(p.State)
			if !ok {
				return w, fmt.Errorf("process_list: process %d (pid %d): state %q is not one", i, p.PID, p.State)
			}
			pw.State = n
		}
		w.Processes = append(w.Processes, pw)
	}
	return w, nil
}

func (w processListWire) named() (ProcessList, error) {
	l := ProcessList{Sep: w.Sep, X: w.X}
	for i, p := range w.Processes {
		if p.PID == nil {
			return l, fmt.Errorf("process %d (%q): no pid", i, p.Name)
		}
		l.Processes = append(l.Processes, Process{PID: *p.PID, PPID: p.PPID, Name: p.Name, Path: p.Path, Cmdline: p.Cmdline, User: p.User,
			Started: p.Started, Session: p.Session, Integrity: IntegrityName(int(p.Integrity)), Arch: p.Arch, Threads: p.Threads,
			Memory: p.Memory, CPUTime: p.CPUTime, State: ProcessStateName(p.State), X: p.X})
	}
	return l, nil
}

func (v Volumes) wire() volumesWire {
	w := volumesWire{Sep: v.Sep, X: v.X}
	for _, vol := range v.Volumes {
		w.Volumes = append(w.Volumes, volumeWire(vol))
	}
	return w
}

func (w volumesWire) named() Volumes {
	v := Volumes{Sep: w.Sep, X: w.X}
	for _, vol := range w.Volumes {
		v.Volumes = append(v.Volumes, Volume(vol))
	}
	return v
}

func (u RegUsers) wire() regUsersWire {
	w := regUsersWire{X: u.X}
	for _, user := range u.Users {
		w.Users = append(w.Users, regUserWire(user))
	}
	return w
}

func (w regUsersWire) named() RegUsers {
	u := RegUsers{X: w.X}
	for _, user := range w.Users {
		u.Users = append(u.Users, RegUser(user))
	}
	return u
}

type tableWire struct {
	Title   string            `cbor:"1,keyasint,omitempty"`
	Columns []tableColumnWire `cbor:"2,keyasint,omitempty"`
	Rows    [][]any           `cbor:"3,keyasint,omitempty"`
	X       map[string]any    `cbor:"4,keyasint,omitempty"`
}

// tableColumnWire is a column as it travels: its type by number
// (TableColumnTypes).
type tableColumnWire struct {
	Key   string         `cbor:"1,keyasint"`
	Label string         `cbor:"2,keyasint,omitempty"`
	Type  uint64         `cbor:"3,keyasint"`
	Unit  string         `cbor:"4,keyasint,omitempty"`
	X     map[string]any `cbor:"5,keyasint,omitempty"`
}

func (t Table) wire() (tableWire, error) {
	w := tableWire{Title: t.Title, Rows: t.Rows, X: t.X}
	for _, c := range t.Columns {
		n, ok := tableColumnTypeNumber(c.Type)
		if !ok {
			return w, fmt.Errorf("table: column %q: type %q is not a column type", c.Key, c.Type)
		}
		w.Columns = append(w.Columns, tableColumnWire{Key: c.Key, Label: c.Label, Type: n, Unit: c.Unit, X: c.X})
	}
	return w, nil
}

func (w tableWire) named() Table {
	t := Table{Title: w.Title, Rows: w.Rows, X: w.X}
	for _, c := range w.Columns {
		t.Columns = append(t.Columns, TableColumn{Key: c.Key, Label: c.Label, Type: TableColumnTypeName(c.Type), Unit: c.Unit, X: c.X})
	}
	return t
}

type eventSequenceWire struct {
	Title   string          `cbor:"1,keyasint,omitempty"`
	Types   []eventTypeWire `cbor:"2,keyasint,omitempty"`
	Events  [][]any         `cbor:"3,keyasint,omitempty"`
	Dropped uint64          `cbor:"4,keyasint,omitempty"`
	X       map[string]any  `cbor:"5,keyasint,omitempty"`
}

// eventTypeWire is an event type as it travels: its fields as a table's
// columns travel.
type eventTypeWire struct {
	Key    string            `cbor:"1,keyasint"`
	Label  string            `cbor:"2,keyasint,omitempty"`
	Fields []tableColumnWire `cbor:"3,keyasint,omitempty"`
	X      map[string]any    `cbor:"4,keyasint,omitempty"`
}

func (s EventSequence) wire() (eventSequenceWire, error) {
	w := eventSequenceWire{Title: s.Title, Events: s.Events, Dropped: s.Dropped, X: s.X}
	for _, t := range s.Types {
		cols, err := Table{Columns: t.Fields}.wire()
		if err != nil {
			return w, fmt.Errorf("event_sequence: type %q: %w", t.Key, err)
		}
		w.Types = append(w.Types, eventTypeWire{Key: t.Key, Label: t.Label, Fields: cols.Columns, X: t.X})
	}
	return w, nil
}

func (w eventSequenceWire) named() EventSequence {
	s := EventSequence{Title: w.Title, Events: w.Events, Dropped: w.Dropped, X: w.X}
	for _, t := range w.Types {
		s.Types = append(s.Types, EventType{Key: t.Key, Label: t.Label, Fields: tableWire{Columns: t.Fields}.named().Columns, X: t.X})
	}
	return s
}

type mediaStreamWire struct {
	Tracks []mediaTrackWire `cbor:"1,keyasint,omitempty"`
	Title  string           `cbor:"2,keyasint,omitempty"`
	X      map[string]any   `cbor:"3,keyasint,omitempty"`
}

// mediaTrackWire is a track as it travels: its kind and codec by number
// (MediaKinds, MediaCodecs).
type mediaTrackWire struct {
	ID       uint64         `cbor:"1,keyasint"`
	Kind     uint64         `cbor:"2,keyasint"`
	Codec    uint64         `cbor:"3,keyasint"`
	Label    string         `cbor:"4,keyasint,omitempty"`
	Width    uint64         `cbor:"5,keyasint,omitempty"`
	Height   uint64         `cbor:"6,keyasint,omitempty"`
	FPS      uint64         `cbor:"7,keyasint,omitempty"`
	Rate     uint64         `cbor:"8,keyasint,omitempty"`
	Channels uint64         `cbor:"9,keyasint,omitempty"`
	X        map[string]any `cbor:"10,keyasint,omitempty"`
}

func (s MediaStream) wire() (mediaStreamWire, error) {
	w := mediaStreamWire{Title: s.Title, X: s.X}
	for _, t := range s.Tracks {
		kind, ok := mediaNumber(MediaKinds, t.Kind)
		if !ok {
			return w, fmt.Errorf("media_stream: track %d: kind %q is not audio or video", t.ID, t.Kind)
		}
		codec, ok := mediaNumber(MediaCodecs, t.Codec)
		if !ok {
			return w, fmt.Errorf("media_stream: track %d: codec %q is not one core knows", t.ID, t.Codec)
		}
		w.Tracks = append(w.Tracks, mediaTrackWire{ID: t.ID, Kind: kind, Codec: codec, Label: t.Label, Width: t.Width, Height: t.Height,
			FPS: t.FPS, Rate: t.Rate, Channels: t.Channels, X: t.X})
	}
	return w, nil
}

func (w mediaStreamWire) named() MediaStream {
	s := MediaStream{Title: w.Title, X: w.X}
	for _, t := range w.Tracks {
		s.Tracks = append(s.Tracks, MediaTrack{ID: t.ID, Kind: mediaName(MediaKinds, t.Kind, "kind"),
			Codec: mediaName(MediaCodecs, t.Codec, "codec"), Label: t.Label, Width: t.Width, Height: t.Height, FPS: t.FPS,
			Rate: t.Rate, Channels: t.Channels, X: t.X})
	}
	return s
}

// WireResultData encodes a result part's data as it travels: a
// FileDownload, FileUpload, FileStream, Screenshot, DirWalk, Volumes,
// ProcessList, Table, EventSequence or MediaStream numbered, anything else (a factory's
// own shape) as ResultData does.
func WireResultData(v any) (cbor.RawMessage, error) {
	switch d := v.(type) {
	case MediaStream:
		w, err := d.wire()
		if err != nil {
			return nil, err
		}
		v = w
	case *MediaStream:
		w, err := d.wire()
		if err != nil {
			return nil, err
		}
		v = w
	case EventSequence:
		w, err := d.wire()
		if err != nil {
			return nil, err
		}
		v = w
	case *EventSequence:
		w, err := d.wire()
		if err != nil {
			return nil, err
		}
		v = w
	case Table:
		w, err := d.wire()
		if err != nil {
			return nil, err
		}
		v = w
	case *Table:
		w, err := d.wire()
		if err != nil {
			return nil, err
		}
		v = w
	case ProcessList:
		w, err := d.wire()
		if err != nil {
			return nil, err
		}
		v = w
	case *ProcessList:
		w, err := d.wire()
		if err != nil {
			return nil, err
		}
		v = w
	case FileDownload:
		v = fileDownloadWire(d)
	case *FileDownload:
		v = fileDownloadWire(*d)
	case MassFileDownload:
		v = massFileDownloadWire(d)
	case *MassFileDownload:
		v = massFileDownloadWire(*d)
	case FileUpload:
		v = fileUploadWire(d)
	case *FileUpload:
		v = fileUploadWire(*d)
	case FileStream:
		v = fileStreamWire(d)
	case *FileStream:
		v = fileStreamWire(*d)
	case Screenshot:
		v = screenshotWire(d)
	case *Screenshot:
		v = screenshotWire(*d)
	case DirWalk:
		v = dirWalkWire(d)
	case *DirWalk:
		v = dirWalkWire(*d)
	case RegWalk:
		v = regWalkWire(d)
	case *RegWalk:
		v = regWalkWire(*d)
	case RegUsers:
		v = d.wire()
	case *RegUsers:
		v = d.wire()
	case Volumes:
		v = d.wire()
	case *Volumes:
		v = d.wire()
	}
	return ResultData(v)
}

// NamedResultData turns a part's data, as it came, into the named shape of
// its command's result (FileDownload, ...): what core keeps. Data of a
// result this package does not number comes back as it is.
func NamedResultData(result string, data cbor.RawMessage) (cbor.RawMessage, error) {
	if len(data) == 0 {
		return data, nil
	}
	var named any
	var err error
	switch result {
	case ResultFileDownload:
		var w fileDownloadWire
		err = cborDec.Unmarshal(data, &w)
		named = FileDownload(w)
	case ResultMassFileDownload:
		var w massFileDownloadWire
		err = cborDec.Unmarshal(data, &w)
		named = MassFileDownload(w)
	case ResultFileUpload:
		var w fileUploadWire
		err = cborDec.Unmarshal(data, &w)
		named = FileUpload(w)
	case ResultFileStream:
		var w fileStreamWire
		err = cborDec.Unmarshal(data, &w)
		named = FileStream(w)
	case ResultScreenshot:
		var w screenshotWire
		err = cborDec.Unmarshal(data, &w)
		named = Screenshot(w)
	case ResultDirWalk:
		var w dirWalkWire
		err = cborDec.Unmarshal(data, &w)
		named = DirWalk(w)
	case ResultRegWalk:
		var w regWalkWire
		err = cborDec.Unmarshal(data, &w)
		named = RegWalk(w)
	case ResultRegUsers:
		var w regUsersWire
		err = cborDec.Unmarshal(data, &w)
		named = w.named()
	case ResultVolumes:
		var w volumesWire
		err = cborDec.Unmarshal(data, &w)
		named = w.named()
	case ResultProcessList:
		var w processListWire
		if err = cborDec.Unmarshal(data, &w); err == nil {
			named, err = w.named()
		}
	case ResultTable:
		var w tableWire
		err = cborDec.Unmarshal(data, &w)
		named = w.named()
	case ResultEventSequence:
		var w eventSequenceWire
		err = cborDec.Unmarshal(data, &w)
		named = w.named()
	case ResultMediaStream:
		var w mediaStreamWire
		err = cborDec.Unmarshal(data, &w)
		named = w.named()
	default:
		return data, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", result, err)
	}
	return MarshalCBOR(named)
}
