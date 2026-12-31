package protocol

import (
	"bytes"
	"maps"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// keysOfCBOR are the integer keys of a CBOR map, sorted.
func keysOfCBOR(t *testing.T, b []byte) []uint64 {
	t.Helper()
	var m map[uint64]cbor.RawMessage
	if err := cborDec.Unmarshal(b, &m); err != nil {
		t.Fatalf("not an integer-keyed map: %v (%x)", err, b)
	}
	return slices.Sorted(maps.Keys(m))
}

// The registry: every protocol map's keys are the numbers the docs give
// (Wire format, Registry), and an item's type is its key 0. A test fails
// when a number moves.
func TestRegistry(t *testing.T) {
	id, one, yes, code := bytes.Repeat([]byte{1}, 16), uint64(1), true, int64(0)
	size, mod := uint64(5), int64(1)
	entry := LsEntry{Name: "a", Type: EntryFile, Size: &size, Modified: &mod, Mode: 0o100644, Owner: 1, Group: 1,
		Target: "t", Hidden: true, X: map[string]any{"k": "v"}}
	item := 0
	for _, c := range []struct {
		v    any
		t    int
		keys []uint64
	}{
		{MinionMessage{V: MinionMessageV3, ID: id, Re: id, Items: []cbor.RawMessage{{0xa0}}}, -1, []uint64{0, 1, 2, 3}},
		{CoreMessage{V: MinionMessageV3, ID: id, Re: id, Items: []cbor.RawMessage{{0xa0}}, At: 1}, -1, []uint64{0, 1, 2, 3, 4}},
		{StageItem{T: ItemStage, Key: id, Corr: id}, 1, []uint64{0, 1, 2}},
		{StageResponseItem{T: ItemStageResponse, TID: id, Keys: id, Corr: id}, 2, []uint64{0, 1, 2, 3}},
		{HelloItem{T: ItemHello, PID: 1, OS: "o", Arch: "a", Host: "h", User: "u", Domain: "d", Proc: "p",
			Integrity: IntegrityHigh, Addrs: []net.IP{{10, 0, 0, 1}}, Version: "v", MachineSource: MachineKept,
			MachineValue: "m", X: map[string]any{"k": 1}, SID: id, Sleep: &Sleep{1, 2}, Conn: 2, MaxTasks: &one,
			Connections: []HelloConnection{{Channel: "c", Kind: KindReverseCall}}, RoundtripTime: &one,
			Ops: &[]uint64{1, 2}}, 3,
			[]uint64{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}},
		{HelloConnection{Channel: "c", Kind: "k", Version: 1, Params: map[uint64]any{1: 1}, Values: map[uint64]any{1: 1},
			Failover: &HelloConnectionFailover{Auto: &yes, FailAfter: 1}, MaxMessage: 1}, -1, []uint64{1, 2, 4, 5, 6, 7, 8}},
		{HelloConnectionFailover{Auto: &yes, FailAfter: 1}, -1, []uint64{1, 2}},
		{Sleep{1, 2}, -1, []uint64{1, 2}},
		{HelloResponseItem{T: ItemHelloResponse, SID: id, Data: id}, 4, []uint64{0, 1, 2}},
		{SleepUpdateItem{T: ItemSleepUpdate, Interval: 1, Jitter: 2}, 5, []uint64{0, 1, 2}},
		{GetTasksItem{T: ItemGetTasks, Max: &one}, 7, []uint64{0, 1}},
		{TaskItem{T: ItemTask, Task: id, Cmd: 3, Args: Args{1: 1}}, 8, []uint64{0, 1, 2, 3}},
		{CancelItem{T: ItemCancel, Task: id, Ctx: id}, 9, []uint64{0, 1, 2}},
		{ResultItem{T: ItemResult, Task: id, Seq: 1, Done: true, OK: &yes, Out: id, Err: "e", Data: []byte{0xa0},
			Exit: &code, Ls: []LsPiece{{Path: "/"}}, Ctx: id}, 10, []uint64{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}},
		{AckItem{T: ItemAck, Tasks: [][]byte{id}, Xfer: id, Next: &one, Hold: true, Ctx: id}, 11, []uint64{0, 1, 2, 3, 4, 5}},
		{ChunkItem{T: ItemChunk, Xfer: id, Off: 0, Data: id, Total: &one, SHA256: id, Task: id, Name: "n", Ctx: id}, 12,
			[]uint64{0, 1, 2, 3, 4, 5, 6, 7, 8}},
		{ErrItem{T: ItemErr, Code: ErrItemBadMessage, Msg: "m", Item: &item, Task: id, Ctx: id}, 13, []uint64{0, 1, 2, 3, 4, 5}},
		{ConnUpdateItem{T: ItemConnUpdate, Conn: 2, Reason: "r"}, 14, []uint64{0, 1, 2}},
		{ConnectionUpdateItem{T: ItemConnectionUpdate, Connections: []HelloConnection{{Channel: "c", Kind: KindReverseCall}}}, 31,
			[]uint64{0, 1}},
		{RehelloItem{T: ItemRehello}, 6, []uint64{0}},
		{ResumeItem{T: ItemResume, Task: id, Ctx: id}, 15, []uint64{0, 1, 2}},
		{PollItem{T: ItemPoll, Within: 1000}, 16, []uint64{0, 1}},
		{ReackItem{T: ItemReack, Tasks: [][]byte{id}}, 19, []uint64{0, 1}},
		{IdentityItem{T: ItemIdentity, Scope: IdentityTask, Task: id, User: "u", Domain: "d", Integrity: IntegrityRoot,
			How: IdentityBecome, Credential: "c"}, 20, []uint64{0, 1, 2, 3, 4, 5, 6, 7}},
		{TunnelItem{T: ItemTunnel, Task: id, Stream: 1, Host: "h", Port: 1, Room: &one, UDP: true}, 21, []uint64{0, 1, 2, 3, 4, 5, 6}},
		{TunnelReplyItem{T: ItemTunnelReply, Task: id, Stream: 1, Result: TunnelFailed, Bound: "b", Room: &one, Msg: "m", Terminal: true}, 22,
			[]uint64{0, 1, 2, 3, 4, 5, 6, 7}},
		{TunnelDataItem{T: ItemTunnelData, Task: id, Stream: 1, Off: 1, Data: id, EOF: true}, 23, []uint64{0, 1, 2, 3, 4, 5}},
		{TunnelAckItem{T: ItemTunnelAck, Task: id, Stream: 1, Next: 1, Room: &one, Ctl: 1}, 24, []uint64{0, 1, 2, 3, 4, 5}},
		{TunnelCloseItem{T: ItemTunnelClose, Task: id, Stream: 1, Reason: TunnelCloseReset, Msg: "m"}, 25, []uint64{0, 1, 2, 3, 4}},
		{TunnelDatagramItem{T: ItemTunnelDatagram, Task: id, Stream: 1, Seq: 1, Host: "h", Port: 1, Data: id}, 26,
			[]uint64{0, 1, 2, 3, 4, 5, 6}},
		{TunnelListenItem{T: ItemTunnelListen, Task: id, Bound: "0.0.0.0:8080"}, 27, []uint64{0, 1, 2}},
		{MediaItem{T: ItemMedia, Task: id, Track: 1, TS: 1, Key: true, Payload: id, Dropped: 1, Offset: 1, Size: 99}, 32,
			[]uint64{0, 1, 2, 3, 4, 5, 6, 7, 8}},
		{CommandUpdateItem{T: ItemCommandUpdate, Ops: []uint64{1, 2}}, 33, []uint64{0, 1}},
		{CommandCtlItem{T: ItemCommandCtl, Task: id, Action: CommandActionAdd, Ops: []uint64{3}, Payload: id,
			File: &FileOffer{Xfer: id, Name: "n", Size: 1, SHA256: bytes.Repeat([]byte{2}, 32)}}, 34,
			[]uint64{0, 1, 2, 3, 4, 5}},
		{mediaStreamWire{Tracks: []mediaTrackWire{{ID: 1}}, Title: "t", X: map[string]any{"k": 1}}, -1, []uint64{1, 2, 3}},
		{mediaTrackWire{ID: 1, Kind: 2, Codec: 1, Label: "l", Width: 1, Height: 1, FPS: 1, Rate: 1, Channels: 1, X: map[string]any{"k": 1}}, -1,
			[]uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}},
		{TunnelItem{T: ItemTunnel, Task: id, Stream: 1, Kind: TunnelKindProcess, Path: "sh", Args: []string{"-l"}, Rows: 24, Cols: 80}, 21,
			[]uint64{0, 1, 2, 7, 8, 11, 12, 13}},
		{TunnelCtlItem{T: ItemTunnelCtl, Task: id, Stream: 1, Seq: 1, Rows: 1, Cols: 1, Signal: 1, Exit: &code, Host: "h", Port: 1}, 28,
			[]uint64{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}},
		{LinkActing{Task: id, Cmd: 1, Args: Args{1: 1}}, -1, []uint64{1, 2, 3}},
		{FileOffer{Xfer: id, Name: "n", Size: 1, SHA256: id, Stream: true}, -1, []uint64{1, 2, 3, 4, 5}},
		{LsPiece{ID: 1, Part: 1, Last: true, Path: "/", Sep: "/", Parent: "/", Entries: []LsEntry{entry},
			Partial: true, Err: ListingErrOther, Owners: []string{"root"}, ErrMsg: "m"}, -1,
			[]uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}},
		{entry, -1, []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}},
		{AES256CBCHMACSHA256Material{EncKey: id, MACKey: id}, -1, []uint64{1, 2}},
		{fileDownloadWire{Xfer: id, Path: "p", Size: 1, SHA256: id, X: map[string]any{"k": 1}}, -1, []uint64{1, 2, 3, 4, 5}},
		{fileUploadWire{Xfer: id, Path: "p", Size: 1, SHA256: id, X: map[string]any{"k": 1}}, -1, []uint64{1, 2, 3, 4, 5}},
		{fileStreamWire{Xfer: id, Path: "p", Size: 1, SHA256: id, X: map[string]any{"k": 1}}, -1, []uint64{1, 2, 3, 4, 5}},
		{dirWalkWire{Root: "/", Folders: 1, Entries: 1, Unread: 1, Skipped: 1, Current: "/a", X: map[string]any{"k": 1}}, -1,
			[]uint64{1, 2, 3, 4, 5, 6, 7}},
	} {
		b, err := MarshalCBOR(c.v)
		if err != nil {
			t.Fatal(err)
		}
		if got := keysOfCBOR(t, b); !slices.Equal(got, c.keys) {
			t.Errorf("%T: keys %v, want %v", c.v, got, c.keys)
		}
		if c.t >= 0 && ItemType(b) != c.t {
			t.Errorf("%T: type %d, want %d", c.v, ItemType(b), c.t)
		}
	}
	for name, got := range map[string][]int{
		"err codes":       {ErrItemBadMessage, ErrItemUnknownItem, ErrItemUnknownTask, ErrItemTooLarge, ErrItemSessionClosed, ErrItemSessionReplaced, ErrItemStale},
		"integrity":       {IntegrityLow, IntegrityMedium, IntegrityHigh, IntegritySystem, IntegrityRoot, IntegrityUser},
		"identity scopes": {IdentitySession, IdentityTask},
		"identity ways":   {IdentityImpersonation, IdentityNetwork, IdentityBecome},
		"tunnel results":  {TunnelOpen + 1, TunnelRefused + 1, TunnelHostUnreachable + 1, TunnelNetUnreachable + 1, TunnelTimedOut + 1, TunnelNotAllowed + 1, TunnelFailed + 1, TunnelUnsupported + 1, TunnelNotFound + 1, TunnelDenied + 1, TunnelInUse + 1},
		"tunnel signals":  {TunnelSignalInterrupt, TunnelSignalTerminate, TunnelSignalKill},
		"tunnel kinds":    {TunnelKindUnix, TunnelKindPipe, TunnelKindProcess, TunnelKindAccept, TunnelKindICMP},
		"tunnel closes":   {TunnelCloseDone, TunnelCloseReset, TunnelCloseUnknown, TunnelCloseTaskEnded},
		"entry types":     {EntryDir, EntryFile, EntryLink, EntryOther},
		"listing errors":  {ListingErrDenied, ListingErrNotFound, ListingErrOther},
		"machine sources": {MachineSMBIOSUUID, MachineMacUUID, MachineBSDHostUUID, MachineLinuxMachineID, MachineWinMachineGUID, MachineContainer, MachineDomainSID, MachineHostname, MachineKept, MachineEphemeral, MachineSSHHostKey},
		"command actions": {CommandActionAdd, CommandActionRemove},
	} {
		for i, n := range got {
			if n != i+1 {
				t.Errorf("%s: %v, want 1, 2, 3…", name, got)
				break
			}
		}
	}
	for got, want := range map[string]string{
		ItemName(ItemGetTasks): "get_tasks", ItemName(6): "rehello", ItemName(99): "item 99",
		ErrCodeName(ErrItemSessionClosed): "session_closed", ErrCodeName(0): "code 0",
		ItemName(ItemPoll): "poll", ErrCodeName(ErrItemStale): "stale",
		IntegrityName(IntegritySystem): "system", IntegrityName(0): "", IntegrityName(9): "level 9",
		MachineSourceName(MachineWinMachineGUID): "win-machine-guid", MachineSourceName(42): "source-42",
		MachineSourceName(MachineSSHHostKey): "ssh-host-key", LinkFailName(LinkFailLogin): "login",
		LinkFailName(LinkFailHostKey): "host_key",
		EntryTypeName(EntryLink):      "link", EntryTypeName(9): "other",
		ItemName(ItemCommandUpdate):            "command_update",
		ItemName(ItemCommandCtl):               "command_ctl",
		CommandActionName(CommandActionAdd):    "add",
		CommandActionName(CommandActionRemove): "remove",
		CommandActionName(9):                   "action 9",
	} {
		if got != want {
			t.Errorf("name %q, want %q", got, want)
		}
	}
}

// A listing piece travels numbered, its owners once, and core reads it back
// named, its mode as the host shows it; a dir_listing's data keeps names.
func TestLsPiece(t *testing.T) {
	size := uint64(3)
	p := LsPiece{ID: 2, Part: 0, Last: true, Path: "/etc", Sep: "/", Parent: "/"}
	for _, name := range []string{"hosts", "shadow", "ssh"} {
		e := LsEntry{Name: name, Type: EntryFile, Size: &size, Mode: 0o100644, Owner: p.Owner("root"), Group: p.Owner("root")}
		if name == "ssh" {
			e.Type, e.Mode, e.Group = EntryDir, 0o40755, p.Owner("wheel")
		}
		p.Entries = append(p.Entries, e)
	}
	if !slices.Equal(p.Owners, []string{"root", "wheel"}) {
		t.Fatalf("owners %v", p.Owners)
	}
	b, err := MarshalCBOR(ResultItem{T: ItemResult, Task: bytes.Repeat([]byte{1}, 16), Seq: 0, Ls: []LsPiece{p}})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("dir")) || bytes.Contains(b, []byte("rw")) || bytes.Count(b, []byte("root")) != 1 {
		t.Fatalf("names or rendered modes on the wire: %x", b)
	}
	var back ResultItem
	if err := UnmarshalCBOR(b, &back); err != nil || len(back.Ls) != 1 || back.Validate() != nil {
		t.Fatalf("%+v %v", back, err)
	}
	got := back.Ls[0].Named("linux")
	e := got.Entries[0]
	if got.Validate() != nil || len(got.Entries) != 3 || e.Name != "hosts" || e.Type != DirEntryFile || *e.Size != 3 ||
		e.Mode != "-rw-r--r--" || e.Owner != "root" || e.Group != "root" ||
		got.Entries[2].Type != DirEntryDir || got.Entries[2].Mode != "drwxr-xr-x" || got.Entries[2].Group != "wheel" {
		t.Fatalf("named: %+v", got.Entries)
	}
	data, err := ResultData(DirListing{Path: "/etc", Sep: "/", Entries: got.Entries})
	if err != nil || !bytes.Contains(data, []byte("entries")) || !bytes.Contains(data, []byte("-rw-r--r--")) {
		t.Fatalf("dir_listing data: %x %v", data, err)
	}
	for name, bad := range map[string]LsPiece{
		"no type":       {Path: "/", Sep: "/", Entries: []LsEntry{{Name: "a"}}},
		"owner missing": {Path: "/", Sep: "/", Entries: []LsEntry{{Name: "a", Type: EntryFile, Owner: 1}}},
		"msg alone":     {Path: "/", Sep: "/", Last: true, ErrMsg: "x"},
		"err, entries":  {Path: "/", Sep: "/", Last: true, Err: ListingErrDenied, Entries: []LsEntry{{Name: "a", Type: EntryFile}}},
	} {
		if bad.Validate() == nil {
			t.Errorf("%s: valid", name)
		}
	}
	for code, want := range map[[2]string]string{
		{"1", ""}: "permission denied", {"2", "gone"}: "not found: gone", {"3", "EIO"}: "EIO", {"3", ""}: "could not be read",
	} {
		n := int(code[0][0] - '0')
		if got := (LsPiece{Path: "/", Sep: "/", Last: true, Err: n, ErrMsg: code[1]}).Named("linux").Err; got != want {
			t.Errorf("err %v: %q, want %q", code, got, want)
		}
	}
}

func TestRenderMode(t *testing.T) {
	for _, c := range []struct {
		os   string
		mode uint32
		want string
	}{
		{"linux", 0o100644, "-rw-r--r--"},
		{"linux", 0o40755, "drwxr-xr-x"},
		{"linux", 0o120777, "lrwxrwxrwx"},
		{"linux", 0o104755, "-rwsr-xr-x"},
		{"linux", 0o102644, "-rw-r-Sr--"},
		{"linux", 0o41777, "drwxrwxrwt"},
		{"darwin", 0o20620, "crw--w----"},
		{"linux", 0o10600, "prw-------"},
		{"linux", 0o140755, "srwxr-xr-x"},
		{"linux", 0, ""},
		{"windows", 0x10, "d-----"},
		{"windows", 0x20 | 0x1 | 0x2, "-arh--"},
		{"windows", 0x10 | 0x400 | 0x4, "d---sl"},
	} {
		if got := RenderMode(c.os, c.mode); got != c.want {
			t.Errorf("%s %o: %q, want %q", c.os, c.mode, got, c.want)
		}
	}
}

// The data of the results this package defines travels numbered and comes
// back named; a factory's own shape passes as it is.
func TestResultDataWire(t *testing.T) {
	xfer, sum := bytes.Repeat([]byte{2}, 16), bytes.Repeat([]byte{3}, 32)
	for result, v := range map[string]any{
		ResultFileDownload:     FileDownload{Xfer: xfer, Path: "/etc/hosts", Size: 9, SHA256: sum, X: map[string]any{"k": "v"}},
		ResultMassFileDownload: &MassFileDownload{Root: "/home", Matched: 5, Downloaded: 3, Bytes: 4096, Failed: 1, Skipped: 2, Folders: 4, Entries: 20, Unread: 1, Current: "/home/a.txt", X: map[string]any{"filter": "*.txt"}},
		ResultFileUpload:       &FileUpload{Xfer: xfer, Path: "/tmp/a", Size: 9, SHA256: sum},
		ResultFileStream:       FileStream{Xfer: xfer, Path: "/big", Size: 1 << 40},
		ResultScreenshot:       &Screenshot{Xfer: xfer, Size: 9, SHA256: sum, Width: 3840, Height: 2160, Display: "HDMI-1"},
		ResultDirWalk:          DirWalk{Root: "/", Folders: 3, Entries: 40, Unread: 1, Current: "/usr"},
		ResultVolumes: Volumes{Sep: "/", Volumes: []Volume{{Path: "/boot", Kind: VolumeFixed, Device: "/dev/sda1", Size: &[]uint64{1 << 30}[0],
			X: map[string]any{"uuid": "e4"}}}},
		ResultRegUsers: RegUsers{Users: []RegUser{{SID: "S-1-5-21-1001", User: `CORP\alice`, ProfilePath: `C:\Users\alice`, Loaded: true}}},
		ResultProcessList: &ProcessList{Sep: `\`, Processes: []Process{{PID: 4242, Name: "explorer.exe", Path: `C:\Windows\explorer.exe`,
			Integrity: "medium", State: ProcessSleeping, X: map[string]any{"desktop": "Default"}}}},
		ResultTable: Table{Title: "Accounts", Columns: []TableColumn{{Key: "name", Label: "Name", Type: FieldString},
			{Key: "size", Type: FieldBytes}}, Rows: [][]any{{"ann", uint64(1 << 20)}, {"bob", nil}}},
	} {
		wire, err := WireResultData(v)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(wire, []byte("path")) || bytes.Contains(wire, []byte("root")) || bytes.Contains(wire, []byte("xfer")) ||
			bytes.Contains(wire, []byte("kind")) || bytes.Contains(wire, []byte("width")) {
			t.Errorf("%s: names on the wire: %x", result, wire)
		}
		named, err := NamedResultData(result, wire)
		if err != nil {
			t.Fatalf("%s: %v", result, err)
		}
		switch result {
		case ResultFileDownload:
			if f, err := ReadFileDownload(0, named); err != nil || f.Path != "/etc/hosts" || f.X["k"] != "v" {
				t.Errorf("download: %+v %v", f, err)
			}
		case ResultMassFileDownload:
			if m, err := ReadMassFileDownload(0, named); err != nil || m.Root != "/home" || m.Matched != 5 || m.Downloaded != 3 ||
				m.Bytes != 4096 || m.Failed != 1 || m.Skipped != 2 || m.Folders != 4 || m.Entries != 20 || m.Unread != 1 ||
				m.Current != "/home/a.txt" || m.X["filter"] != "*.txt" {
				t.Errorf("mass file download: %+v %v", m, err)
			}
		case ResultFileUpload:
			if f, err := ReadFileUpload(0, named); err != nil || f.Path != "/tmp/a" {
				t.Errorf("upload: %+v %v", f, err)
			}
		case ResultFileStream:
			if f, err := ReadFileStream(0, named); err != nil || f.Size != 1<<40 {
				t.Errorf("stream: %+v %v", f, err)
			}
		case ResultScreenshot:
			if s, err := ReadScreenshot(0, named); err != nil || s.Width != 3840 || s.Height != 2160 || s.Display != "HDMI-1" || s.Size != 9 {
				t.Errorf("screenshot: %+v %v", s, err)
			}
		case ResultDirWalk:
			if w, err := ReadDirWalk(0, named); err != nil || w.Folders != 3 || w.Current != "/usr" {
				t.Errorf("walk: %+v %v", w, err)
			}
		case ResultVolumes:
			if v, err := ReadVolumes(0, named); err != nil || len(v.Volumes) != 1 || v.Volumes[0].Device != "/dev/sda1" ||
				*v.Volumes[0].Size != 1<<30 || v.Volumes[0].X["uuid"] != "e4" {
				t.Errorf("volumes: %+v %v", v, err)
			}
		case ResultRegUsers:
			if u, err := ReadRegUsers(0, named); err != nil || len(u.Users) != 1 || u.Users[0].SID != "S-1-5-21-1001" || !u.Users[0].Loaded {
				t.Errorf("reg_users: %+v %v", u, err)
			}
		case ResultProcessList:
			if l, err := ReadProcessList(0, named); err != nil || len(l.Processes) != 1 || l.Processes[0].PID != 4242 ||
				l.Processes[0].Integrity != "medium" || l.Processes[0].State != ProcessSleeping || l.Processes[0].X["desktop"] != "Default" {
				t.Errorf("process list: %+v %v", l, err)
			}
		case ResultTable:
			if tb, err := ReadTable(0, named); err != nil || tb.Title != "Accounts" || len(tb.Columns) != 2 || tb.Columns[1].Type != FieldBytes ||
				len(tb.Rows) != 2 || tb.Rows[0][0] != "ann" || tb.Rows[1][1] != nil {
				t.Errorf("table: %+v %v", tb, err)
			}
		}
	}
	own, _ := WireResultData(map[string]any{"pids": []int{1, 2}})
	if back, err := NamedResultData("", own); err != nil || !bytes.Equal(back, own) {
		t.Fatalf("a factory's shape: %x %v", back, err)
	}
	if _, err := NamedResultData(ResultDirWalk, []byte{0x01}); err == nil {
		t.Fatal("a walk's data that is not a map passed")
	}
}

// Args travel by number; a file offer stays the CBOR it came as; WireArgs
// numbers a task's args by its params.
func TestArgsWire(t *testing.T) {
	offer := FileOffer{Xfer: bytes.Repeat([]byte{1}, 16), Name: "a.exe", Size: 1, SHA256: make([]byte, 32)}
	params := []FieldSpec{{Key: "path", Num: 1}, {Key: "file", Num: 2}, {Key: "env", Num: 3}, {Key: "none", Num: 4}, {Key: "unnumbered"}}
	args := WireArgs(params, map[string]any{"file": offer, "path": "/tmp", "env": map[string]any{"A": "1"},
		"none": map[string]any{}, "unnumbered": 1, "unknown": 2})
	if len(args) != 4 {
		t.Fatalf("wire args %v", args)
	}
	b, err := MarshalCBOR(TaskItem{T: ItemTask, Task: offer.Xfer, Cmd: 7, Args: args})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("path")) || bytes.Contains(b, []byte("file")) {
		t.Fatalf("param keys on the wire: %x", b)
	}
	var task TaskItem
	if err := UnmarshalCBOR(b, &task); err != nil {
		t.Fatal(err)
	}
	if _, ok := task.Args[3].(map[string]any); !ok || task.Args[1] != "/tmp" {
		t.Fatalf("args: %#v", task.Args)
	}
	if _, ok := task.Args[4].(map[string]any); !ok {
		t.Fatalf("an empty map: %#v", task.Args[4])
	}
	if s, ok := ArgString(task.Args, 1); !ok || s != "/tmp" {
		t.Fatal("ArgString by number")
	}
	got, err := ArgFile(task.Args, 2)
	if err != nil || got.Name != "a.exe" {
		t.Fatalf("ArgFile: %+v %v", got, err)
	}
	if _, err := MarshalCBOR(task); err != nil {
		t.Fatalf("sent again: %v", err)
	}
}

// A poll says a wait of a day at most; an err echoes a ctx of the transfer
// limit at most; ItemCtx reads the ctx of the items that carry one.
func TestPollErrCtx(t *testing.T) {
	if (PollItem{T: ItemPoll, Within: 1000}).Validate() != nil || (PollItem{T: ItemPoll, Within: MaxPollWithin + 1}).Validate() == nil {
		t.Fatal("poll's within")
	}
	id := bytes.Repeat([]byte{1}, 16)
	if (ErrItem{T: ItemErr, Code: 1, Task: id, Ctx: []byte("x")}).Validate() != nil {
		t.Fatal("a valid err")
	}
	for name, bad := range map[string]ErrItem{
		"short task": {T: ItemErr, Code: 3, Task: id[:3]},
		"long ctx":   {T: ItemErr, Code: 1, Ctx: make([]byte, MaxTransferCtx+1)},
	} {
		if bad.Validate() == nil {
			t.Errorf("%s: valid", name)
		}
	}
	next := uint64(4)
	for _, c := range []struct {
		v    any
		want string
	}{
		{ChunkItem{T: ItemChunk, Xfer: id, Data: []byte("d"), Ctx: []byte("chunk")}, "chunk"},
		{AckItem{T: ItemAck, Xfer: id, Next: &next, Ctx: []byte("ack")}, "ack"},
		{ResultItem{T: ItemResult, Task: id, Ctx: []byte("walk")}, "walk"},
		{AckItem{T: ItemAck, Xfer: id, Next: &next}, ""},
		{GetTasksItem{T: ItemGetTasks}, ""},
	} {
		b, err := MarshalCBOR(c.v)
		if err != nil {
			t.Fatal(err)
		}
		if got := string(ItemCtx(b)); got != c.want {
			t.Errorf("%T: ctx %q, want %q", c.v, got, c.want)
		}
	}
}

// A process_list's numbers, as they travel: sep 1, processes 2, x 3; a
// process's pid 1 to x 15, its integrity by the hello's levels and its state
// by its own (running 1 to zombie 5); a number this version does not know
// reads by its number. A process without a pid does not read, and neither
// does a name a level or a state does not have.
func TestProcessListWire(t *testing.T) {
	wire, err := MarshalCBOR(map[int]any{1: "/", 3: map[string]any{"ns": "host"}, 2: []any{
		map[int]any{1: uint64(812), 2: uint64(1), 3: "sshd", 4: "/usr/sbin/sshd", 5: "sshd: /usr/sbin/sshd -D", 6: "root",
			7: int64(1793347920), 8: uint64(3), 9: uint64(IntegrityRoot), 10: "amd64", 11: uint64(4), 12: uint64(6 << 20),
			13: uint64(1500), 14: uint64(2), 15: map[string]any{"cgroup": "/system.slice/ssh.service"}},
		map[int]any{1: uint64(0), 3: "swapper", 9: uint64(9), 14: uint64(7)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	named, err := NamedResultData(ResultProcessList, wire)
	if err != nil {
		t.Fatal(err)
	}
	l, err := ReadProcessList(0, named)
	if err != nil || l.Sep != "/" || l.X["ns"] != "host" || len(l.Processes) != 2 {
		t.Fatalf("read %+v %v", l, err)
	}
	p := l.Processes[0]
	if p.PID != 812 || *p.PPID != 1 || p.Name != "sshd" || p.Path != "/usr/sbin/sshd" || p.Cmdline != "sshd: /usr/sbin/sshd -D" ||
		p.User != "root" || *p.Started != 1793347920 || *p.Session != 3 || p.Integrity != "root" || p.Arch != "amd64" || *p.Threads != 4 ||
		*p.Memory != 6<<20 || *p.CPUTime != 1500 || p.State != ProcessSleeping || p.X["cgroup"] != "/system.slice/ssh.service" {
		t.Fatalf("process %+v", p)
	}
	if q := l.Processes[1]; q.PID != 0 || q.Integrity != "level 9" || q.State != "state 7" || q.PPID != nil {
		t.Fatalf("numbers this version does not know %+v", q)
	}
	for n, name := range []string{1: "running", 2: "sleeping", 3: "waiting", 4: "stopped", 5: "zombie"} {
		if n > 0 && ProcessStateName(uint64(n)) != name {
			t.Errorf("state %d: %q, want %q", n, ProcessStateName(uint64(n)), name)
		}
	}
	noPID, _ := MarshalCBOR(map[int]any{1: "/", 2: []any{map[int]any{3: "orphan"}}})
	if _, err := NamedResultData(ResultProcessList, noPID); err == nil || !strings.Contains(err.Error(), "no pid") {
		t.Fatalf("a process without a pid: %v", err)
	}
	for _, bad := range []Process{{PID: 1, Name: "a", Integrity: "admin"}, {PID: 1, Name: "a", State: "busy"}} {
		if _, err := WireResultData(ProcessList{Sep: "/", Processes: []Process{bad}}); err == nil {
			t.Errorf("%+v went on the wire", bad)
		}
	}
}

// A table's numbers, as they travel: title 1, columns 2, rows 3, x 4; a
// column's key 1, label 2, type 3 (string 1 to url 8), unit 4, x 5. A type
// this version does not know reads by its number; one a name does not have
// does not go on the wire.
func TestTableWire(t *testing.T) {
	wire, err := MarshalCBOR(map[int]any{1: "Hosts", 4: map[string]any{"q": "select"}, 2: []any{
		map[int]any{1: "host", 2: "Host", 3: uint64(1)}, map[int]any{1: "seen", 3: uint64(7)}, map[int]any{1: "rtt", 3: uint64(3), 4: "ms"},
		map[int]any{1: "later", 3: uint64(9), 5: map[string]any{"k": "v"}},
	}, 3: []any{[]any{"a", int64(1793347920), 1.5, "anything"}, []any{"b"}}})
	if err != nil {
		t.Fatal(err)
	}
	named, err := NamedResultData(ResultTable, wire)
	if err != nil {
		t.Fatal(err)
	}
	tb, err := ReadTable(0, named)
	if err != nil || tb.Title != "Hosts" || tb.X["q"] != "select" || len(tb.Columns) != 4 || len(tb.Rows) != 2 {
		t.Fatalf("read %+v %v", tb, err)
	}
	c := tb.Columns
	if c[0].Key != "host" || c[0].Label != "Host" || c[0].Type != FieldString || c[1].Type != FieldDatetime || c[2].Unit != "ms" ||
		c[2].Type != FieldNumber || c[3].Type != "type 9" || c[3].X["k"] != "v" {
		t.Fatalf("columns %+v", c)
	}
	for n, name := range []FieldType{1: FieldString, 2: FieldInt, 3: FieldNumber, 4: FieldBool, 5: FieldBytes, 6: FieldDuration,
		7: FieldDatetime, 8: FieldURL} {
		if n > 0 && TableColumnTypeName(uint64(n)) != name {
			t.Errorf("type %d: %q, want %q", n, TableColumnTypeName(uint64(n)), name)
		}
	}
	if _, err := WireResultData(Table{Columns: []TableColumn{{Key: "a", Type: FieldSecret}}}); err == nil {
		t.Fatal("a secret column went on the wire")
	}
}
