package protocol

import (
	"bytes"
	"crypto/rand"
	"math"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestChunkItem(t *testing.T) {
	xfer, task := bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 16)
	total := uint64(10)
	ok := []ChunkItem{
		{T: ItemChunk, Xfer: xfer, Off: 0, Data: []byte("hello"), Total: &total, Task: task, Name: "/etc/hosts"},
		{T: ItemChunk, Xfer: xfer, Off: 5, Data: []byte("world"), SHA256: make([]byte, 32)},
		{T: ItemChunk, Xfer: xfer, Off: 0, Data: nil, Total: new(uint64), Task: task, SHA256: make([]byte, 32)}, // empty file
	}
	for i, c := range ok {
		if err := c.Validate(); err != nil {
			t.Errorf("%d: %v", i, err)
		}
	}
	for want, c := range map[string]ChunkItem{
		"xfer is 16 bytes":              {Xfer: []byte{1}},
		"over":                          {Xfer: xfer, Off: 1, Data: make([]byte, MaxChunkData+1)},
		"sha256 is 32 bytes":            {Xfer: xfer, Off: 1, SHA256: []byte{1}},
		"the first says total and task": {Xfer: xfer, Off: 0, Data: []byte("x")},
		"only the first says":           {Xfer: xfer, Off: 3, Total: &total},
		"more data than total":          {Xfer: xfer, Off: 0, Data: make([]byte, 11), Total: &total, Task: task},
	} {
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", want, err)
		}
	}
	// It goes through a message as it is.
	raw, err := MarshalCBOR(ok[0])
	if err != nil {
		t.Fatal(err)
	}
	var back ChunkItem
	if err := UnmarshalCBOR(raw, &back); err != nil || back.Validate() != nil || string(back.Data) != "hello" || *back.Total != 10 {
		t.Fatalf("round trip: %+v %v", back, err)
	}
}

func TestReadFileDownload(t *testing.T) {
	good, _ := ResultData(FileDownload{Xfer: make([]byte, 16), Path: "/etc/hosts", Size: 3, SHA256: make([]byte, 32)})
	if f, err := ReadFileDownload(0, good); err != nil || f.Path != "/etc/hosts" || f.Size != 3 {
		t.Fatalf("%+v %v", f, err)
	}
	bad, _ := ResultData(FileDownload{Xfer: make([]byte, 16), Path: "/x", SHA256: []byte{1}})
	if _, err := ReadFileDownload(0, bad); err == nil {
		t.Error("a short sha256 passed")
	}
	if a, ok := KnownAction(ActionDownloadFile); !ok || a.Result != ResultFileDownload || a.Params["path"] != FieldString ||
		a.Params[ParamMaxRate] != FieldBytes || !KnownResult(ResultFileDownload) {
		t.Errorf("download_file: %+v %v", a, ok)
	}
}

// A screenshot's data names its transfer and the picture's size in pixels;
// it has no path, and a first chunk may name the file alone.
func TestReadScreenshot(t *testing.T) {
	xfer, sum := make([]byte, 16), make([]byte, 32)
	good, _ := ResultData(Screenshot{Xfer: xfer, Size: 812345, SHA256: sum, Width: 1920, Height: 1080})
	if s, err := ReadScreenshot(0, good); err != nil || s.Width != 1920 || s.Height != 1080 || s.Display != "" {
		t.Fatalf("%+v %v", s, err)
	}
	for want, s := range map[string]Screenshot{
		"xfer is 16 bytes":   {Xfer: xfer[:4], SHA256: sum, Width: 1, Height: 1},
		"sha256 is 32 bytes": {Xfer: xfer, SHA256: sum[:4], Width: 1, Height: 1},
		"width and height":   {Xfer: xfer, SHA256: sum, Width: 1920},
	} {
		data, _ := ResultData(s)
		if _, err := ReadScreenshot(0, data); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", want, err)
		}
	}
	if !KnownResult(ResultScreenshot) {
		t.Error("screenshot is not a known result")
	}
	total := uint64(3)
	first := ChunkItem{T: ItemChunk, Xfer: xfer, Data: []byte("png"), Total: &total, Task: make([]byte, 16), Name: "screen.png"}
	if err := first.Validate(); err != nil {
		t.Errorf("a first chunk naming the file alone: %v", err)
	}
}

// A command takes one file param at most; it has no default.
func TestCommandFileParam(t *testing.T) {
	file := FieldSpec{Key: "file", Type: FieldFile, Required: true, Accept: []string{".exe"}}
	if err := validateBuildCommand(BuildCommand{ID: "put", Params: []FieldSpec{file}}, nil); err != nil {
		t.Fatalf("a file param: %v", err)
	}
	two := BuildCommand{ID: "put", Params: []FieldSpec{file, {Key: "other", Type: FieldFile}}}
	if err := validateBuildCommand(two, nil); err == nil || !strings.Contains(err.Error(), "one file or stream param at most") {
		t.Fatalf("two: %v", err)
	}
	// A preprocessed command with wire_params may take multiple operator file
	// params (read by the factory); wire_params still enforces one file at most.
	twoPre := BuildCommand{
		ID: "mass_download", Op: 1, Preprocess: true,
		Params:     []FieldSpec{file, {Key: "progress", Type: FieldFile}},
		WireParams: []FieldSpec{{Key: "paths", Num: 1, Type: FieldStringList}},
	}
	if err := validateBuildCommand(twoPre, nil); err != nil {
		t.Fatalf("twoPre: %v", err)
	}
	if err := validateFieldSpec(file); err == nil {
		t.Fatal("a file field outside build schemas")
	}
}

func TestArgFile(t *testing.T) {
	offer := FileOffer{Xfer: bytes.Repeat([]byte{1}, 16), Name: "tool.exe", Size: 5, SHA256: make([]byte, 32)}
	// As a minion decodes a task: the args from CBOR, the offer a map.
	raw, err := MarshalCBOR(Args{2: offer})
	if err != nil {
		t.Fatal(err)
	}
	var args Args
	if err := cborDec.Unmarshal(raw, &args); err != nil {
		t.Fatal(err)
	}
	if _, raw := args[2].(cbor.RawMessage); !raw {
		t.Fatalf("the offer decoded as %T, not kept raw", args[2])
	}
	got, err := ArgFile(args, 2)
	if err != nil || got.Name != "tool.exe" || got.Size != 5 || !bytes.Equal(got.Xfer, offer.Xfer) {
		t.Fatalf("ArgFile: %+v %v", got, err)
	}
	for name, o := range map[string]FileOffer{
		"short xfer": {Xfer: []byte{1}, Name: "a", SHA256: make([]byte, 32)},
		"a path":     {Xfer: offer.Xfer, Name: "../a", SHA256: offer.SHA256},
		"a \\ path":  {Xfer: offer.Xfer, Name: `c:\a`, SHA256: offer.SHA256},
		"no sha256":  {Xfer: offer.Xfer, Name: "a"},
	} {
		if _, err := ArgFile(map[string]any{"file": o}, "file"); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if _, err := ArgFile(map[string]any{}, "file"); err == nil {
		t.Error("none: taken")
	}
}

func TestReadFileUpload(t *testing.T) {
	data, _ := ResultData(FileUpload{Xfer: make([]byte, 16), Path: "/tmp/a", Size: 3, SHA256: make([]byte, 32)})
	if f, err := ReadFileUpload(0, data); err != nil || f.Path != "/tmp/a" || f.Size != 3 {
		t.Fatalf("%+v %v", f, err)
	}
	bad, _ := ResultData(FileUpload{Xfer: make([]byte, 16), SHA256: make([]byte, 32)})
	if _, err := ReadFileUpload(0, bad); err == nil {
		t.Fatal("no path: taken")
	}
}

func TestStreamItems(t *testing.T) {
	next := uint64(0)
	if err := (AckItem{T: ItemAck, Xfer: make([]byte, 16), Next: &next, Hold: true}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := (AckItem{T: ItemAck, Hold: true}).Validate(); err == nil {
		t.Fatal("hold without xfer: taken")
	}
	// The announcement: the first chunk, no data.
	total := uint64(5 << 30)
	if err := (ChunkItem{T: ItemChunk, Xfer: make([]byte, 16), Total: &total, Task: make([]byte, 16), Name: "/a"}).Validate(); err != nil {
		t.Fatal(err)
	}
	data, _ := ResultData(FileStream{Xfer: make([]byte, 16), Path: "/a", Size: total})
	if f, err := ReadFileStream(0, data); err != nil || f.Size != total || f.SHA256 != nil {
		t.Fatalf("%+v %v", f, err)
	}
	bad, _ := ResultData(FileStream{Xfer: make([]byte, 16), Path: "/a", SHA256: []byte{1}})
	if _, err := ReadFileStream(0, bad); err == nil {
		t.Fatal("a short sha256: taken")
	}
	if a, ok := KnownAction(ActionStreamFile); !ok || a.Result != ResultFileStream || a.Params[ParamMaxRate] != FieldBytes {
		t.Errorf("stream_file: %+v %v", a, ok)
	}
}

// A stream param: a command's only, a file name, no default; the offer
// says neither size nor sha256.
func TestStreamParam(t *testing.T) {
	up := BuildCommand{ID: "stream_upload", Result: ResultFileUpload, Action: ActionUploadStream, Params: []FieldSpec{
		{Key: "stream", Type: FieldStream, Required: true}, {Key: "path", Type: FieldString, Required: true},
		{Key: "overwrite", Type: FieldBool, Default: false}, {Key: ParamMaxRate, Type: FieldBytes, Default: 0}}}
	if err := validateBuildCommand(up, nil); err != nil {
		t.Fatalf("upload_stream: %v", err)
	}
	both := BuildCommand{ID: "x", Params: []FieldSpec{{Key: "a", Type: FieldStream}, {Key: "b", Type: FieldFile}}}
	if err := validateBuildCommand(both, nil); err == nil || !strings.Contains(err.Error(), "one file or stream param") {
		t.Fatalf("a stream and a file: %v", err)
	}
	if err := validateBuildCommand(BuildCommand{ID: "x", Params: []FieldSpec{{Key: "a", Type: FieldStream, Default: "x"}}}, nil); err == nil {
		t.Fatal("a stream with a default: taken")
	}
	if err := validateFieldSpec(FieldSpec{Key: "a", Type: FieldStream}); err == nil {
		t.Fatal("a stream outside a command: taken")
	}
	f := FieldSpec{Key: "stream", Type: FieldStream}
	for v, ok := range map[string]bool{"big.iso": true, "": false, "../a": false, `c:\a`: false} {
		if err := ValidateValue(f, v); (err == nil) != ok {
			t.Errorf("%q: %v", v, err)
		}
	}
	offer := FileOffer{Xfer: make([]byte, 16), Name: "big.iso", Stream: true}
	if err := offer.Validate(); err != nil {
		t.Fatal(err)
	}
	offer.Size = 5
	if err := offer.Validate(); err == nil {
		t.Fatal("a stream offer with a size: taken")
	}
}

// download_file, upload_file, stream_file and upload_stream take max_rate,
// bytes a second, as they take path: every command of them declares it.
func TestMaxRateParam(t *testing.T) {
	download := BuildCommand{ID: "download", Result: ResultFileDownload, Action: ActionDownloadFile, Params: []FieldSpec{
		{Key: "path", Num: 1, Type: FieldString, Required: true}, {Key: ParamMaxRate, Num: 2, Type: FieldBytes, Default: 0}}}
	upload := BuildCommand{ID: "upload", Result: ResultFileUpload, Action: ActionUploadFile, Params: []FieldSpec{
		{Key: "file", Num: 1, Type: FieldFile, Required: true}, {Key: "path", Num: 2, Type: FieldString, Required: true},
		{Key: "overwrite", Num: 3, Type: FieldBool, Default: false}, {Key: ParamMaxRate, Num: 4, Type: FieldBytes, Default: 0}}}
	streamDown := BuildCommand{ID: "stream_download", Result: ResultFileStream, Action: ActionStreamFile, Params: []FieldSpec{
		{Key: "path", Num: 1, Type: FieldString, Required: true}, {Key: ParamMaxRate, Num: 2, Type: FieldBytes, Default: 0}}}
	streamUp := BuildCommand{ID: "stream_upload", Result: ResultFileUpload, Action: ActionUploadStream, Params: []FieldSpec{
		{Key: "stream", Num: 1, Type: FieldStream, Required: true}, {Key: "path", Num: 2, Type: FieldString, Required: true},
		{Key: "overwrite", Num: 3, Type: FieldBool, Default: false}, {Key: ParamMaxRate, Num: 4, Type: FieldBytes, Default: 0}}}
	for _, c := range []BuildCommand{download, upload, streamDown, streamUp} {
		if err := validateBuildCommand(c, nil); err != nil {
			t.Errorf("%s: %v", c.ID, err)
		}
	}
	// An action's param needs no default, as path: left out of a task, the
	// minion has no value, which is no cap.
	bare := download
	bare.Params = []FieldSpec{download.Params[0], {Key: ParamMaxRate, Num: 2, Type: FieldBytes}}
	if err := validateBuildCommand(bare, nil); err != nil {
		t.Errorf("max_rate with no default: %v", err)
	}
	for name, c := range map[string]BuildCommand{
		"a download without it":        {ID: "download", Result: ResultFileDownload, Action: ActionDownloadFile, Params: download.Params[:1]},
		"an upload without it":         {ID: "upload", Result: ResultFileUpload, Action: ActionUploadFile, Params: upload.Params[:3]},
		"a stream_download without it": {ID: "stream_download", Result: ResultFileStream, Action: ActionStreamFile, Params: streamDown.Params[:1]},
		"a stream_upload without it":   {ID: "stream_upload", Result: ResultFileUpload, Action: ActionUploadStream, Params: streamUp.Params[:3]},
		"an int": {ID: "download", Result: ResultFileDownload, Action: ActionDownloadFile,
			Params: []FieldSpec{download.Params[0], {Key: ParamMaxRate, Num: 2, Type: FieldInt, Default: 0}}},
	} {
		err := validateBuildCommand(c, nil)
		if err == nil || !strings.Contains(err.Error(), `takes a bytes param "max_rate"`) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The actions as this version defines them.
	if a, ok := KnownAction(ActionDownloadFile); !ok || a.Result != ResultFileDownload || len(a.Params) != 2 ||
		a.Params["path"] != FieldString || a.Params[ParamMaxRate] != FieldBytes {
		t.Errorf("download_file: %+v %v", a, ok)
	}
	if a, ok := KnownAction(ActionUploadFile); !ok || a.Result != ResultFileUpload || len(a.Params) != 4 || a.Params[ParamMaxRate] != FieldBytes {
		t.Errorf("upload_file: %+v %v", a, ok)
	}
	if a, ok := KnownAction(ActionStreamFile); !ok || a.Result != ResultFileStream || len(a.Params) != 2 ||
		a.Params["path"] != FieldString || a.Params[ParamMaxRate] != FieldBytes {
		t.Errorf("stream_file: %+v %v", a, ok)
	}
	if a, ok := KnownAction(ActionUploadStream); !ok || a.Result != ResultFileUpload || len(a.Params) != 4 || a.Params[ParamMaxRate] != FieldBytes {
		t.Errorf("upload_stream: %+v %v", a, ok)
	}
	// The task's arg: whole bytes a second, 0 or more.
	for _, tc := range []struct {
		v    any
		want string
	}{
		{0, ""}, {65536, ""}, {int64(1) << 40, ""},
		{1.5, "must be an integer within int64 range"}, {-1, "must not be negative"}, {"64k", "must be a number"},
	} {
		if _, problems := TaskArgs(download.Params, map[string]any{"path": "/x", ParamMaxRate: tc.v}); problems[ParamMaxRate] != tc.want {
			t.Errorf("max_rate %v: %v", tc.v, problems)
		}
	}
	// Its default where the operator gives none; on the wire by its num, as
	// any arg: what a minion reads it by.
	if args, problems := TaskArgs(download.Params, map[string]any{"path": "/x"}); problems != nil || args[ParamMaxRate] != int64(0) {
		t.Errorf("left out, its default: %v %v", args, problems)
	}
	args, problems := TaskArgs(download.Params, map[string]any{"path": "/x", ParamMaxRate: 65536})
	if n, ok := ArgInt(WireArgs(download.Params, args), 2); problems != nil || !ok || n != 65536 {
		t.Errorf("max_rate on the wire: %v %v", args, problems)
	}
}

func TestTransferCtx(t *testing.T) {
	xfer := make([]byte, 16)
	total := uint64(3)
	ok := ChunkItem{T: ItemChunk, Xfer: xfer, Data: []byte("abc"), Total: &total, Task: xfer, Ctx: []byte("path")}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	ok.Ctx = make([]byte, MaxTransferCtx+1)
	if ok.Validate() == nil {
		t.Error("a chunk's ctx over the limit")
	}
	next := uint64(0)
	if err := (AckItem{T: ItemAck, Xfer: xfer, Next: &next, Ctx: []byte("p")}).Validate(); err != nil {
		t.Fatal(err)
	}
	if (AckItem{T: ItemAck, Ctx: []byte("p")}).Validate() == nil {
		t.Error("an ack's ctx without xfer")
	}
	if (AckItem{T: ItemAck, Xfer: xfer, Next: &next, Ctx: make([]byte, MaxTransferCtx+1)}).Validate() == nil {
		t.Error("an ack's ctx over the limit")
	}
	// It round-trips at its key: a chunk's 8, an ack's 5.
	b, _ := MarshalCBOR(AckItem{T: ItemAck, Xfer: xfer, Next: &next, Ctx: []byte{9}})
	var back map[uint64]any
	_ = UnmarshalCBOR(b, &back)
	if _, has := back[5]; !has {
		t.Errorf("ack keys %v", back)
	}
}

func TestResumeAndTaskCtx(t *testing.T) {
	task := make([]byte, 16)
	if err := (ResumeItem{T: ItemResume, Task: task, Ctx: []byte("at=/a/b")}).Validate(); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]ResumeItem{
		"no ctx":     {T: ItemResume, Task: task},
		"long ctx":   {T: ItemResume, Task: task, Ctx: make([]byte, MaxTransferCtx+1)},
		"short task": {T: ItemResume, Task: task[:4], Ctx: []byte("x")},
	} {
		if r.Validate() == nil {
			t.Errorf("%s: valid", name)
		}
	}
	ok := true
	if (ResultItem{T: ItemResult, Task: task, Done: true, OK: &ok, Ctx: []byte("x")}).Validate() == nil {
		t.Error("a done part with ctx")
	}
	if err := (ResultItem{T: ItemResult, Task: task, Ctx: []byte("x")}).Validate(); err != nil {
		t.Errorf("a part with ctx: %v", err)
	}
	if (CancelItem{T: ItemCancel, Task: task, Ctx: make([]byte, MaxTransferCtx+1)}).Validate() == nil {
		t.Error("a cancel's long ctx")
	}
	if ItemName(ItemResume) != "resume" {
		t.Error(ItemName(ItemResume))
	}
}

func TestTransferInt64Bounds(t *testing.T) {
	xfer := make([]byte, 16)
	sum := make([]byte, 32)
	over := uint64(math.MaxInt64) + 1
	if (ChunkItem{T: ItemChunk, Xfer: xfer, Off: 0, Total: &over, Task: xfer}).Validate() == nil {
		t.Error("chunk total > MaxInt64 accepted")
	}
	if (ChunkItem{T: ItemChunk, Xfer: xfer, Off: math.MaxInt64, Data: []byte("a")}).Validate() == nil {
		t.Error("chunk off+len > MaxInt64 accepted")
	}
	if (AckItem{T: ItemAck, Xfer: xfer, Next: &over}).Validate() == nil {
		t.Error("ack next > MaxInt64 accepted")
	}
	if (FileOffer{Xfer: xfer, Name: "a", Size: over, SHA256: sum}).Validate() == nil {
		t.Error("file offer size > MaxInt64 accepted")
	}
	rawDown, _ := ResultData(FileDownload{Xfer: xfer, Path: "/a", Size: over, SHA256: sum})
	if _, err := ReadFileDownload(0, rawDown); err == nil {
		t.Error("file_download size > MaxInt64 accepted")
	}
	rawUp, _ := ResultData(FileUpload{Xfer: xfer, Path: "/a", Size: over, SHA256: sum})
	if _, err := ReadFileUpload(0, rawUp); err == nil {
		t.Error("file_upload size > MaxInt64 accepted")
	}
	rawStream, _ := ResultData(FileStream{Xfer: xfer, Path: "/a", Size: over})
	if _, err := ReadFileStream(0, rawStream); err == nil {
		t.Error("file_stream size > MaxInt64 accepted")
	}
	rawShot, _ := ResultData(Screenshot{Xfer: xfer, Size: over, SHA256: sum, Width: 1, Height: 1})
	if _, err := ReadScreenshot(0, rawShot); err == nil {
		t.Error("screenshot size > MaxInt64 accepted")
	}
}

func BenchmarkPackChunk512K(b *testing.B) {
	xfer := make([]byte, 16)
	rnd := make([]byte, MaxChunkData)
	_, _ = rand.Read(rnd)
	incompressible, _ := MarshalCBOR(ChunkItem{T: ItemChunk, Xfer: xfer, Off: MaxChunkData, Data: rnd})
	compressible, _ := MarshalCBOR(ChunkItem{T: ItemChunk, Xfer: xfer, Off: MaxChunkData, Data: bytes.Repeat([]byte("drwxr-xr-x 2 root root\n"), MaxChunkData/23)})

	b.Run("incompressible", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(MaxChunkData)
		for b.Loop() {
			_, _, _ = Pack(incompressible)
		}
	})
	b.Run("compressible", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(MaxChunkData)
		for b.Loop() {
			_, _, _ = Pack(compressible)
		}
	})
}
