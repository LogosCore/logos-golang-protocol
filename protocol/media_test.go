package protocol

import (
	"bytes"
	"strings"
	"testing"
)

// A media stream's numbers, as they travel: tracks 1, title 2, x 3; a
// track's id 1, kind 2 (audio 1, video 2), codec 3 (mjpeg 1, h264 2, vp8 3,
// pcm_s16le 4, opus 5), label 4, width 5, height 6, fps 7, rate 8,
// channels 9, x 10.
func TestMediaStreamWire(t *testing.T) {
	wire, err := MarshalCBOR(map[int]any{2: "Screen, mic", 3: map[string]any{"k": "v"}, 1: []any{
		map[int]any{1: uint64(1), 2: uint64(2), 3: uint64(1), 4: "Screen", 5: uint64(1920), 6: uint64(1080), 7: uint64(5)},
		map[int]any{1: uint64(2), 2: uint64(1), 3: uint64(4), 4: "Microphone", 8: uint64(48000), 9: uint64(1)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	named, err := NamedResultData(ResultMediaStream, wire)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ReadMediaStream(0, named)
	if err != nil || s.Title != "Screen, mic" || s.X["k"] != "v" || len(s.Tracks) != 2 {
		t.Fatalf("read %+v %v", s, err)
	}
	v, a := s.Tracks[0], s.Tracks[1]
	if v.Kind != MediaVideo || v.Codec != CodecMJPEG || v.Width != 1920 || v.FPS != 5 || v.Label != "Screen" ||
		a.Kind != MediaAudio || a.Codec != CodecPCMS16LE || a.Rate != 48000 || a.Channels != 1 || s.Track(2) != &s.Tracks[1] || s.Track(9) != nil {
		t.Fatalf("tracks %+v", s.Tracks)
	}
	again, err := WireResultData(*s)
	if err != nil {
		t.Fatal(err)
	}
	if renamed, err := NamedResultData(ResultMediaStream, again); err != nil || !bytes.Equal(renamed, named) {
		t.Fatalf("round trip: %v", err)
	}
	for n, name := range MediaCodecs {
		if n > 0 && mediaName(MediaCodecs, uint64(n), "codec") != name {
			t.Errorf("codec %d", n)
		}
	}
	// A number this version does not know reads by it, and does not fit.
	odd, _ := MarshalCBOR(map[int]any{1: []any{map[int]any{1: uint64(1), 2: uint64(2), 3: uint64(9)}}})
	named, _ = NamedResultData(ResultMediaStream, odd)
	if _, err := ReadMediaStream(0, named); err == nil || !strings.Contains(err.Error(), `codec "codec 9"`) {
		t.Fatalf("an unknown codec: %v", err)
	}
	if _, err := WireResultData(MediaStream{Tracks: []MediaTrack{{ID: 1, Kind: MediaVideo, Codec: "av1"}}}); err == nil {
		t.Fatal("an unknown codec went on the wire")
	}
}

// The first part's tracks are checked; a later part has none.
func TestReadMediaStream(t *testing.T) {
	read := func(seq uint64, s MediaStream) error {
		t.Helper()
		data, err := ResultData(s)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ReadMediaStream(seq, data)
		return err
	}
	video := MediaTrack{ID: 1, Kind: MediaVideo, Codec: CodecH264, Width: 1280, Height: 720, FPS: 30}
	pcm := MediaTrack{ID: 2, Kind: MediaAudio, Codec: CodecPCMS16LE, Rate: 16000, Channels: 1}
	opus := MediaTrack{ID: 3, Kind: MediaAudio, Codec: CodecOpus}
	if err := read(0, MediaStream{Title: "t", Tracks: []MediaTrack{video, pcm, opus}}); err != nil {
		t.Fatalf("a good first part: %v", err)
	}
	if err := read(5, MediaStream{X: map[string]any{"k": 1}}); err != nil {
		t.Fatalf("a later part: %v", err)
	}
	with := func(f func(*MediaTrack)) []MediaTrack {
		tr := video
		f(&tr)
		return []MediaTrack{tr}
	}
	for name, c := range map[string]struct {
		seq  uint64
		s    MediaStream
		want string
	}{
		"no tracks":          {0, MediaStream{Title: "t"}, "has the tracks"},
		"tracks later":       {1, MediaStream{Tracks: []MediaTrack{video}}, "only the first part"},
		"a title later":      {1, MediaStream{Title: "t"}, "only the first part"},
		"too many":           {0, MediaStream{Tracks: make([]MediaTrack, 9)}, "8 tracks at most"},
		"an id twice":        {0, MediaStream{Tracks: []MediaTrack{video, video}}, "track 1 twice"},
		"a kind of none":     {0, MediaStream{Tracks: with(func(t *MediaTrack) { t.Kind = "text" })}, "not audio or video"},
		"a codec of none":    {0, MediaStream{Tracks: with(func(t *MediaTrack) { t.Codec = "av1" })}, "not one core knows"},
		"a codec of audio":   {0, MediaStream{Tracks: with(func(t *MediaTrack) { t.Codec = CodecOpus })}, "opus is not for video"},
		"too wide":           {0, MediaStream{Tracks: with(func(t *MediaTrack) { t.Width = 9000 })}, "8192 pixels"},
		"a video's rate":     {0, MediaStream{Tracks: with(func(t *MediaTrack) { t.Rate = 8000 })}, "no sample rate"},
		"an audio's size":    {0, MediaStream{Tracks: []MediaTrack{{ID: 1, Kind: MediaAudio, Codec: CodecOpus, Width: 1}}}, "no size"},
		"pcm without a rate": {0, MediaStream{Tracks: []MediaTrack{{ID: 1, Kind: MediaAudio, Codec: CodecPCMS16LE, Channels: 1}}}, "says its rate"},
		"pcm of 3 channels":  {0, MediaStream{Tracks: []MediaTrack{{ID: 1, Kind: MediaAudio, Codec: CodecPCMS16LE, Rate: 8000, Channels: 3}}}, "1 or 2"},
		"opus of 6 channels": {0, MediaStream{Tracks: []MediaTrack{{ID: 1, Kind: MediaAudio, Codec: CodecOpus, Channels: 6}}}, "1 or 2"},
		"a label too long":   {0, MediaStream{Tracks: with(func(t *MediaTrack) { t.Label = strings.Repeat("l", 121) })}, "120 bytes"},
		"a title too long":   {0, MediaStream{Title: strings.Repeat("t", 201), Tracks: []MediaTrack{video}}, "200 bytes"},
	} {
		if err := read(c.seq, c.s); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

func TestMediaItem(t *testing.T) {
	id := bytes.Repeat([]byte{1}, 16)
	if err := (MediaItem{T: ItemMedia, Task: id, Payload: []byte{1}}).Validate(); err != nil {
		t.Fatal(err)
	}
	for name, m := range map[string]MediaItem{
		"a part":        {Task: id, Payload: []byte{1, 2}, Offset: 3, Size: 5, Key: true},
		"a first part":  {Task: id, Payload: []byte{1}, Size: MaxMediaPayload, Dropped: 2},
		"a count alone": {Task: id, Track: 1, TS: 9, Dropped: 3},
	} {
		if err := m.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, m := range map[string]MediaItem{
		"no task":            {Task: id[:4], Payload: []byte{1}},
		"no payload":         {Task: id},
		"a payload big":      {Task: id, Payload: make([]byte, MaxMediaPayload+1)},
		"whole at an offset": {Task: id, Payload: []byte{1}, Offset: 1},
		"a count keyed":      {Task: id, Dropped: 1, Key: true},
		"a count in parts":   {Task: id, Dropped: 1, Size: 2},
		"a part whole":       {Task: id, Payload: []byte{1, 2}, Size: 2},
		"a part past":        {Task: id, Payload: []byte{1, 2}, Offset: 4, Size: 5},
		"a frame big":        {Task: id, Payload: []byte{1}, Size: MaxMediaPayload + 1},
	} {
		if err := m.Validate(); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

// Core's own params for a media stream: none for another result, and a
// factory declaring one is refused.
func TestMediaStreamCoreParams(t *testing.T) {
	ps := ResultCoreParams(ResultMediaStream)
	if len(ps) != 2 || ps[0].Key != ParamStopIdle || ps[0].Default != "1h" || ps[1].Key != ParamCap || ps[0].Num != 0 || ps[1].Num != 0 {
		t.Fatalf("params %+v", ps)
	}
	if ResultCoreParams(ResultTable) != nil {
		t.Fatal("a table has core's params")
	}
	c := BuildCommand{ID: "cam", Result: ResultMediaStream, Params: []FieldSpec{{Key: "cap", Num: 1, Type: FieldInt, Default: 0}}}
	if err := validateResultAction(c); err == nil || !strings.Contains(err.Error(), `param "cap" is core's`) {
		t.Fatalf("a factory's cap: %v", err)
	}
	c.Params[0].Key = "fps"
	if err := validateResultAction(c); err != nil {
		t.Fatalf("a factory's own param: %v", err)
	}
}
