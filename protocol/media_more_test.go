package protocol

import (
	"reflect"
	"testing"
)

// A media item carries a track's next frames beside its own: each a few
// bytes rather than an item's, read back one item each at its time, in
// either envelope.
func TestMediaItemMore(t *testing.T) {
	task := NewMessageID()
	m := MediaItem{T: ItemMedia, Task: task, Track: 1, TS: 1000, Key: true, Payload: make([]byte, 80), Dropped: 2,
		More: []MediaFrame{{Delta: 20, Payload: make([]byte, 80)}, {Delta: 20, Key: true, Payload: make([]byte, 80)}}}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	frames := m.Frames()
	if len(frames) != 3 || frames[0].Dropped != 2 || frames[0].More != nil || frames[1].TS != 1020 || frames[1].Dropped != 0 ||
		frames[2].TS != 1040 || !frames[2].Key || frames[1].Key {
		t.Fatalf("frames %+v", frames)
	}
	// A further 20 ms frame of 80 bytes costs 6 besides its payload, an
	// item of its own 35.
	base := MediaItem{T: ItemMedia, Task: task, Track: 1, TS: 3_600_000, Payload: make([]byte, 80)}
	one, _ := MarshalCBOR(base)
	base.More = []MediaFrame{{Delta: 20, Payload: make([]byte, 80)}}
	two, _ := MarshalCBOR(base)
	base.More = append(base.More, MediaFrame{Delta: 20, Payload: make([]byte, 80)})
	three, _ := MarshalCBOR(base)
	if extra := len(three) - len(two) - 80; extra > 6 || len(one)-80 < 30 {
		t.Fatalf("a further frame costs %d bytes besides its payload; an item %d", extra, len(one)-80)
	}
	three, _ = MarshalCBOR(m)
	for _, env := range []MessageEnvelope{CBOREnvelope, JSONEnvelope} {
		w, err := env.WriteItem(three)
		if err != nil {
			t.Fatal(err)
		}
		back, err := env.ReadItem(w)
		if err != nil {
			t.Fatal(err)
		}
		var got MediaItem
		if err := UnmarshalCBOR(back, &got); err != nil || !reflect.DeepEqual(got.Frames(), frames) {
			t.Fatalf("%s: %+v %v", env.Name(), got, err)
		}
	}
	for name, bad := range map[string]MediaItem{
		"beside a part":   {T: ItemMedia, Task: task, Payload: []byte{1}, Size: 9, More: []MediaFrame{{Payload: []byte{1}}}},
		"beside a count":  {T: ItemMedia, Task: task, Dropped: 1, More: []MediaFrame{{Payload: []byte{1}}}},
		"an empty frame":  {T: ItemMedia, Task: task, Payload: []byte{1}, More: []MediaFrame{{}}},
		"too many frames": {T: ItemMedia, Task: task, Payload: []byte{1}, More: make([]MediaFrame, MaxMediaFrames)},
	} {
		if bad.Validate() == nil {
			t.Errorf("%s: taken", name)
		}
	}
}
