package protocol

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// packReference is PackIn as it was before its writers were pooled and its
// deflate cut short: a new writer per item, deflated to the end.
func packReference(t *testing.T, env MessageEnvelope, item cbor.RawMessage) (cbor.RawMessage, bool) {
	t.Helper()
	written, err := env.WriteItem(item)
	if err != nil {
		t.Fatal(err)
	}
	if len(written) < PackMinSize {
		return item, false
	}
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	_, _ = w.Write(written)
	_ = w.Close()
	p := mustCBOR(t, PackedItem{T: ItemPacked, Alg: PackDeflate, Data: buf.Bytes()})
	pw, err := env.WriteItem(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(pw) > len(written)-len(written)/PackMinSaving {
		return item, false
	}
	return p, true
}

// A pooled writer, cut short past what pays, packs what a new one did, byte
// for byte, and decides the same, in either envelope; concurrently too.
func TestPackPooledSameBytes(t *testing.T) {
	random := make([]byte, 64<<10)
	_, _ = rand.Read(random)
	half := append(bytes.Repeat([]byte("abcdefgh"), 4<<10), random[:32<<10]...)
	ok := true
	var items []cbor.RawMessage
	for _, out := range [][]byte{
		[]byte(strings.Repeat("drwxr-xr-x 2 root root 4096 Nov  9 12:00 somedir\n", 400)),
		random, random[:300], half, bytes.Repeat([]byte{0}, 300),
		// About where packing stops paying, either side of the eighth.
		append(bytes.Repeat([]byte{'a'}, 200), random[:1500]...),
		append(bytes.Repeat([]byte{'a'}, 400), random[:1500]...),
	} {
		items = append(items, mustCBOR(t, ResultItem{T: ItemResult, Task: NewMessageID(), Done: true, OK: &ok, Out: out}))
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for _, env := range []MessageEnvelope{CBOREnvelope, JSONEnvelope} {
				for i, item := range items {
					want, wantPacked := packReference(t, env, item)
					got, packed, err := PackIn(env, item)
					if err != nil || packed != wantPacked || !bytes.Equal(got, want) {
						t.Errorf("%s item %d: packed %v (want %v), same bytes %v, %v", env.Name(), i, packed, wantPacked,
							bytes.Equal(got, want), err)
						continue
					}
					if packed {
						back, err := UnpackIn(env, got, MaxMinionMessageSize)
						if err != nil || !bytes.Equal(back, item) {
							t.Errorf("%s item %d: unpacked %v", env.Name(), i, err)
						}
					}
				}
			}
		})
	}
	wg.Wait()
}

// Packing and unpacking an item allocate about the item, not a deflate
// writer's tables (about a MiB) each time.
func TestPackAllocations(t *testing.T) {
	ok := true
	item := mustCBOR(t, ResultItem{T: ItemResult, Task: NewMessageID(), Done: true, OK: &ok,
		Out: []byte(strings.Repeat("drwxr-xr-x 2 root root 4096 Nov  9 12:00 somedir\n", 80))})
	packed, did, err := Pack(item)
	if err != nil || !did {
		t.Fatal("not packed", err)
	}
	pack := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _, _ = Pack(item)
		}
	})
	unpack := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _ = Unpack(packed, MaxMinionMessageSize)
		}
	})
	// A new writer costs about a MiB; a pooled one next to nothing. Under
	// the race detector the pool drops a quarter of what it is given, so
	// a pack averages about a quarter MiB there: the bound sits between.
	if n := pack.AllocedBytesPerOp(); n > 512<<10 {
		t.Errorf("Pack of a %d-byte item allocates %d bytes", len(item), n)
	}
	if n := unpack.AllocedBytesPerOp(); n > 64<<10 {
		t.Errorf("Unpack of a %d-byte item allocates %d bytes", len(item), n)
	}
}

// ItemCtx reads the ctx alone: a chunk's data is not copied.
func TestItemCtxReadsCtxAlone(t *testing.T) {
	chunk := mustCBOR(t, ChunkItem{T: ItemChunk, Xfer: NewMessageID(), Data: make([]byte, 256<<10), Ctx: []byte("page")})
	if got := string(ItemCtx(chunk)); got != "page" {
		t.Fatalf("ctx %q", got)
	}
	r := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_ = ItemCtx(chunk)
		}
	})
	if n := r.AllocedBytesPerOp(); n > 1<<10 {
		t.Fatalf("ItemCtx of a 256 KiB chunk allocates %d bytes", n)
	}
}

// Below a map with text keys (an x), an object whose names are all decimal
// stays a map with text keys: the hello reads back as its CBOR does.
func TestJSONEnvelopeDecimalNamesBelowText(t *testing.T) {
	h := HelloItem{T: ItemHello, PID: 1, OS: "linux", Arch: "amd64",
		X: map[string]any{"ports": map[string]any{"80": "http", "443": []any{map[string]any{"1": "a"}}}}}
	item := mustCBOR(t, h)
	js, err := JSONEnvelope.WriteItem(item)
	if err != nil {
		t.Fatal(err)
	}
	back, err := JSONEnvelope.ReadItem(js)
	if err != nil {
		t.Fatal(err)
	}
	var got HelloItem
	if err := UnmarshalCBOR(back, &got); err != nil {
		t.Fatalf("%s: %v", js, err)
	}
	ports, _ := got.X["ports"].(map[string]any)
	if ports["80"] != "http" {
		t.Fatalf("x %#v", got.X)
	}

	// In a result's data, below an object with text keys, the same.
	data := mustCBOR(t, map[string]any{"x": map[string]any{"1": "a", "2": "b"}})
	r := mustCBOR(t, ResultItem{T: ItemResult, Task: NewMessageID(), Done: true, Data: data})
	js, _ = JSONEnvelope.WriteItem(r)
	back, err = JSONEnvelope.ReadItem(js)
	// Compared as values: a map's keys go in no set order (cbor.SortNone),
	// and the JSON's read back in its own.
	var want, have ResultItem
	var wantData, haveData any
	if err != nil || UnmarshalCBOR(r, &want) != nil || UnmarshalCBOR(back, &have) != nil ||
		UnmarshalCBOR(want.Data, &wantData) != nil || UnmarshalCBOR(have.Data, &haveData) != nil ||
		!reflect.DeepEqual(haveData, wantData) {
		t.Fatalf("result data %s read back %v", js, err)
	}
	want.Data, have.Data = nil, nil
	if !reflect.DeepEqual(have, want) {
		t.Fatalf("result %+v read back %+v", have, want)
	}
	// Where the protocol numbers (a result's data at its top), decimal
	// names are numbered keys still.
	b, err := JSONEnvelope.ReadItem([]byte(`{"0":8,"1":"AAECAwQFBgcICQoLDA0ODw==","2":0,"7":{"1":"/","2":[{"1":"a"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	var res ResultItem
	var m map[uint64]any
	if err := UnmarshalCBOR(b, &res); err != nil || jsonTreeDec.Unmarshal(res.Data, &m) != nil || m[1] != "/" {
		t.Fatalf("numbered data %#v, %v", m, err)
	}
}

// The reader takes false, true and null, and no other simple value.
func TestCBORSimpleValues(t *testing.T) {
	for b, want := range map[byte]bool{0xf4: true, 0xf5: true, 0xf6: true, 0xf7: false, 0xe0: false, 0xf3: false} {
		var v map[uint64]any
		err := UnmarshalCBOR([]byte{0xa1, 0x01, b}, &v)
		if (err == nil) != want {
			t.Errorf("simple value %#x: %v", b, err)
		}
		if _, err := JSONEnvelope.WriteItem([]byte{0xa2, 0x00, 0x18, 0x63, 0x01, b}); (err == nil) != want {
			t.Errorf("simple value %#x as JSON: %v", b, err)
		}
	}
	for _, two := range [][]byte{{0xf8, 0x20}, {0xf8, 0xff}, {0xf8, 0x18}} {
		var v map[uint64]any
		if err := UnmarshalCBOR(append([]byte{0xa1, 0x01}, two...), &v); err == nil {
			t.Errorf("simple value %x read", two)
		}
	}
	// A longer form than the shortest is read: writers keep to the
	// shortest, readers do not refuse more (a float64 for 1.5).
	var v map[uint64]any
	if err := UnmarshalCBOR([]byte{0xa2, 0x00, 0x18, 0x05, 0x01, 0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0}, &v); err != nil || v[0] != uint64(5) ||
		v[1] != 1.5 {
		t.Fatalf("longer forms: %#v, %v", v, err)
	}
}

// UnpackItemsRoomsIn says each item's room as UnpackRoomIn does, counted
// once: the room of every packed item that stays, under JSON too.
func TestUnpackItemsRooms(t *testing.T) {
	ok := true
	big := mustCBOR(t, ResultItem{T: ItemResult, Task: NewMessageID(), Done: true, OK: &ok, Out: make([]byte, 100<<10)})
	good, did, err := PackIn(JSONEnvelope, mustCBOR(t, ResultItem{T: ItemResult, Task: NewMessageID(), Done: true, OK: &ok,
		Out: bytes.Repeat([]byte("ab"), 2000)}))
	if err != nil || !did {
		t.Fatal("not packed", err)
	}
	bad := mustCBOR(t, PackedItem{T: ItemPacked, Alg: PackDeflate, Data: []byte{0xff, 0xff}})
	items := []cbor.RawMessage{big, bad, good, bad}
	for _, env := range []MessageEnvelope{CBOREnvelope, JSONEnvelope} {
		cp := append([]cbor.RawMessage{}, items...)
		if env == CBOREnvelope {
			cp[2] = mustCBOR(t, ResultItem{T: ItemResult, Task: NewMessageID(), Done: true})
		}
		rooms := UnpackItemsRoomsIn(env, cp)
		if len(rooms) != len(cp) {
			t.Fatalf("%s: rooms %v", env.Name(), rooms)
		}
		for i := range cp {
			if want := UnpackRoomIn(env, cp, i); rooms[i] != want {
				t.Errorf("%s item %d: room %d, UnpackRoomIn %d", env.Name(), i, rooms[i], want)
			}
		}
		if ItemType(cp[1]) != ItemPacked || ItemType(cp[3]) != ItemPacked {
			t.Errorf("%s: bad packed items unpacked", env.Name())
		}
		if _, err := UnpackIn(env, cp[3], rooms[3]); !errors.Is(err, ErrPackedBad) {
			t.Errorf("%s: %v", env.Name(), err)
		}
	}
	if UnpackItemsRoomsIn(JSONEnvelope, []cbor.RawMessage{big}) != nil {
		t.Error("rooms for a message with nothing packed")
	}
}
