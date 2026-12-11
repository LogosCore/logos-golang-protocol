package protocol

import (
	"bytes"
	"compress/flate"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"

	"github.com/fxamacker/cbor/v2"
)

// Compression (docs: contracts/minion-messages/wire-format/, Compression):
// a sender may send any item packed, deflated inside a packed item, which
// the receiver inflates and takes as the item it holds, in its place in the
// message. One item each, in a compression context of its own: what one
// item says never changes the size of another.

// CompressionDeflate is raw DEFLATE (RFC 1951), the one algorithm: a build
// schema's Compression names it, a build request's Compression says it is
// on.
const CompressionDeflate = "deflate"

// PackDeflate is CompressionDeflate's number, a packed item's alg.
const PackDeflate = 1

// Compressions are the algorithms a build schema may name.
var Compressions = []string{CompressionDeflate}

// IsCompression reports whether name is an algorithm the protocol has.
func IsCompression(name string) bool { return slices.Contains(Compressions, name) }

const (
	// PackMinSize is the smallest item a sender packs: a smaller one
	// gains little, and may grow.
	PackMinSize = 256
	// PackMinSaving: a sender packs an item only when its deflated form
	// is at least an eighth smaller (a compressed file, TLS in a tunnel,
	// shrinks less, and goes as it is).
	PackMinSaving = 8
)

// PackedItem is an item deflated (ItemPacked, both ways).
type PackedItem struct {
	T   int    `cbor:"0,keyasint"`
	Alg uint64 `cbor:"1,keyasint"`
	// Data is the item, as the message's envelope writes it, deflated.
	Data []byte `cbor:"2,keyasint"`
}

var (
	// ErrPackedTooLarge: a packed item that inflates past the room its
	// message has left: an err too_large.
	ErrPackedTooLarge = errors.New("the packed item inflates past the room its message has left")
	// ErrPackedBad: a packed item that does not read, does not inflate,
	// or holds no single item (or another packed one): an err bad_message.
	ErrPackedBad = errors.New("the packed item does not hold an item")
)

// Pack is item packed when that pays: PackMinSize bytes or more, and its
// deflated form at least an eighth smaller. Otherwise, and for an item that
// is packed already, it is item itself, and packed is false. The item is
// written in CBOR: PackIn for another envelope.
func Pack(item cbor.RawMessage) (out cbor.RawMessage, packed bool, err error) {
	return PackIn(CBOREnvelope, item)
}

// PackIn is Pack for a message env writes: the packed item holds the item
// as env writes it, deflated, and both sizes are env's (a packed item's
// data is base64 in JSON). The packed item is the protocol's form, CBOR,
// as the item is.
func PackIn(env MessageEnvelope, item cbor.RawMessage) (out cbor.RawMessage, packed bool, err error) {
	if ItemType(item) == ItemPacked {
		return item, false, nil
	}
	written, err := env.WriteItem(item)
	if err != nil {
		return nil, false, err
	}
	if len(written) < PackMinSize {
		return item, false, nil
	}
	// Packing pays when the packed item, as env writes it, is at most
	// most bytes. It is larger than the deflated data (its head; base64 in
	// JSON), so deflating stops once the data alone is past that: an item
	// that does not shrink is not deflated to its end.
	most := len(written) - len(written)/PackMinSaving
	budget := most
	if env.Name() == EnvelopeJSON {
		budget = most * 3 / 4
	}
	outBuf := getBudgetWriter(min(len(written)/2+64, budget), budget)
	defer putBudgetWriter(outBuf)
	ok, err := deflateInto(outBuf, written)
	if err != nil || !ok {
		return item, false, err
	}
	p, err := MarshalCBOR(PackedItem{T: ItemPacked, Alg: PackDeflate, Data: outBuf.buf})
	if err != nil {
		return nil, false, err
	}
	pw, err := env.WriteItem(p)
	if err != nil {
		return nil, false, err
	}
	if len(pw) > most {
		return item, false, nil
	}
	return p, true, nil
}

// Deflate writers and readers are pooled: a writer holds about a MiB of
// tables, which a new one would allocate for every item. A reset writer
// writes what a new one at the same level writes.
var (
	flateWriters = sync.Pool{New: func() any {
		w, err := flate.NewWriter(io.Discard, flate.DefaultCompression)
		if err != nil {
			panic(err)
		}
		return w
	}}
	flateReaders sync.Pool
	budgetBufs   sync.Pool
)

func getBudgetWriter(hint, most int) *budgetWriter {
	if pooled, ok := budgetBufs.Get().(*budgetWriter); ok {
		pooled.buf = pooled.buf[:0]
		pooled.most = most
		return pooled
	}
	return &budgetWriter{buf: make([]byte, 0, hint), most: most}
}

func putBudgetWriter(b *budgetWriter) {
	if cap(b.buf) <= MaxMinionMessageSize {
		b.buf = b.buf[:0]
		budgetBufs.Put(b)
	}
}

// errNoGain stops a deflate that went past what would pay.
var errNoGain = errors.New("deflated past the budget")

// budgetWriter is a buffer that refuses to grow past most bytes.
type budgetWriter struct {
	buf  []byte
	most int
}

func (b *budgetWriter) Write(p []byte) (int, error) {
	if len(b.buf)+len(p) > b.most {
		return 0, errNoGain
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

// deflateInto writes b deflated (raw DEFLATE, flate.DefaultCompression) into
// out, returning false once the deflated bytes pass out.most.
func deflateInto(out *budgetWriter, b []byte) (bool, error) {
	w := flateWriters.Get().(*flate.Writer)
	defer flateWriters.Put(w)
	w.Reset(out)
	_, err := w.Write(b)
	if err == nil {
		err = w.Close()
	}
	// Let go of out before the writer goes back to the pool.
	w.Reset(io.Discard)
	switch {
	case errors.Is(err, errNoGain):
		return false, nil
	case err != nil:
		return false, err
	}
	return true, nil
}

// inflate is data inflated, room bytes at most: more is ErrPackedTooLarge.
func inflate(data []byte, room int) ([]byte, error) {
	src := bytes.NewReader(data)
	var r io.ReadCloser
	if pooled, ok := flateReaders.Get().(io.ReadCloser); ok {
		if err := pooled.(flate.Resetter).Reset(src, nil); err == nil {
			r = pooled
		}
	}
	if r == nil {
		r = flate.NewReader(src)
	}
	defer func() {
		_ = r.(flate.Resetter).Reset(bytes.NewReader(nil), nil)
		flateReaders.Put(r)
	}()
	written, err := io.ReadAll(io.LimitReader(r, int64(max(room, 0))+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("%w: %v", ErrPackedBad, err)
	case len(written) > room:
		return nil, ErrPackedTooLarge
	}
	return written, nil
}

// Unpack is the item a packed item holds, inflated into room bytes at most
// (the room its message has left: UnpackRoom). ErrPackedTooLarge past it;
// ErrPackedBad for one that does not read or inflate, or holds no single
// item of the protocol, or another packed one. The message is CBOR:
// UnpackIn for another envelope.
func Unpack(raw cbor.RawMessage, room int) (cbor.RawMessage, error) {
	return UnpackIn(CBOREnvelope, raw, room)
}

// UnpackIn is Unpack for a message env wrote: the item inflates to env's
// form, within room bytes of it, and is read back as CBOR.
func UnpackIn(env MessageEnvelope, raw cbor.RawMessage, room int) (cbor.RawMessage, error) {
	var p PackedItem
	if err := UnmarshalCBOR(raw, &p); err != nil || p.T != ItemPacked {
		return nil, ErrPackedBad
	}
	if p.Alg != PackDeflate {
		return nil, fmt.Errorf("%w: alg %d", ErrPackedBad, p.Alg)
	}
	written, err := inflate(p.Data, room)
	if err != nil {
		return nil, err
	}
	inner, err := env.ReadItem(written)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPackedBad, err)
	}
	switch t := ItemType(inner); t {
	case 0, ItemPacked:
		// No item (ItemType reads it with the formats' rules), or another
		// packed one.
		return nil, ErrPackedBad
	}
	return inner, nil
}

// UnpackRoom is the room item i of items may inflate into: the message's
// limit less the items before it.
func UnpackRoom(items []cbor.RawMessage, i int) int {
	return UnpackRoomIn(CBOREnvelope, items, i)
}

// UnpackRoomIn is UnpackRoom with the items before i counted as env writes
// them.
func UnpackRoomIn(env MessageEnvelope, items []cbor.RawMessage, i int) int {
	room := MaxMinionMessageSize
	for _, it := range items[:min(i, len(items))] {
		room -= writtenSize(env, it)
	}
	return room
}

// writtenSize is how large env writes item: its CBOR size when it does
// not write it.
func writtenSize(env MessageEnvelope, item cbor.RawMessage) int {
	if w, err := env.WriteItem(item); err == nil {
		return len(w)
	}
	return len(item)
}

// UnpackItems takes the packed items of a message in their places, in
// order, each in the room the items before it leave. One that does not
// unpack stays as it is: its receiver answers it (UnpackRoom and Unpack
// again say why), so a message's items keep their indexes.
func UnpackItems(items []cbor.RawMessage) {
	UnpackItemsIn(CBOREnvelope, items)
}

// UnpackItemsIn is UnpackItems for a message env wrote (UnpackRoomIn and
// UnpackIn say why one stays packed).
func UnpackItemsIn(env MessageEnvelope, items []cbor.RawMessage) {
	UnpackItemsRoomsIn(env, items)
}

// UnpackItemsRoomsIn is UnpackItemsIn, and the room each item had: what
// UnpackRoomIn says of it, counted once for the whole message. A receiver
// answering the packed items that stayed (UnpackIn again with their room)
// so does not count the items before each again: under JSON each count is
// the item written as JSON. Nil when no item is packed.
func UnpackItemsRoomsIn(env MessageEnvelope, items []cbor.RawMessage) []int {
	if !slices.ContainsFunc(items, func(it cbor.RawMessage) bool { return ItemType(it) == ItemPacked }) {
		return nil
	}
	rooms := make([]int, len(items))
	room := MaxMinionMessageSize
	for i, raw := range items {
		rooms[i] = room
		if ItemType(raw) == ItemPacked {
			if inner, err := UnpackIn(env, raw, room); err == nil {
				items[i] = inner
			}
		}
		room -= writtenSize(env, items[i])
	}
	return rooms
}
