package protocol

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
)

// MediaStream is a media stream part's data (docs:
// contracts/task-results-and-actions.md, media_stream): live audio and
// video from the minion's host, its tracks on the first part (seq 0). The
// frames travel as media items (MediaItem, docs: contracts/minion-messages/
// media.md), never as data.
type MediaStream struct {
	// Tracks are the stream's tracks: first part only, required there.
	Tracks []MediaTrack `cbor:"tracks,omitempty" json:"tracks,omitempty"`
	// Title says what the stream is: first part only.
	Title string         `cbor:"title,omitempty" json:"title,omitempty"`
	X     map[string]any `cbor:"x,omitempty" json:"x,omitempty"`
}

// MediaTrack is one track of a stream: its frames' kind and codec, and
// what its first frames are (a video's size and rate, an audio's sample
// rate and channels).
type MediaTrack struct {
	// ID is its number in the task: a media item's track.
	ID    uint64 `cbor:"id" json:"id"`
	Kind  string `cbor:"kind" json:"kind"`
	Codec string `cbor:"codec" json:"codec"`
	// Label names it: "Webcam", "Microphone".
	Label string `cbor:"label,omitempty" json:"label,omitempty"`
	// A video's: its size in pixels as it starts, and its frames a second.
	Width  uint64 `cbor:"width,omitempty" json:"width,omitempty"`
	Height uint64 `cbor:"height,omitempty" json:"height,omitempty"`
	FPS    uint64 `cbor:"fps,omitempty" json:"fps,omitempty"`
	// An audio's: its samples a second (Hz), and channels (1 or 2).
	Rate     uint64         `cbor:"rate,omitempty" json:"rate,omitempty"`
	Channels uint64         `cbor:"channels,omitempty" json:"channels,omitempty"`
	X        map[string]any `cbor:"x,omitempty" json:"x,omitempty"`
}

// Track kinds.
const (
	MediaAudio = "audio"
	MediaVideo = "video"
)

// Codecs: a video's frames JPEG pictures (MJPEG), H.264 access units in
// Annex B form, or VP8 frames; an audio's 16-bit little-endian samples,
// interleaved, or Opus packets.
const (
	CodecMJPEG    = "mjpeg"
	CodecH264     = "h264"
	CodecVP8      = "vp8"
	CodecPCMS16LE = "pcm_s16le"
	CodecOpus     = "opus"
)

// MediaKinds and MediaCodecs are the kinds and codecs by their numbers on
// the wire, from 1.
var (
	MediaKinds  = []string{1: MediaAudio, 2: MediaVideo}
	MediaCodecs = []string{1: CodecMJPEG, 2: CodecH264, 3: CodecVP8, 4: CodecPCMS16LE, 5: CodecOpus}
)

// CodecKind is the kind of track a codec is for: "" for one this version
// does not know.
func CodecKind(codec string) string {
	switch codec {
	case CodecMJPEG, CodecH264, CodecVP8:
		return MediaVideo
	case CodecPCMS16LE, CodecOpus:
		return MediaAudio
	}
	return ""
}

// Media limits.
const (
	MaxMediaTracks = 8
	// MaxMediaSide bounds a video's width and height.
	MaxMediaSide = 8192
	// MaxMediaPayload bounds a frame, whole or in parts.
	MaxMediaPayload = 4 << 20
)

// mediaName is a kind's or a codec's name by its number: "kind 9" (what)
// for one this version does not know, which no check takes.
func mediaName(names []string, n uint64, what string) string {
	if n > 0 && n < uint64(len(names)) {
		return names[n]
	}
	return what + " " + strconv.FormatUint(n, 10)
}

// mediaNumber is a kind's or a codec's number by its name: false for one
// this version does not have.
func mediaNumber(names []string, name string) (uint64, bool) {
	i := slices.Index(names, name)
	return uint64(max(i, 0)), i > 0
}

// ReadMediaStream decodes a media stream part's data, as core keeps it
// (named), and checks it: the first part (seq 0) has 1 to MaxMediaTracks
// tracks, their ids unique, each kind and codec known and of one another
// (a codec of the other kind does not fit), a video's size within
// MaxMediaSide, a pcm_s16le track's rate (8000 to 192000) and channels (1
// or 2) said, an opus track's channels 1 or 2; a label of MaxTableLabel
// bytes at most, a title of MaxTableTitle. A later part has no tracks and
// no title. Keys it does not know are ignored.
func ReadMediaStream(seq uint64, data []byte) (*MediaStream, error) {
	var s MediaStream
	if err := cborDec.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("media_stream: %w", err)
	}
	if seq > 0 {
		if len(s.Tracks) > 0 || s.Title != "" {
			return nil, errors.New("media_stream: only the first part has tracks and a title")
		}
		return &s, nil
	}
	if err := checkMediaTracks(s.Tracks); err != nil {
		return nil, fmt.Errorf("media_stream: %w", err)
	}
	if len(s.Title) > MaxTableTitle {
		return nil, fmt.Errorf("media_stream: a title of %d bytes at most", MaxTableTitle)
	}
	return &s, nil
}

func checkMediaTracks(tracks []MediaTrack) error {
	switch {
	case len(tracks) == 0:
		return errors.New("the first part has the tracks")
	case len(tracks) > MaxMediaTracks:
		return fmt.Errorf("%d tracks at most", MaxMediaTracks)
	}
	seen := map[uint64]bool{}
	for _, t := range tracks {
		name := "track " + strconv.FormatUint(t.ID, 10)
		switch {
		case seen[t.ID]:
			return fmt.Errorf("%s twice", name)
		case t.Kind != MediaAudio && t.Kind != MediaVideo:
			return fmt.Errorf("%s: kind %q is not audio or video", name, t.Kind)
		case CodecKind(t.Codec) == "":
			return fmt.Errorf("%s: codec %q is not one core knows (%s)", name, t.Codec, "mjpeg, h264, vp8, pcm_s16le, opus")
		case CodecKind(t.Codec) != t.Kind:
			return fmt.Errorf("%s: codec %s is not for %s", name, t.Codec, t.Kind)
		case len(t.Label) > MaxTableLabel:
			return fmt.Errorf("%s: a label of %d bytes at most", name, MaxTableLabel)
		case t.Width > MaxMediaSide || t.Height > MaxMediaSide:
			return fmt.Errorf("%s: a size of %d pixels a side at most", name, MaxMediaSide)
		case t.Kind == MediaAudio && (t.Width > 0 || t.Height > 0 || t.FPS > 0):
			return fmt.Errorf("%s: an audio track has no size or frame rate", name)
		case t.Kind == MediaVideo && (t.Rate > 0 || t.Channels > 0):
			return fmt.Errorf("%s: a video track has no sample rate or channels", name)
		case t.Codec == CodecPCMS16LE && (t.Rate < 8000 || t.Rate > 192000):
			return fmt.Errorf("%s: pcm_s16le says its rate, 8000 to 192000 Hz", name)
		case t.Codec == CodecPCMS16LE && (t.Channels < 1 || t.Channels > 2):
			return fmt.Errorf("%s: pcm_s16le says its channels, 1 or 2", name)
		case t.Codec == CodecOpus && t.Channels > 2:
			return fmt.Errorf("%s: opus has 1 or 2 channels", name)
		}
		seen[t.ID] = true
	}
	return nil
}

// Track is the stream's track of id: nil when it has none.
func (s *MediaStream) Track(id uint64) *MediaTrack {
	if s == nil {
		return nil
	}
	for i := range s.Tracks {
		if s.Tracks[i].ID == id {
			return &s.Tracks[i]
		}
	}
	return nil
}

// MediaItem is a frame of a media stream's track (minion → core,
// ItemMedia), a part of one (Size set: a frame past the message's room
// goes in parts), or a count of dropped frames alone (no payload): sent
// once, never acked or sent again.
type MediaItem struct {
	T    int    `cbor:"0,keyasint"`
	Task []byte `cbor:"1,keyasint"`
	// Track is its track's id in the task's tracks.
	Track uint64 `cbor:"2,keyasint"`
	// TS is its time, milliseconds from the stream's start: every track on
	// one clock.
	TS uint64 `cbor:"3,keyasint"`
	// Key: it decodes without the frames before it.
	Key bool `cbor:"4,keyasint,omitempty"`
	// Payload is the frame, or a part's run of its bytes, in its track's
	// codec; empty for a count alone.
	Payload []byte `cbor:"5,keyasint"`
	// Dropped counts the track's frames the minion dropped before this one.
	Dropped uint64 `cbor:"6,keyasint,omitempty"`
	// Offset is where a part's payload goes in its frame.
	Offset uint64 `cbor:"7,keyasint,omitempty"`
	// Size is a frame in parts' whole size, on each of its parts; 0 for a
	// frame whole in this item.
	Size uint64 `cbor:"8,keyasint,omitempty"`
	// More are the track's next frames, whole, after the item's own (a
	// frame whole): several in one item, a frame's overhead a few bytes
	// rather than an item's (an audio track's small frames).
	More []MediaFrame `cbor:"9,keyasint,omitempty"`
}

// MediaFrame is one of a media item's further frames (MediaItem.More).
type MediaFrame struct {
	// Delta is its time, in milliseconds after the frame before it.
	Delta uint64 `cbor:"1,keyasint,omitempty"`
	// Key: it decodes without the frames before it.
	Key bool `cbor:"2,keyasint,omitempty"`
	// Payload is the frame, whole.
	Payload []byte `cbor:"3,keyasint"`
}

// MaxMediaFrames bounds a media item's frames, its own and More's.
const MaxMediaFrames = 256

// Whole: the item is a frame whole, not a part or a count alone.
func (m MediaItem) Whole() bool { return m.Size == 0 && len(m.Payload) > 0 }

// Frames are the item's frames, one item each: its own (with its dropped
// count), then More's, each at its time (the one before's plus its
// delta). A part or a count alone is itself.
func (m MediaItem) Frames() []MediaItem {
	if len(m.More) == 0 {
		return []MediaItem{m}
	}
	first := m
	first.More = nil
	out := make([]MediaItem, 0, 1+len(m.More))
	out = append(out, first)
	ts := m.TS
	for _, f := range m.More {
		ts += f.Delta
		out = append(out, MediaItem{T: m.T, Task: m.Task, Track: m.Track, TS: ts, Key: f.Key, Payload: f.Payload})
	}
	return out
}

// Validate checks the task and the payload: a frame whole (1 byte to
// MaxMediaPayload, no offset), a part (1 byte at least, within its size,
// which is MaxMediaPayload at most and more than the part), or a count
// alone (no payload, offset, size or key; dropped 1 at least). More, only
// beside a frame whole, holds frames whole too (1 byte to MaxMediaPayload
// each), MaxMediaFrames with the item's own at most.
func (m MediaItem) Validate() error {
	if len(m.More) > 0 {
		if !m.Whole() {
			return errors.New("media: more frames go beside a frame whole")
		}
		if len(m.More)+1 > MaxMediaFrames {
			return fmt.Errorf("media: %d frames at most in an item", MaxMediaFrames)
		}
		for _, f := range m.More {
			if len(f.Payload) == 0 || len(f.Payload) > MaxMediaPayload {
				return fmt.Errorf("media: a frame is 1 to %d bytes", MaxMediaPayload)
			}
		}
	}
	switch {
	case len(m.Task) != 16:
		return errors.New("media: task is 16 bytes")
	case len(m.Payload) == 0:
		if m.Dropped == 0 || m.Offset != 0 || m.Size != 0 || m.Key {
			return errors.New("media: an item with no payload carries dropped alone")
		}
	case m.Size == 0:
		if m.Offset != 0 {
			return errors.New("media: a frame whole has no offset")
		}
		if len(m.Payload) > MaxMediaPayload {
			return fmt.Errorf("media: a payload of %d bytes is over %d", len(m.Payload), MaxMediaPayload)
		}
	case m.Size > MaxMediaPayload:
		return fmt.Errorf("media: a frame of %d bytes is over %d", m.Size, MaxMediaPayload)
	case uint64(len(m.Payload)) >= m.Size:
		return errors.New("media: a part is less than its frame")
	case m.Offset > m.Size-uint64(len(m.Payload)):
		return fmt.Errorf("media: a part of %d bytes at %d is past its frame's %d", len(m.Payload), m.Offset, m.Size)
	}
	return nil
}

// ResultCoreParams are the params core adds to every command of a result
// (a media stream's: when core stops it unwatched, stop_idle, and its cap),
// none for any other: a copy, for core to put beside the command's own.
// Like an action's Adds, they carry no num, never go to the minion, and a
// factory declares none of them.
func ResultCoreParams(result string) []FieldSpec {
	if result != ResultMediaStream {
		return nil
	}
	return []FieldSpec{
		{Key: ParamStopIdle, Type: FieldDuration, Label: "Stop when unwatched for", Default: "1h", Order: 999, Advanced: true,
			Description: "Core stops the stream once no one has watched it this long (it records it meanwhile): 0s never."},
		{Key: ParamCap, Type: FieldBytes, Label: "Bandwidth cap", Default: 0, Min: 0, Unit: "B/s", Order: 1000, Advanced: true,
			Description: "Bytes a second the stream may take: past it, core drops frames to the next key frame. 0 for none."},
	}
}
