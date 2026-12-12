package protocol

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
)

// Tunnels (docs: contracts/minion-messages/tunnels): TCP connections a
// minion makes from its host, and UDP associations, whose bytes core and the
// minion carry in their messages. Core opens a stream for a task of a
// command whose action is ActionTunnel; the minion connects (or opens a
// UDP socket) and each side relays what its end sends. Core puts what the
// operator's tools speak in front of it (the task's front: a SOCKS proxy,
// an HTTP proxy, a port forward); the minion opens, relays and closes
// streams, nothing more. A reverse tunnel (ActionReverseTunnel) goes the
// other way: the minion listens on its host, says where with a
// tunnel_listen, and opens a stream for each connection that comes there;
// core connects each to the task's destination, which the minion never
// learns. A UDP one listens for
// datagrams: a stream for each address they come from (a udp tunnel
// naming it), its datagrams going as tunnel_datagram items, core sending
// them on from a socket of the stream's own, and the stream ending once it
// idled TunnelUDPIdle.
//
// Every item names its task and the stream in it: a number the side that
// opens it gives from 1, never reused within the task. Core opens a SOCKS
// proxy's and a port forward's streams (tunnel, core → minion;
// tunnel_reply, minion → core), the minion a reverse port forward's
// (tunnel, minion → core, from the address that connected; tunnel_reply,
// core → minion, with no Bound and no Msg: core says nothing of its side).
// A task's streams are all one side's. Each item is safe to send again:
//
//   - tunnel for a stream its receiver has: its tunnel_reply again. An open
//     is read strictly (ReadTunnel): one with a key its receiver does not
//     know, or that does not read though its task and stream do, is
//     answered TunnelUnsupported, never misread as a plain connect.
//   - tunnel_data: each direction is a byte stream from 0, and the eof takes
//     one place after the last byte, as TCP's FIN does. A receiver keeps an
//     item only when its Off is where it has the stream (its next), so one
//     sent again is not kept twice; it answers with a tunnel_ack.
//   - tunnel_ack: Next (every byte before it received) and Room (what the
//     receiver takes past Next). A sender keeps every byte until an ack
//     covers it and sends nothing past Next+Room. An ack whose Next is
//     below the last taken is ignored; one with the same Next updates Room.
//   - tunnel_close: the stream is over; one for a stream gone is nothing.
//     An item about a stream its receiver does not have (other than a
//     close) is answered with tunnel_close TunnelCloseUnknown; a tunnel for
//     a task its receiver does not run as a tunnel whose streams the sender
//     opens, with TunnelCloseTaskEnded.
//   - tunnel_listen: the task's listener, again; it changes nothing.
//   - tunnel_datagram: a receiver takes one only when its Seq is above the
//     last it took on the stream; there are no acks: as UDP is, one that
//     does not fit, or finds the other side's queue full, is dropped.
//   - tunnel_ctl: in order and none lost, as a stream's bytes are: each
//     direction numbers its ctls from 0, a receiver takes one only when its
//     Seq is the next it expects and acks with a tunnel_ack's Ctl; one
//     below is a resend (acked again), one above waits for its sender to
//     send again from the ack. A side ends a stream done only once its
//     ctls are acked, and sends a process's exit before its eof.
//
// A stream is over when both directions reached their eof and each side has
// the other's: the side that sees it sends tunnel_close TunnelCloseDone and
// drops the stream. An end that aborts sends TunnelCloseReset.

// Limits of tunnels.
const (
	// MaxTunnelData is the most a tunnel_data carries.
	MaxTunnelData = 64 << 10
	// DefaultTunnelRoom is a stream's window each way, unless a side says
	// another as it opens.
	DefaultTunnelRoom = 256 << 10
	// MaxTunnelRoom is the largest window a side may give.
	MaxTunnelRoom = 16 << 20
	// MaxTunnelHost bounds a destination's (or a datagram's source's) host:
	// a DNS name or an address.
	MaxTunnelHost = 255
	// MaxTunnelBound bounds a reply's bound address ("ip:port").
	MaxTunnelBound = 128
	// MaxTunnelMsg bounds the messages for a person, in bytes.
	MaxTunnelMsg = 256
	// MaxTunnelDatagram is the largest datagram payload.
	MaxTunnelDatagram = 65535
	// TunnelUDPIdle ends a UDP reverse port forward's stream with no
	// datagram either way for that long: the minion closes it (done), and
	// core, a minute later still, as a backstop.
	TunnelUDPIdle = 2 * time.Minute
	// MaxTunnelPath bounds a unix socket's path, a named pipe's name or a
	// process's program.
	MaxTunnelPath = 1024
	// MaxTunnelArgs bounds a process's args: so many at most, MaxTunnelArgsBytes
	// together.
	MaxTunnelArgs      = 64
	MaxTunnelArgsBytes = 8 << 10
	// MaxTunnelTerm bounds a terminal's rows and its columns.
	MaxTunnelTerm = 1000
	// TunnelAcceptWait is how long an accept waits for its connection: none
	// in that time, and the minion closes the stream (reset).
	TunnelAcceptWait = 2 * time.Minute
	// MaxTunnelRoutes bounds a VPN's routes (ParamRoutes).
	MaxTunnelRoutes = 64
	// maxTunnelRoute is the longest a route is written: an IPv6 address's
	// eight groups and /128.
	maxTunnelRoute = 43
)

// What an open opens (TunnelItem.Kind): a TCP connection when it says none
// (a UDP association by its UDP), else a unix socket or a named pipe, to
// its Path, a process, a listener for one connection, or pings.
const (
	// TunnelKindUnix: a unix domain socket, a path ("/var/run/docker.sock")
	// or an abstract name ("@name"); Linux's and Windows' alike.
	TunnelKindUnix = 1
	// TunnelKindPipe: a Windows named pipe, "\\.\pipe\name" or another
	// host's "\\host\pipe\name" (over SMB, as the minion's user).
	TunnelKindPipe = 2
	// TunnelKindProcess: a program run on the minion's host, its Path
	// (resolved on the host's PATH; none, the host's shell: $SHELL or
	// /bin/sh, %ComSpec%), with its Args; with Rows and Cols, in a
	// terminal of that size (a PTY, a ConPTY; stderr merged into the
	// bytes, as a terminal shows it), else on pipes (stderr merged too). A
	// host that has no terminal to give runs it on pipes, and its reply
	// says so (TunnelReplyItem.Terminal). The stream's bytes are the
	// terminal's; tunnel_ctl resizes it and signals the process, and says
	// its exit; the stream's close hangs it up.
	TunnelKindProcess = 3
	// TunnelKindAccept: the minion listens at Host:Port (an address of its
	// host, 0.0.0.0 or :: for all of them; port 0 for any free one) for one
	// connection, SOCKS5's BIND: its reply says where it listens, a
	// tunnel_ctl who came (within TunnelAcceptWait), then the stream is
	// that connection's.
	TunnelKindAccept = 4
	// TunnelKindICMP: pings from the minion's host (OpenICMP), opened as a
	// UDP association is, naming no host and no port: its datagrams are
	// ICMP messages (ReadICMP), core's echo requests to the host each names
	// (port 0), the minion's what answered them, from the address that
	// did. The minion sends them from an unprivileged ICMP socket where its
	// host allows one, else a raw one; with neither it answers TunnelDenied.
	TunnelKindICMP = 5
)

// TunnelPathKind is the kind of open a path names: a named pipe when it
// starts "\\" (the pipe namespace, "\\.\pipe\name", "\\host\pipe\name"),
// else a unix socket.
func TunnelPathKind(path string) int {
	if strings.HasPrefix(path, `\\`) {
		return TunnelKindPipe
	}
	return TunnelKindUnix
}

// TunnelItem opens a stream. Core → minion: a TCP connection to Host:Port
// from the minion's host, or (UDP) a UDP association, a socket the minion
// opens for the datagrams core sends through it. Minion → core, in a
// reverse port forward: a connection that came to the minion's listener
// from Host:Port, which core connects to the task's destination.
type TunnelItem struct {
	T int `cbor:"0,keyasint"`
	// Task is the tunnel task (16 bytes); Stream its number in the task,
	// its sender's.
	Task   []byte `cbor:"1,keyasint"`
	Stream uint64 `cbor:"2,keyasint"`
	// Host is a name, which the minion resolves on its host (so internal
	// names work), or an IPv4 or IPv6 address; Port 1 to 65535. Neither for
	// a UDP association core opens. From the minion: the address that
	// connected, or that a UDP stream's datagrams come from.
	Host string `cbor:"3,keyasint,omitempty"`
	Port uint64 `cbor:"4,keyasint,omitempty"`
	// Room is what the sender takes of the stream past an ack (its
	// window): DefaultTunnelRoom when nil.
	Room *uint64 `cbor:"5,keyasint,omitempty"`
	// UDP: a UDP association, not a TCP connection.
	UDP bool `cbor:"6,keyasint,omitempty"`
	// Kind is what the open opens, Path where: TunnelKindUnix or
	// TunnelKindPipe and its path, instead of a host and a port; none, a
	// TCP connection (or by UDP a UDP association).
	Kind int    `cbor:"7,keyasint,omitempty"`
	Path string `cbor:"8,keyasint,omitempty"`
	// Source is the address of the minion's host a TCP connection goes
	// from (an IP): one of its host's, on a host with two networks; none,
	// as the host routes it. TLS: TLS to the destination once connected,
	// its Host the name it says (the minion checks no certificate). Each
	// only where its command opens it (OpenSource, OpenTLS).
	Source string `cbor:"9,keyasint,omitempty"`
	TLS    bool   `cbor:"10,keyasint,omitempty"`
	// Args are a process's args, past its program; Rows and Cols the
	// terminal's size it runs in, both or neither (none: on pipes).
	Args []string `cbor:"11,keyasint,omitempty"`
	Rows uint64   `cbor:"12,keyasint,omitempty"`
	Cols uint64   `cbor:"13,keyasint,omitempty"`
}

// Validate checks the task, the stream, what it opens (an address: for UDP
// none, or a reverse port forward's source; a unix socket's or a pipe's
// path; a process's program, args and terminal; where an accept listens),
// its source and TLS (a TCP connection's alone) and the window.
func (t TunnelItem) Validate() error {
	if err := tunnelStream("tunnel", t.Task, t.Stream); err != nil {
		return err
	}
	switch {
	case t.Kind < 0 || t.Kind > TunnelKindICMP:
		return fmt.Errorf("tunnel: kind %d is not one this version opens", t.Kind)
	case t.Kind != 0 && t.UDP:
		return errors.New("tunnel: udp is a host and port's, with no kind")
	case t.Source != "" && net.ParseIP(t.Source) == nil:
		return errors.New("tunnel: source is an address of the minion's host, an IP")
	case (t.Source != "" || t.TLS) && (t.Kind != 0 || t.UDP):
		return errors.New("tunnel: source and tls are a TCP connection's")
	case t.Kind != TunnelKindProcess && (len(t.Args) > 0 || t.Rows != 0 || t.Cols != 0):
		return errors.New("tunnel: args and a terminal's size are a process's")
	}
	switch t.Kind {
	case TunnelKindUnix, TunnelKindPipe:
		if t.Host != "" || t.Port != 0 {
			return errors.New("tunnel: a unix socket or a pipe names its path, no host or port")
		}
		if err := TunnelPath(t.Kind, t.Path); err != nil {
			return err
		}
		return tunnelRoom("tunnel", t.Room)
	case TunnelKindProcess:
		if t.Host != "" || t.Port != 0 {
			return errors.New("tunnel: a process names its program, no host or port")
		}
		if err := TunnelProcess(t.Path, t.Args, t.Rows, t.Cols); err != nil {
			return err
		}
		return tunnelRoom("tunnel", t.Room)
	case TunnelKindICMP:
		if t.Host != "" || t.Port != 0 || t.Path != "" {
			return errors.New("tunnel: an icmp stream names no host, port or path: each datagram names its host")
		}
		return tunnelRoom("tunnel", t.Room)
	case TunnelKindAccept:
		if t.Path != "" {
			return errors.New("tunnel: an accept names where it listens, no path")
		}
		if t.Port > 65535 {
			return errors.New("tunnel: an accept listens on a port from 0 (any free one) to 65535")
		}
		if err := TunnelListen(t.Host, int64(t.Port)); err != nil {
			return fmt.Errorf("tunnel: an accept's %w", err)
		}
		return tunnelRoom("tunnel", t.Room)
	}
	if t.Path != "" {
		return errors.New("tunnel: a path names a unix socket's, a pipe's or a program, with its kind")
	}
	if t.UDP {
		if (t.Host != "" || t.Port != 0) && tunnelPeer("tunnel", t.Host, t.Port) != nil {
			return errors.New("tunnel: a udp stream names no address, or a whole one: host and port")
		}
	} else if err := tunnelPeer("tunnel", t.Host, t.Port); err != nil {
		return err
	}
	return tunnelRoom("tunnel", t.Room)
}

// TunnelPath checks a unix socket's path or a pipe's name: printable
// UTF-8, MaxTunnelPath bytes at most; a pipe's "\\host\pipe\name" (host "."
// for the minion's own), a unix socket's not that.
func TunnelPath(kind int, path string) error {
	switch {
	case path == "":
		return errors.New("tunnel: a path")
	case len(path) > MaxTunnelPath:
		return fmt.Errorf("tunnel: a path is %d bytes at most", MaxTunnelPath)
	case !utf8.ValidString(path):
		return errors.New("tunnel: a path is UTF-8")
	}
	for _, r := range path {
		if r < 0x20 || r == 0x7f {
			return errors.New("tunnel: a path has a control character")
		}
	}
	host, rest, ok := strings.Cut(strings.TrimPrefix(path, `\\`), `\`)
	pipe := strings.HasPrefix(path, `\\`) && ok && host != "" && strings.HasPrefix(strings.ToLower(rest), `pipe\`) && len(rest) > len(`pipe\`)
	switch {
	case kind == TunnelKindPipe && !pipe:
		return errors.New(`tunnel: a pipe is \\host\pipe\name, host "." for the minion's own`)
	case kind == TunnelKindUnix && TunnelPathKind(path) == TunnelKindPipe:
		return errors.New(`tunnel: a path in \\ names a pipe, not a unix socket`)
	}
	return nil
}

// TunnelProcess checks a process's open: its program (none: the host's
// shell) printable UTF-8 of MaxTunnelPath bytes at most; its args, past a
// program alone, at most MaxTunnelArgs of MaxTunnelArgsBytes together,
// UTF-8 with no NUL; and its terminal, rows and cols both or neither, 1 to
// MaxTunnelTerm each.
func TunnelProcess(program string, args []string, rows, cols uint64) error {
	switch {
	case len(program) > MaxTunnelPath:
		return fmt.Errorf("tunnel: a program is %d bytes at most", MaxTunnelPath)
	case !utf8.ValidString(program):
		return errors.New("tunnel: a program is UTF-8")
	case strings.ContainsFunc(program, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		return errors.New("tunnel: a program has a control character")
	case program == "" && len(args) > 0:
		return errors.New("tunnel: args go with a program, not the host's shell")
	case len(args) > MaxTunnelArgs:
		return fmt.Errorf("tunnel: %d args at most", MaxTunnelArgs)
	case (rows == 0) != (cols == 0):
		return errors.New("tunnel: a terminal has rows and cols, or there is none")
	case rows > MaxTunnelTerm || cols > MaxTunnelTerm:
		return fmt.Errorf("tunnel: a terminal is %d rows and cols at most", MaxTunnelTerm)
	}
	n := 0
	for _, a := range args {
		n += len(a)
		if !utf8.ValidString(a) || strings.ContainsRune(a, 0) {
			return errors.New("tunnel: an arg is UTF-8 with no NUL")
		}
	}
	if n > MaxTunnelArgsBytes {
		return fmt.Errorf("tunnel: args are %d bytes at most together", MaxTunnelArgsBytes)
	}
	return nil
}

// TunnelArgs splits a command line into args, as a POSIX shell's words are
// (no expansions): spaces apart, 'single' quotes as they are, "double"
// quotes and a backslash escaping the next character. Core splits the
// operator's args param with it.
func TunnelArgs(line string) ([]string, error) {
	var args []string
	var cur strings.Builder
	in, quote, esc := false, rune(0), false
	for _, r := range line {
		switch {
		case esc:
			cur.WriteRune(r)
			esc, in = false, true
		case quote == '\'':
			if r == '\'' {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\\' && quote != '\'':
			esc, in = true, true
		case quote == '"':
			if r == '"' {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, in = r, true
		case r == ' ' || r == '\t' || r == '\n':
			if in {
				args = append(args, cur.String())
				cur.Reset()
				in = false
			}
		default:
			cur.WriteRune(r)
			in = true
		}
	}
	switch {
	case esc:
		return nil, errors.New("args: a backslash at the end")
	case quote != 0:
		return nil, errors.New("args: a quote not closed")
	}
	if in {
		args = append(args, cur.String())
	}
	return args, nil
}

// tunnelKeys is the highest key of a tunnel item this version knows: an
// open with a key past it is a later version's, which ReadTunnel refuses.
const tunnelKeys = 13

// ErrTunnelUnsupported: an open (a tunnel item) with a key this version
// does not know. Ignoring it would misread a later version's open (TLS to
// the destination, a source address, a socket that is not TCP) as a plain
// connect, so its receiver answers TunnelUnsupported.
var ErrTunnelUnsupported = errors.New("tunnel: a key this version does not know")

// ReadTunnel reads an open strictly: the one item whose keys a receiver
// does not ignore when it does not know them, since the open has its host
// act. An error wraps ErrTunnelUnsupported for a key past this version's,
// or says why the item does not read or is not valid. The item has its
// Task and Stream whenever they read, so a receiver answers it
// (Answerable: a tunnel_reply, TunnelUnsupported) rather than with an
// err.
func ReadTunnel(raw cbor.RawMessage) (TunnelItem, error) {
	if allTunnelKeysKnown(raw) {
		var it TunnelItem
		if err := UnmarshalCBOR(raw, &it); err == nil {
			return it, it.Validate()
		}
	}
	var empty struct{}
	if err := UnmarshalCBOR(raw, &empty); err != nil {
		return TunnelItem{}, fmt.Errorf("tunnel: %w", err)
	}
	// cborDec allows null into a struct; a tunnel item is a map.
	if major, _, _, ok := cborHeadVal(raw); !ok || major != 5 {
		return TunnelItem{}, errors.New("tunnel: not a CBOR map")
	}
	part := tunnelAnswerHead(raw)
	if key, unknown := unknownTunnelKey(raw); unknown {
		return part, fmt.Errorf("%w (key %s)", ErrTunnelUnsupported, key)
	}
	var it TunnelItem
	if err := UnmarshalCBOR(raw, &it); err != nil {
		return part, fmt.Errorf("tunnel: %w", err)
	}
	return it, it.Validate()
}

// allTunnelKeysKnown reports whether raw is a map within the message limit
// whose keys are all 0..tunnelKeys, with no allocations.
func allTunnelKeysKnown(raw []byte) bool {
	if len(raw) > MaxMinionMessageSize {
		return false
	}
	major, pairs, pos, ok := cborHeadVal(raw)
	if !ok || major != 5 || pairs > tunnelKeys+1 {
		return false
	}
	for range pairs {
		kmaj, kval, klen, kok := cborHeadVal(raw[pos:])
		if !kok || kmaj != 0 || kval > tunnelKeys {
			return false
		}
		pos += klen
		vn, vok := skipCBOR(raw[pos:], 1)
		if !vok {
			return false
		}
		pos += vn
	}
	return pos == len(raw)
}

// unknownTunnelKey finds the first top-level key of raw outside 0..tunnelKeys
// (a number past this version's, negative, or another CBOR key type).
func unknownTunnelKey(raw []byte) (string, bool) {
	major, pairs, pos, ok := cborHeadVal(raw)
	if !ok || major != 5 {
		return "", false
	}
	for range pairs {
		kmaj, kval, klen, kok := cborHeadVal(raw[pos:])
		if !kok {
			return "", false
		}
		if kmaj != 0 || kval > tunnelKeys {
			switch kmaj {
			case 0:
				return strconv.FormatUint(kval, 10), true
			case 1:
				if kval < math.MaxInt64 {
					return "-" + strconv.FormatUint(kval+1, 10), true
				}
				return "negative", true
			case 3:
				if kval <= uint64(len(raw)-(pos+klen)) {
					return strconv.Quote(string(raw[pos+klen : pos+klen+int(kval)])), true
				}
			}
			return fmt.Sprintf("major %d", kmaj), true
		}
		pos += klen
		vn, vok := skipCBOR(raw[pos:], 1)
		if !vok {
			return "", false
		}
		pos += vn
	}
	return "", false
}

// tunnelAnswerHead reads Task and Stream independently so a wrong type on
// another field never hides an answerable open.
func tunnelAnswerHead(raw []byte) TunnelItem {
	var t struct {
		Task []byte `cbor:"1,keyasint"`
	}
	var s struct {
		Stream uint64 `cbor:"2,keyasint"`
	}
	_ = cborDec.Unmarshal(raw, &t)
	_ = cborDec.Unmarshal(raw, &s)
	return TunnelItem{T: ItemTunnel, Task: t.Task, Stream: s.Stream}
}

// Answerable reports whether a tunnel_reply can answer the open: its task
// and its stream read.
func (t TunnelItem) Answerable() bool { return len(t.Task) == 16 && t.Stream > 0 }

// TunnelReplyItem answers a tunnel: open, or why not. Minion → core for
// the streams core opens; core → minion for a reverse port forward's, with
// no Bound and no Msg (core says nothing of its side).
type TunnelReplyItem struct {
	T      int    `cbor:"0,keyasint"`
	Task   []byte `cbor:"1,keyasint"`
	Stream uint64 `cbor:"2,keyasint"`
	// Result is TunnelOpen, or why not (TunnelRefused, ...). One this
	// version does not know reads as TunnelFailed.
	Result int `cbor:"3,keyasint"`
	// Bound is the local address of the minion's socket, "ip:port" (as
	// net.JoinHostPort writes it), when open: the address the stream leaves
	// the host from.
	Bound string `cbor:"4,keyasint,omitempty"`
	// Room is what the replier takes of the stream past an ack:
	// DefaultTunnelRoom when nil.
	Room *uint64 `cbor:"5,keyasint,omitempty"`
	// Msg says why, for a person, when not open.
	Msg string `cbor:"6,keyasint,omitempty"`
	// Terminal: a process's open runs in a terminal (it asked one, and the
	// host gave it); false, on pipes.
	Terminal bool `cbor:"7,keyasint,omitempty"`
}

// Tunnel results: a tunnel_reply's Result.
const (
	// TunnelOpen: connected (or the UDP socket open).
	TunnelOpen = 0
	// TunnelRefused: nothing listens there.
	TunnelRefused = 1
	// TunnelHostUnreachable: the host is unreachable, or its name does not
	// resolve.
	TunnelHostUnreachable = 2
	// TunnelNetUnreachable: the network is unreachable.
	TunnelNetUnreachable = 3
	// TunnelTimedOut: the connect timed out (the command's timeout).
	TunnelTimedOut = 4
	// TunnelNotAllowed: the minion takes no more streams (its max_streams).
	TunnelNotAllowed = 5
	// TunnelFailed: another failure; Msg says.
	TunnelFailed = 6
	// TunnelUnsupported: the receiver does not take the open as it is (a
	// key it does not know, a kind it does not open): it refused it rather
	// than misread it. A receiver that does not know it reads it as
	// TunnelFailed.
	TunnelUnsupported = 7
	// TunnelNotFound: nothing is there: no such unix socket or pipe.
	TunnelNotFound = 8
	// TunnelDenied: the minion may not open it (the socket's or the pipe's
	// rights, a remote pipe's logon).
	TunnelDenied = 9
	// TunnelInUse: an accept's address is taken.
	TunnelInUse = 10
)

var tunnelResultNames = map[int]string{
	TunnelOpen: "open", TunnelRefused: "refused", TunnelHostUnreachable: "host_unreachable",
	TunnelNetUnreachable: "net_unreachable", TunnelTimedOut: "timed_out", TunnelNotAllowed: "not_allowed",
	TunnelFailed: "failed", TunnelUnsupported: "unsupported", TunnelNotFound: "not_found", TunnelDenied: "denied",
	TunnelInUse: "in_use",
}

// TunnelResultName is a result's name, for people: "result 9" for one this
// version does not know.
func TunnelResultName(r int) string {
	if n, ok := tunnelResultNames[r]; ok {
		return n
	}
	return fmt.Sprintf("result %d", r)
}

// Validate checks the task, the stream, the result and the texts.
func (r TunnelReplyItem) Validate() error {
	if err := tunnelStream("tunnel_reply", r.Task, r.Stream); err != nil {
		return err
	}
	if r.Result < 0 {
		return errors.New("tunnel_reply: result is 0 (open) or why not")
	}
	if err := tunnelBound("tunnel_reply", r.Bound); err != nil {
		return err
	}
	if err := tunnelMsg("tunnel_reply", r.Msg); err != nil {
		return err
	}
	return tunnelRoom("tunnel_reply", r.Room)
}

// TunnelDataItem is bytes of a stream, one direction (both ways): Data from
// Off in its sender's bytes, and EOF when its sender sends no more after
// them (its end closed for writing). The eof takes one place after the last
// byte: End is what an ack of the item says.
type TunnelDataItem struct {
	T      int    `cbor:"0,keyasint"`
	Task   []byte `cbor:"1,keyasint"`
	Stream uint64 `cbor:"2,keyasint"`
	Off    uint64 `cbor:"3,keyasint"`
	// Data is at most MaxTunnelData, within the connection's max_message.
	Data []byte `cbor:"4,keyasint,omitempty"`
	EOF  bool   `cbor:"5,keyasint,omitempty"`
}

// End is the offset after the item, its eof counted: the next a receiver
// that has it acks.
func (d TunnelDataItem) End() uint64 {
	end := d.Off + uint64(len(d.Data))
	if d.EOF {
		end++
	}
	return end
}

// Validate checks the task, the stream, the size, and that the item says
// something (data, or the eof).
func (d TunnelDataItem) Validate() error {
	if err := tunnelStream("tunnel_data", d.Task, d.Stream); err != nil {
		return err
	}
	switch {
	case len(d.Data) > MaxTunnelData:
		return fmt.Errorf("tunnel_data: data of %d bytes is over %d", len(d.Data), MaxTunnelData)
	case len(d.Data) == 0 && !d.EOF:
		return errors.New("tunnel_data: data or eof")
	case d.Off > math.MaxUint64-uint64(len(d.Data))-1:
		return errors.New("tunnel_data: off past the end of offsets")
	}
	return nil
}

// TunnelAckItem says how far its sender has a stream's other direction
// (both ways): every byte before Next, and Room more it takes past Next.
type TunnelAckItem struct {
	T      int    `cbor:"0,keyasint"`
	Task   []byte `cbor:"1,keyasint"`
	Stream uint64 `cbor:"2,keyasint"`
	Next   uint64 `cbor:"3,keyasint"`
	// Room is what the sender takes past Next; unchanged when nil. 0 stops
	// the other side until an ack gives room again.
	Room *uint64 `cbor:"4,keyasint,omitempty"`
	// Ctl is the next tunnel_ctl Seq the sender takes from the other side:
	// every one before it taken. A receiver keeps the highest it saw.
	Ctl uint64 `cbor:"5,keyasint,omitempty"`
}

// Validate checks the task, the stream and the window.
func (a TunnelAckItem) Validate() error {
	if err := tunnelStream("tunnel_ack", a.Task, a.Stream); err != nil {
		return err
	}
	return tunnelRoom("tunnel_ack", a.Room)
}

// TunnelCloseItem says a stream is over (both ways), and why.
type TunnelCloseItem struct {
	T      int    `cbor:"0,keyasint"`
	Task   []byte `cbor:"1,keyasint"`
	Stream uint64 `cbor:"2,keyasint"`
	// Reason is TunnelCloseDone, TunnelCloseReset, ... One this version does
	// not know reads as a reset.
	Reason int `cbor:"3,keyasint"`
	// Msg is for a person.
	Msg string `cbor:"4,keyasint,omitempty"`
}

// Tunnel close reasons: a tunnel_close's Reason.
const (
	// TunnelCloseDone: both directions reached their eof, and each side
	// has the other's.
	TunnelCloseDone = 1
	// TunnelCloseReset: one end aborted (the operator's tool, or the host).
	TunnelCloseReset = 2
	// TunnelCloseUnknown: the sender does not have the stream (one of a
	// connection that went): the receiver drops it.
	TunnelCloseUnknown = 3
	// TunnelCloseTaskEnded: the task ended, or is ending, or the minion
	// runs no such tunnel task.
	TunnelCloseTaskEnded = 4
)

var tunnelCloseNames = map[int]string{
	TunnelCloseDone: "done", TunnelCloseReset: "reset", TunnelCloseUnknown: "unknown",
	TunnelCloseTaskEnded: "task_ended",
}

// TunnelCloseName is a close reason's name, for people: "reason 9" for one
// this version does not know.
func TunnelCloseName(r int) string {
	if n, ok := tunnelCloseNames[r]; ok {
		return n
	}
	return fmt.Sprintf("reason %d", r)
}

// Validate checks the task, the stream, the reason and the text.
func (c TunnelCloseItem) Validate() error {
	if err := tunnelStream("tunnel_close", c.Task, c.Stream); err != nil {
		return err
	}
	if c.Reason < 1 {
		return errors.New("tunnel_close: reason is 1 (done) or more")
	}
	return tunnelMsg("tunnel_close", c.Msg)
}

// TunnelDatagramItem is one datagram of a UDP association (both ways): core
// → minion to Host:Port, the destination; minion → core from Host:Port, the
// source. In a UDP reverse port forward the stream's source is both: the
// minion's from it, core's to it (the minion sends them from its
// listener). An icmp stream's (TunnelKindICMP) name a host and port 0, its
// data an ICMP message (ReadICMP).
type TunnelDatagramItem struct {
	T      int    `cbor:"0,keyasint"`
	Task   []byte `cbor:"1,keyasint"`
	Stream uint64 `cbor:"2,keyasint"`
	// Seq is its number in its direction, from 0: a receiver takes one only
	// when it is above the last it took, so one sent again is dropped.
	Seq  uint64 `cbor:"3,keyasint"`
	Host string `cbor:"4,keyasint"`
	Port uint64 `cbor:"5,keyasint"`
	// Data is the payload, at most MaxTunnelDatagram, within the
	// connection's max_message; it may be empty.
	Data []byte `cbor:"6,keyasint"`
}

// Validate checks the task, the stream, the address (port 0 an icmp
// stream's, which its receiver checks by the stream) and the size.
func (d TunnelDatagramItem) Validate() error {
	if err := tunnelStream("tunnel_datagram", d.Task, d.Stream); err != nil {
		return err
	}
	port := d.Port
	if port == 0 {
		port = 1
	}
	if err := tunnelPeer("tunnel_datagram", d.Host, port); err != nil {
		return err
	}
	if len(d.Data) > MaxTunnelDatagram {
		return fmt.Errorf("tunnel_datagram: data of %d bytes is over %d", len(d.Data), MaxTunnelDatagram)
	}
	return nil
}

// TunnelListenItem says a reverse port forward's listener is up (minion →
// core): Bound, the address the minion listens at, "ip:port" (as
// net.JoinHostPort writes it). Sent as the task starts; again, it changes
// nothing. A minion whose listener does not open ends the task, saying why,
// and sends none.
type TunnelListenItem struct {
	T     int    `cbor:"0,keyasint"`
	Task  []byte `cbor:"1,keyasint"`
	Bound string `cbor:"2,keyasint"`
}

// Validate checks the task and the address.
func (l TunnelListenItem) Validate() error {
	if len(l.Task) != 16 {
		return errors.New("tunnel_listen: task is 16 bytes")
	}
	if err := tunnelBound("tunnel_listen", l.Bound); err != nil {
		return err
	}
	if host, port, err := net.SplitHostPort(l.Bound); err != nil || host == "" || port == "" {
		return errors.New("tunnel_listen: bound is the address it listens at, ip:port")
	}
	return nil
}

// TunnelListen checks where a reverse port forward listens: bind, an
// address of the minion's host (0.0.0.0 or :: for all of them) or a name it
// resolves there, and listen, a port from 1 to 65535, or 0 for any free
// one.
func TunnelListen(bind string, listen int64) error {
	switch {
	case listen < 0 || listen > 65535:
		return errors.New("listen: a port from 0 (any free one) to 65535")
	case bind == "":
		return errors.New("bind: an address of the minion's host (0.0.0.0 for all of them)")
	}
	return tunnelPeer("bind", bind, 1)
}

// TunnelCtlItem says what a stream carries besides its bytes (both ways):
// toward the minion, a process's new terminal size and a signal; from it,
// the process's exit and an accept's connection. Numbered and acked
// (tunnel_ack Ctl): in order, none lost.
type TunnelCtlItem struct {
	T      int    `cbor:"0,keyasint"`
	Task   []byte `cbor:"1,keyasint"`
	Stream uint64 `cbor:"2,keyasint"`
	// Seq is its number in its direction, from 0.
	Seq uint64 `cbor:"3,keyasint"`
	// Rows and Cols: the terminal's new size (core → minion), both or
	// neither.
	Rows uint64 `cbor:"4,keyasint,omitempty"`
	Cols uint64 `cbor:"5,keyasint,omitempty"`
	// Signal for the process (core → minion): TunnelSignalInterrupt, ...;
	// one the minion does not know it ignores.
	Signal int `cbor:"6,keyasint,omitempty"`
	// Exit is the process's exit code (minion → core), sent before the
	// stream's eof: one a signal ended is 128 and its number, as a shell
	// says it; a Windows one its code (a uint32).
	Exit *int64 `cbor:"7,keyasint,omitempty"`
	// Host and Port: who connected to an accept (minion → core).
	Host string `cbor:"8,keyasint,omitempty"`
	Port uint64 `cbor:"9,keyasint,omitempty"`
}

// Signals a tunnel_ctl sends a process: the minion's host's own for each
// (SIGINT, SIGTERM, SIGKILL to its process group; on Windows a Ctrl-C to
// its console, then for the others TerminateProcess).
const (
	TunnelSignalInterrupt = 1
	TunnelSignalTerminate = 2
	TunnelSignalKill      = 3
)

var tunnelSignalNames = map[int]string{
	TunnelSignalInterrupt: "interrupt", TunnelSignalTerminate: "terminate", TunnelSignalKill: "kill",
}

// TunnelSignalName is a signal's name, for people: "signal 9" for one this
// version does not know.
func TunnelSignalName(s int) string {
	if n, ok := tunnelSignalNames[s]; ok {
		return n
	}
	return fmt.Sprintf("signal %d", s)
}

// Validate checks the task, the stream, and that the item says something
// it may: a terminal's size (rows and cols, 1 to MaxTunnelTerm), a signal,
// an exit, who came (a host and a port).
func (c TunnelCtlItem) Validate() error {
	if err := tunnelStream("tunnel_ctl", c.Task, c.Stream); err != nil {
		return err
	}
	switch {
	case (c.Rows == 0) != (c.Cols == 0):
		return errors.New("tunnel_ctl: a terminal's size is rows and cols")
	case c.Rows > MaxTunnelTerm || c.Cols > MaxTunnelTerm:
		return fmt.Errorf("tunnel_ctl: a terminal is %d rows and cols at most", MaxTunnelTerm)
	case c.Signal < 0:
		return errors.New("tunnel_ctl: a signal is 1 or more")
	case c.Rows == 0 && c.Signal == 0 && c.Exit == nil && c.Host == "" && c.Port == 0:
		return errors.New("tunnel_ctl: a size, a signal, an exit or who came")
	}
	if c.Host != "" || c.Port != 0 {
		return tunnelPeer("tunnel_ctl", c.Host, c.Port)
	}
	return nil
}

// TunnelRoom is a window as an opening item says it: DefaultTunnelRoom when
// it says none.
func TunnelRoom(room *uint64) uint64 {
	if room == nil {
		return DefaultTunnelRoom
	}
	return *room
}

func tunnelStream(item string, task []byte, stream uint64) error {
	switch {
	case len(task) != 16:
		return fmt.Errorf("%s: task is 16 bytes", item)
	case stream == 0:
		return fmt.Errorf("%s: stream is a number from 1", item)
	}
	return nil
}

// tunnelPeer checks a host and a port: a name or an address, printable, and
// a port 1 to 65535.
func tunnelPeer(item, host string, port uint64) error {
	switch {
	case host == "":
		return fmt.Errorf("%s: a host", item)
	case len(host) > MaxTunnelHost:
		return fmt.Errorf("%s: host is %d bytes at most", item, MaxTunnelHost)
	case !utf8.ValidString(host):
		return fmt.Errorf("%s: host is UTF-8", item)
	case port == 0 || port > 65535:
		return fmt.Errorf("%s: port is 1 to 65535", item)
	}
	for _, r := range host {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s: host has a control character", item)
		}
	}
	return nil
}

func tunnelRoom(item string, room *uint64) error {
	if room != nil && *room > MaxTunnelRoom {
		return fmt.Errorf("%s: room is %d bytes at most", item, MaxTunnelRoom)
	}
	return nil
}

func tunnelBound(item, bound string) error {
	switch {
	case len(bound) > MaxTunnelBound:
		return fmt.Errorf("%s: bound is %d bytes at most", item, MaxTunnelBound)
	case !utf8.ValidString(bound):
		return fmt.Errorf("%s: bound is UTF-8", item)
	}
	for _, r := range bound {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s: bound has a control character", item)
		}
	}
	return nil
}

func tunnelMsg(item, msg string) error {
	switch {
	case len(msg) > MaxTunnelMsg:
		return fmt.Errorf("%s: msg is %d bytes at most", item, MaxTunnelMsg)
	case !utf8.ValidString(msg):
		return fmt.Errorf("%s: msg is UTF-8", item)
	}
	return nil
}

// TunnelRoutes reads a VPN's routes (ParamRoutes): 1 to MaxTunnelRoutes
// networks as CIDRs, IPv4 or IPv6 (10.0.0.0/24, fd00:1::/64), each a network
// (no host bits: 10.0.0.5/24 is refused, naming 10.0.0.0/24), none twice. A
// default route (0.0.0.0/0, ::/0) is refused, as are loopback, link-local,
// multicast and unspecified networks, and an IPv4 one written as IPv6: a
// route the client would take the machine's own traffic into, or one no
// minion's network has.
func TunnelRoutes(routes []string) ([]netip.Prefix, error) {
	switch {
	case len(routes) == 0:
		return nil, errors.New("routes: a network at least, as a CIDR (10.0.0.0/24)")
	case len(routes) > MaxTunnelRoutes:
		return nil, fmt.Errorf("routes: %d at most", MaxTunnelRoutes)
	}
	out := make([]netip.Prefix, 0, len(routes))
	for _, r := range routes {
		p, err := netip.ParsePrefix(strings.TrimSpace(r))
		if err != nil {
			return nil, fmt.Errorf("routes: %q is not a network as a CIDR (10.0.0.0/24)", r)
		}
		if err := tunnelRoute(p); err != nil {
			return nil, fmt.Errorf("routes: %s %w", p, err)
		}
		if slices.Contains(out, p) {
			return nil, fmt.Errorf("routes: %s twice", p)
		}
		out = append(out, p)
	}
	return out, nil
}

// tunnelRoute says what is wrong with a route, as the end of a sentence.
func tunnelRoute(p netip.Prefix) error {
	a := p.Addr()
	switch {
	case a.Is4In6():
		return errors.New("is an IPv4 network written as IPv6: write it as IPv4")
	case p.Bits() == 0:
		return errors.New("is a default route: the client's own link to core would go into the tunnel")
	case p.Masked() != p:
		return fmt.Errorf("has host bits: the network is %s", p.Masked())
	case a.IsUnspecified(), a.IsLoopback(), a.IsLinkLocalUnicast(), a.IsMulticast(), a.IsLinkLocalMulticast(),
		a.IsInterfaceLocalMulticast():
		return errors.New("is no network a minion's host reaches: loopback, link-local, multicast or unspecified")
	}
	for _, own := range ownNetworks {
		if own.Overlaps(p) {
			return fmt.Errorf("holds %s: loopback, link-local or multicast addresses, the machine's own", own)
		}
	}
	return nil
}

// ownNetworks are what a route may not hold: each machine's own (this
// network, loopback, link-local, multicast and the reserved rest).
var ownNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("::/127"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

// TunnelRouted reports whether addr is in one of routes: an IPv4 address
// written as IPv6 (::ffff:10.0.0.5) as its IPv4 one.
func TunnelRouted(routes []netip.Prefix, addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range routes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
