package protocol

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"reflect"

	"github.com/fxamacker/cbor/v2"
)

// Minion messages (docs: contracts/minion-messages/): what a minion and
// core say inside a sealed frame, one CBOR map each. A minion message goes
// minion → core, a core message core → minion; each carries an id when it
// starts an exchange or re when it answers one, and items.
//
// Every key of a message, of its items and of the structures inside them
// (a sleep, a listing piece and its entries, a file offer, stage keys, the
// data of the results this package defines) is a small unsigned integer,
// and so are item types, err codes and the closed sets of values (an
// integrity level, a machine id's source, an entry's type, a listing's
// error). A task names its command by the number the build schema gives it
// (BuildCommand.Op) and its args by their params' numbers (FieldSpec.Num).
// The registry is the cbor tags below (key 0 of an item is its type, its
// fields count from 1) and the docs' Wire format page. A number is never
// reused for something else. What is the factory's own (the data of a
// result it shapes, an x) keeps text keys.

// MinionMessageV3 is the v of both formats: numbered keys, values and
// commands. v 1 and 2 are no longer taken.
const MinionMessageV3 = 3

// Limits a reader enforces before it trusts a length. A message carries at
// most MaxMinionMessageItems items (ValidateMessageHead); an array or map
// inside one (a result's data: an ls of a big directory) at most
// MaxMinionNestedElements, the message's size bounding them anyway.
const (
	MaxMinionMessageSize    = 768 << 10
	MaxMinionMessageItems   = 256
	MaxMinionNestedElements = 1 << 16
	maxMinionNesting        = 16
)

// Item types: an item's key 0. 0 is none.
const (
	ItemStage         = 1
	ItemStageResponse = 2
	ItemHello         = 3
	ItemHelloResponse = 4
	ItemSleepUpdate   = 5
	// ItemRehello: core asks the minion for a hello (core → minion). A
	// bind-call minion's first call carries one, under its build id.
	ItemRehello  = 6
	ItemGetTasks = 7
	ItemTask     = 8
	ItemCancel   = 9
	ItemResult   = 10
	ItemAck      = 11
	ItemChunk    = 12
	ItemErr      = 13
	// ItemConnUpdate: the minion moved to another of its connections.
	ItemConnUpdate = 14
	// ItemResume: core asks the minion to go on with a task, giving back
	// the ctx of its latest part (core → minion). A minion that keeps
	// nothing between messages (a bind-call page) carries a long task (a
	// walk) across calls this way.
	ItemResume = 15
	// ItemPoll: core tells a minion that starts its exchanges to come back
	// sooner than its schedule, within PollItem.Within (core → minion):
	// something of its may go on any moment (a stream it holds whose
	// downloader or uploader is there).
	ItemPoll = 16
	// ItemMaxTasks: how many tasks the minion runs at once (MaxTasksItem):
	// core sets it (core → minion), the minion says what it is now
	// (minion → core).
	ItemMaxTasks = 17
	// ItemFeedback: a warning or an error of the minion's, for its
	// operators (FeedbackItem; minion → core).
	ItemFeedback = 18
	// ItemReack: core asks the minion which of the tasks it names it still
	// has (ReackItem; core → minion): once the minion is back over a new
	// connection that may not be the one its tasks ran over, or as a new
	// process (a claim).
	ItemReack = 19
	// ItemIdentity: who the session's tasks, or a task, run as when not
	// the process's own (IdentityItem; minion → core).
	ItemIdentity = 20
	// Tunnels (tunnels.go): ItemTunnel opens a stream of a tunnel task
	// (TunnelItem; core → minion, or minion → core in a reverse port
	// forward), ItemTunnelReply answers it (TunnelReplyItem; the other
	// way); ItemTunnelData, ItemTunnelAck, ItemTunnelClose and
	// ItemTunnelDatagram go both ways; ItemTunnelListen says a reverse port
	// forward's listener is up (TunnelListenItem; minion → core);
	// ItemTunnelCtl says what a stream carries besides bytes (TunnelCtlItem,
	// both ways: a terminal's size, a signal, an exit code, who came).
	ItemTunnel         = 21
	ItemTunnelReply    = 22
	ItemTunnelData     = 23
	ItemTunnelAck      = 24
	ItemTunnelClose    = 25
	ItemTunnelDatagram = 26
	ItemTunnelListen   = 27
	ItemTunnelCtl      = 28
	// ItemDelegate: one step of what a delegate carries for the minions it
	// serves (DelegateItem; both ways, delegation.go).
	ItemDelegate = 29
	// ItemPacked: an item deflated (PackedItem; both ways,
	// compression.go).
	ItemPacked = 30
	// ItemConnectionUpdate: the minion's connections changed, the whole
	// list again (ConnectionUpdateItem; minion → core).
	ItemConnectionUpdate = 31
	// ItemMedia: a frame of a media stream's track (MediaItem; minion →
	// core, media.go).
	ItemMedia = 32
	// ItemCommandUpdate: the minion's loaded commands changed, the full op
	// list again (CommandUpdateItem; minion → core, dynamic_commands.go).
	ItemCommandUpdate = 33
	// ItemCommandCtl: core asks the minion to add or remove commands, with
	// any factory payload (CommandCtlItem; core → minion, dynamic_commands.go).
	ItemCommandCtl = 34
)

// itemNames are the item types' names, for people (logs, docs).
var itemNames = map[int]string{
	ItemStage: "stage", ItemStageResponse: "stage_response", ItemHello: "hello",
	ItemHelloResponse: "hello_response", ItemSleepUpdate: "sleep_update", ItemRehello: "rehello",
	ItemGetTasks: "get_tasks", ItemTask: "task", ItemCancel: "cancel", ItemResult: "result",
	ItemAck: "ack", ItemChunk: "chunk", ItemErr: "err", ItemConnUpdate: "conn_update", ItemResume: "resume",
	ItemPoll: "poll", ItemMaxTasks: "max_tasks", ItemFeedback: "feedback", ItemReack: "reack",
	ItemIdentity: "identity", ItemTunnel: "tunnel", ItemTunnelReply: "tunnel_reply", ItemTunnelData: "tunnel_data",
	ItemTunnelAck: "tunnel_ack", ItemTunnelClose: "tunnel_close", ItemTunnelDatagram: "tunnel_datagram",
	ItemTunnelListen: "tunnel_listen", ItemTunnelCtl: "tunnel_ctl", ItemDelegate: "delegate", ItemPacked: "packed",
	ItemConnectionUpdate: "connection_update", ItemMedia: "media",
	ItemCommandUpdate: "command_update", ItemCommandCtl: "command_ctl",
}

// ItemName is an item type's name, for people: "item 42" for one it does
// not know.
func ItemName(t int) string {
	if n, ok := itemNames[t]; ok {
		return n
	}
	return fmt.Sprintf("item %d", t)
}

// MinionMessage is a message minion → core.
type MinionMessage struct {
	V     int               `cbor:"0,keyasint"`
	ID    []byte            `cbor:"1,keyasint,omitempty"`
	Re    []byte            `cbor:"2,keyasint,omitempty"`
	Items []cbor.RawMessage `cbor:"3,keyasint,omitempty"`
}

// CoreMessage is a message core → minion. At is core's clock when it
// started the exchange (unix seconds), on every message core starts (with
// ID): a minion that cannot remember message ids (a bind-call page) refuses
// one too old, a replay, with ErrItemStale.
type CoreMessage struct {
	V     int               `cbor:"0,keyasint"`
	ID    []byte            `cbor:"1,keyasint,omitempty"`
	Re    []byte            `cbor:"2,keyasint,omitempty"`
	Items []cbor.RawMessage `cbor:"3,keyasint,omitempty"`
	At    uint64            `cbor:"4,keyasint,omitempty"`
}

// StaleWindow is how far a core message's At may be from a minion's clock
// before a minion that checks it refuses the message as stale (a replay, or
// clocks that disagree): the recommendation, the minion's to apply.
const StaleWindow = 10 * 60 // seconds

// StageItem is a minion's first message: its RSA public key (DER
// SubjectPublicKeyInfo) and a random correlation id.
type StageItem struct {
	T    int    `cbor:"0,keyasint"`
	Key  []byte `cbor:"1,keyasint"`
	Corr []byte `cbor:"2,keyasint"`
}

// StageResponseItem is core's answer to a stage: the temporary id (16 raw
// UUID bytes) to send the next message under, new keys for the build's
// suite encrypted to the minion's key (EncryptStageKeys), and the stage's
// correlation id.
type StageResponseItem struct {
	T    int    `cbor:"0,keyasint"`
	TID  []byte `cbor:"1,keyasint"`
	Keys []byte `cbor:"2,keyasint"`
	Corr []byte `cbor:"3,keyasint"`
}

// HelloItem is the minion's host and process: it opens a session, and
// under a session id it replaces what the session recorded (a rehello).
// OS and Arch are required, in Go's names, as build platforms have them.
// PID is the minion's process, 0 for a minion with none of its own (one a
// channel acts as, say). X holds the factory's own fields.
type HelloItem struct {
	T    int    `cbor:"0,keyasint"`
	PID  uint64 `cbor:"1,keyasint"`
	OS   string `cbor:"2,keyasint"`
	Arch string `cbor:"3,keyasint"`
	Host string `cbor:"4,keyasint,omitempty"`
	// User, Domain and Integrity are the process's own identity, and only
	// that: who its work runs as instead (a token, a become) is an
	// IdentityItem's.
	User   string `cbor:"5,keyasint,omitempty"`
	Domain string `cbor:"6,keyasint,omitempty"`
	Proc   string `cbor:"7,keyasint,omitempty"`
	// Integrity is one of the Integrity levels; 0 when the minion does not
	// say.
	Integrity int `cbor:"8,keyasint,omitempty"`
	// Addrs are the host's IP addresses, raw: 4 bytes or 16.
	Addrs   []net.IP `cbor:"9,keyasint,omitempty"`
	Version string   `cbor:"10,keyasint,omitempty"`
	// MachineSource and MachineValue tell apart machines with the same
	// host and user (machine_id.go): where the value came from (one of the
	// Machine sources) and the value. MachineID joins them as core keeps
	// them.
	MachineSource int            `cbor:"11,keyasint,omitempty"`
	MachineValue  string         `cbor:"15,keyasint,omitempty"`
	X             map[string]any `cbor:"12,keyasint,omitempty"`
	// SID is the persisted session the minion claims, raw bytes; nil for a
	// new session.
	SID []byte `cbor:"13,keyasint,omitempty"`
	// Sleep is the check-in schedule the minion starts with; nil when it
	// does not say.
	Sleep *Sleep `cbor:"14,keyasint,omitempty"`
	// Conn is the connection the minion says hello through: its place in
	// its connections, from 1: Connections when the hello says them, else
	// the build's (BuildRequest.Connections). 0 when it does not say.
	Conn uint64 `cbor:"16,keyasint,omitempty"`
	// MaxTasks is how many tasks the minion runs at once as it starts; nil
	// when it does not say. Any minion may say it (one that runs a task at
	// a time: 1); one whose factory declares BuildSchema.MaxTasks takes
	// core's MaxTasksItem too, and must say it.
	MaxTasks *uint64 `cbor:"17,keyasint,omitempty"`
	// Connections are the minion's connections, in the order it tries
	// them, when it says them: core uses them for the session in place of
	// the build's. Nil: the build's.
	Connections []HelloConnection `cbor:"18,keyasint,omitempty"`
	// RoundtripTime is the round trip the minion measured on its latest
	// exchange before the hello, in milliseconds: from sending a message to
	// core to the reply that answers it. nil when it has none to say (no
	// exchange yet, or a bind-call minion, which only answers); 0 is a
	// round trip under a millisecond.
	RoundtripTime *uint64 `cbor:"19,keyasint,omitempty"`
	// Ops are the commands the minion currently holds, by op in its build
	// schema (1 to MaxCommandNumber, unique, MaxBuildCommands at most;
	// dynamic_commands.go): core uses them for the session in place of the
	// build's commands. nil: the build's; non-nil empty slice: none loaded.
	Ops *[]uint64 `cbor:"20,keyasint,omitempty"`
}

// HelloConnection is one of a hello's connections: a build's connection
// (BuildConnection) in numbered form, params and values by their fields'
// numbers.
type HelloConnection struct {
	Channel string `cbor:"1,keyasint"`
	Kind    string `cbor:"2,keyasint"`
	// 3 was its name: a session's connections have none, its place says it.
	Version    uint64                   `cbor:"4,keyasint,omitempty"`
	Params     map[uint64]any           `cbor:"5,keyasint,omitempty"`
	Values     map[uint64]any           `cbor:"6,keyasint,omitempty"`
	Failover   *HelloConnectionFailover `cbor:"7,keyasint,omitempty"`
	MaxMessage uint64                   `cbor:"8,keyasint,omitempty"`
}

// HelloConnectionFailover is a hello connection's own failover settings
// (ConnectionFailover).
type HelloConnectionFailover struct {
	Auto      *bool  `cbor:"1,keyasint,omitempty"`
	FailAfter uint64 `cbor:"2,keyasint,omitempty"`
}

// Validate checks a hello connection's shape: a channel, a known kind, a
// max_message within the protocol's. Whether core knows the channel and it
// carries the kind is core's to check.
func (c HelloConnection) Validate() error {
	switch c.Kind {
	case KindReverseCall, KindReversePersistent, KindBindCall, KindBindPersistent:
	default:
		return fmt.Errorf("connection kind %q is not one", c.Kind)
	}
	switch {
	case c.Channel == "":
		return errors.New("a connection's channel is required")
	case c.MaxMessage > MaxMinionMessageSize:
		return fmt.Errorf("a connection's max_message is %d at most", MaxMinionMessageSize)
	}
	return nil
}

// Sleep is a minion's check-in schedule: Interval milliseconds between
// check-ins, spread by Jitter percent of it either way; an interval of 0 is
// no wait, the next check-in as soon as the last one ends. Core marks a
// session late once a check-in is overdue by it.
type Sleep struct {
	Interval uint64 `cbor:"1,keyasint"`
	Jitter   uint64 `cbor:"2,keyasint"`
}

// Validate refuses a jitter over 100. Any interval is taken, 0 too.
func (s Sleep) Validate() error {
	if s.Jitter > 100 {
		return errors.New("sleep: jitter is 0 to 100 percent")
	}
	return nil
}

// SleepUpdateItem says the minion's check-in schedule changed.
type SleepUpdateItem struct {
	T        int    `cbor:"0,keyasint"`
	Interval uint64 `cbor:"1,keyasint"`
	Jitter   uint64 `cbor:"2,keyasint"`
}

// Sleep is the schedule the item says.
func (u SleepUpdateItem) Sleep() Sleep { return Sleep{Interval: u.Interval, Jitter: u.Jitter} }

// MaxConnReason caps a conn_update's reason, in bytes.
const MaxConnReason = 256

// ConnUpdateItem says the minion moved to another of its connections,
// whatever moved it (an operator's switch_connection, a fallback after
// failures, its own logic): Conn is the connection's place in the build's
// connections, from 1, as a hello's; Reason, optional, why ("fell back
// after 5 failures"). The message carrying it goes over the new
// connection.
type ConnUpdateItem struct {
	T      int    `cbor:"0,keyasint"`
	Conn   uint64 `cbor:"1,keyasint"`
	Reason string `cbor:"2,keyasint,omitempty"`
}

// Validate refuses a place of 0 and a reason over MaxConnReason.
func (u ConnUpdateItem) Validate() error {
	switch {
	case u.Conn == 0:
		return errors.New("conn_update: conn is a place from 1")
	case len(u.Reason) > MaxConnReason:
		return fmt.Errorf("conn_update: reason longer than %d bytes", MaxConnReason)
	}
	return nil
}

// Integrity levels a hello may say: Windows' integrity levels, or root and
// user elsewhere.
const (
	IntegrityLow    = 1
	IntegrityMedium = 2
	IntegrityHigh   = 3
	IntegritySystem = 4
	IntegrityRoot   = 5
	IntegrityUser   = 6
)

// integrityNames are the levels' names, as core keeps and shows them.
var integrityNames = map[int]string{
	IntegrityLow: "low", IntegrityMedium: "medium", IntegrityHigh: "high", IntegritySystem: "system",
	IntegrityRoot: "root", IntegrityUser: "user",
}

// IntegrityName is a level's name: "" for none, "level 7" for one this
// version does not know.
func IntegrityName(level int) string {
	if level == 0 {
		return ""
	}
	if n, ok := integrityNames[level]; ok {
		return n
	}
	return fmt.Sprintf("level %d", level)
}

// MachineID is the hello's machine id as core keeps it, "<source>:<value>"
// (MachineID in machine_id.go); "" when the hello has none.
func (h HelloItem) MachineID() string {
	if h.MachineValue == "" {
		return ""
	}
	return MachineID(h.MachineSource, h.MachineValue)
}

// AddrStrings are the hello's addresses as text.
func (h HelloItem) AddrStrings() []string {
	if len(h.Addrs) == 0 {
		return nil
	}
	out := make([]string, len(h.Addrs))
	for i, a := range h.Addrs {
		out[i] = a.String()
	}
	return out
}

// Validate checks the required fields, the addresses and the machine id. An
// integrity level or machine source this version does not know is taken:
// core shows its number.
func (h HelloItem) Validate() error {
	switch {
	case h.OS == "":
		return errors.New("hello: os is required")
	case h.Arch == "":
		return errors.New("hello: arch is required")
	case h.Integrity < 0:
		return errors.New("hello: integrity is a level")
	case h.SID != nil && len(h.SID) != 16:
		return errors.New("hello: sid is 16 bytes")
	case (h.MachineValue == "") != (h.MachineSource == 0), h.MachineSource < 0:
		return errors.New("hello: a machine id is a source and a value")
	case h.MachineValue != "" && ValidateMachineID(h.MachineID()) != nil:
		return fmt.Errorf("hello: %w", ValidateMachineID(h.MachineID()))
	case h.MaxTasks != nil && *h.MaxTasks > MaxTasksLimit:
		return fmt.Errorf("hello: max_tasks is %d at most", MaxTasksLimit)
	case h.Connections != nil && len(h.Connections) == 0:
		return errors.New("hello: connections, when said, are one at least")
	case len(h.Connections) > 0 && h.Conn > uint64(len(h.Connections)):
		return errors.New("hello: conn is past its connections")
	}
	if err := validateConnections(h.Connections); err != nil {
		return fmt.Errorf("hello: %w", err)
	}
	if h.Sleep != nil {
		if err := h.Sleep.Validate(); err != nil {
			return err
		}
	}
	if h.Ops != nil {
		if err := validateMinionOps(*h.Ops); err != nil {
			return fmt.Errorf("hello: %w", err)
		}
	}
	for _, a := range h.Addrs {
		if len(a) != net.IPv4len && len(a) != net.IPv6len {
			return errors.New("hello: an address is 4 bytes or 16")
		}
	}
	return nil
}

// validateConnections checks a list of a minion's connections: each one's
// shape.
func validateConnections(conns []HelloConnection) error {
	for _, c := range conns {
		if err := c.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// ConnectionUpdateItem says the minion's connections again, whenever they
// change (minion → core), as a hello's Connections: core replaces the
// session's with them. The connection in use keeps its place. Removed is
// the place, in the list before, of a connection the minion took out
// (remove_connection): the ones after it moved up, and core moves the
// names it keeps and the place in use with them. 0: none taken out.
type ConnectionUpdateItem struct {
	T           int               `cbor:"0,keyasint"`
	Connections []HelloConnection `cbor:"1,keyasint"`
	Removed     uint64            `cbor:"2,keyasint,omitempty"`
}

// Validate checks the list: one connection at least, each as a hello's.
func (u ConnectionUpdateItem) Validate() error {
	if len(u.Connections) == 0 {
		return errors.New("connection_update: connections are one at least")
	}
	if err := validateConnections(u.Connections); err != nil {
		return fmt.Errorf("connection_update: %w", err)
	}
	// A place in the list before: one longer than this one.
	if u.Removed > uint64(len(u.Connections))+1 {
		return fmt.Errorf("connection_update: removed %d is past the %d connections it had", u.Removed, len(u.Connections)+1)
	}
	return nil
}

// HelloResponseItem is core's answer to a hello: the session id (raw bytes)
// and optional factory-defined data bytes from factory.hello (hello_hook.go).
type HelloResponseItem struct {
	T    int    `cbor:"0,keyasint"`
	SID  []byte `cbor:"1,keyasint"`
	Data []byte `cbor:"2,keyasint,omitempty"`
}

// Validate checks a HelloResponseItem's session id and optional data size.
func (r HelloResponseItem) Validate() error {
	switch {
	case len(r.SID) != 16:
		return errors.New("hello_response: sid is 16 bytes")
	case len(r.Data) > MaxHelloResponseData:
		return fmt.Errorf("hello_response: data is %d bytes at most", MaxHelloResponseData)
	}
	return nil
}

// RehelloItem asks the minion for a hello (core → minion): it answers
// with one, as under the id the request came (a bind-call minion's first
// call, under its build id, opens its session this way).
type RehelloItem struct {
	T int `cbor:"0,keyasint"`
}

// GetTasksItem says the minion takes new tasks, and how many at most: nil
// for no limit of the minion's. A message without one takes none. Through a
// call, Max bounds the tasks in that reply; on a persistent connection it is
// a standing allowance, the tasks core keeps unfinished, until the next
// get_tasks. Max 0 takes none for now: a minion pauses with it.
type GetTasksItem struct {
	T   int     `cbor:"0,keyasint"`
	Max *uint64 `cbor:"1,keyasint,omitempty"`
}

// Validate takes any max: 0 is a pause.
func (g GetTasksItem) Validate() error { return nil }

// TaskItem is a command for the minion to run (core → minion): Task is its
// id (16 random bytes), Cmd the number the build schema gives the command
// (BuildCommand.Op), Args its params' values by their numbers
// (FieldSpec.Num), defaults filled in by core.
type TaskItem struct {
	T    int    `cbor:"0,keyasint"`
	Task []byte `cbor:"1,keyasint"`
	Cmd  uint64 `cbor:"2,keyasint"`
	Args Args   `cbor:"3,keyasint,omitempty"`
}

// Args are a task's args: its params' numbers (FieldSpec.Num) to their
// values (WireArgs). A file or stream param's value is a FileOffer, a
// credential param's a Credential (a credential_list's a list of them),
// numbered keys as every protocol map has: decoded, it stays the CBOR it
// came as (a cbor.RawMessage), which ArgFile and ArgCredential read.
type Args map[uint64]any

// UnmarshalCBOR decodes args, keeping an integer-keyed map as it came.
func (a *Args) UnmarshalCBOR(data []byte) error {
	var raw map[uint64]cbor.RawMessage
	if err := cborDec.Unmarshal(data, &raw); err != nil {
		return err
	}
	if raw == nil {
		*a = nil
		return nil
	}
	out := make(Args, len(raw))
	for k, v := range raw {
		if isIntKeyedMap(v) || isIntKeyedMapList(v) {
			out[k] = v
			continue
		}
		var x any
		if err := cborDec.Unmarshal(v, &x); err != nil {
			return fmt.Errorf("arg %d: %w", k, err)
		}
		out[k] = x
	}
	*a = out
	return nil
}

// isIntKeyedMapList reports whether b is a CBOR array whose first item is an
// integer-keyed map (a credential_list's credentials).
func isIntKeyedMapList(b []byte) bool {
	if len(b) == 0 || b[0]>>5 != 4 {
		return false
	}
	head := map[byte]int{24: 2, 25: 3, 26: 5, 27: 9}[b[0]&0x1f]
	if b[0]&0x1f < 24 {
		head = 1
	}
	return head > 0 && len(b) > head && isIntKeyedMap(b[head:])
}

// isIntKeyedMap reports whether b is a CBOR map whose first key is an
// unsigned integer.
func isIntKeyedMap(b []byte) bool {
	if !isCBORMap(b) {
		return false
	}
	head := map[byte]int{24: 2, 25: 3, 26: 5, 27: 9}[b[0]&0x1f]
	if b[0]&0x1f < 24 {
		head = 1
	}
	return head > 0 && len(b) > head && b[head]>>5 == 0
}

// Validate checks the task id and the command's number.
func (t TaskItem) Validate() error {
	switch {
	case len(t.Task) != 16:
		return errors.New("task: task is 16 bytes")
	case t.Cmd == 0:
		return errors.New("task: cmd is a command's number, at least 1")
	}
	return nil
}

// CancelItem asks the minion to stop a task (core → minion). The minion
// still sends the task's final result.
type CancelItem struct {
	T    int    `cbor:"0,keyasint"`
	Task []byte `cbor:"1,keyasint"`
	// Ctx is the ctx of the task's latest part, when it said one: a minion
	// that keeps nothing finds there what it needs to end the task.
	Ctx []byte `cbor:"2,keyasint,omitempty"`
}

// Validate checks the task id.
func (c CancelItem) Validate() error {
	switch {
	case len(c.Task) != 16:
		return errors.New("cancel: task is 16 bytes")
	case len(c.Ctx) > MaxTransferCtx:
		return fmt.Errorf("cancel: ctx is %d bytes at most", MaxTransferCtx)
	}
	return nil
}

// ResumeItem asks the minion to go on with a task (core → minion): Ctx is
// the ctx its latest part said, where the task stands as the minion wrote
// it. Core sends it in answer to such a part, and again (a bind-call page)
// while the task runs, until a part says done.
type ResumeItem struct {
	T    int    `cbor:"0,keyasint"`
	Task []byte `cbor:"1,keyasint"`
	Ctx  []byte `cbor:"2,keyasint"`
}

// ReackItem asks the minion which of Tasks it still has (core → minion),
// as far as core knows tasks it runs: one whose process restarted has none
// of its earlier ones, and a channel acting as the minion loses those that
// ran inside a connection that went. The minion answers in its next
// message: an ack naming those it has (running, or ended with an end core
// has not had), and an err unknown_task naming each it does not, which
// core ends. One that does not take the item answers unknown_item, and core
// knows no more than before.
type ReackItem struct {
	T     int      `cbor:"0,keyasint"`
	Tasks [][]byte `cbor:"1,keyasint"`
}

// MaxReackTasks bounds a reack's tasks.
const MaxReackTasks = 256

// Validate checks the tasks: 1 to MaxReackTasks ids of 16 bytes.
func (r ReackItem) Validate() error {
	if len(r.Tasks) == 0 || len(r.Tasks) > MaxReackTasks {
		return fmt.Errorf("reack: 1 to %d tasks", MaxReackTasks)
	}
	for _, t := range r.Tasks {
		if len(t) != 16 {
			return errors.New("reack: a task is 16 bytes")
		}
	}
	return nil
}

// Validate checks the task id and the ctx.
func (r ResumeItem) Validate() error {
	switch {
	case len(r.Task) != 16:
		return errors.New("resume: task is 16 bytes")
	case len(r.Ctx) == 0 || len(r.Ctx) > MaxTransferCtx:
		return fmt.Errorf("resume: ctx is 1 to %d bytes", MaxTransferCtx)
	}
	return nil
}

// ResultItem is one part of a task's output (minion → core), Seq 0, 1, 2…;
// the last has Done, and OK with it. Out is output as raw bytes in the
// host's own encoding, Data structured output in the command's own shape
// (each part's adds to the earlier parts'), Err what went wrong, Exit the
// exit code of the process the task ran, on the done part only.
type ResultItem struct {
	T    int    `cbor:"0,keyasint"`
	Task []byte `cbor:"1,keyasint"`
	Seq  uint64 `cbor:"2,keyasint"`
	Done bool   `cbor:"3,keyasint,omitempty"`
	OK   *bool  `cbor:"4,keyasint,omitempty"`
	Out  []byte `cbor:"5,keyasint,omitempty"`
	Err  string `cbor:"6,keyasint,omitempty"`
	// Data is the command's structured output, a CBOR map passed through
	// as it came: its shape is the command's result's
	// (task_results.go). ResultData encodes one.
	Data cbor.RawMessage `cbor:"7,keyasint,omitempty"`
	Exit *int64          `cbor:"8,keyasint,omitempty"`
	// Ls is what the task saw of the host's file system: listings, in
	// pieces (LsPiece), beside or instead of out and data.
	Ls []LsPiece `cbor:"9,keyasint,omitempty"`
	// Ctx, on a part that is not done, is where the task stands as the
	// minion writes it (MaxTransferCtx): core answers with a resume giving
	// it back, so a minion that keeps nothing goes on from there.
	Ctx []byte `cbor:"10,keyasint,omitempty"`
	// Reg is what the task saw of a Windows host's registry: registry
	// listings, in pieces (RegPieceWire), beside or instead of out and data.
	Reg []RegPieceWire `cbor:"11,keyasint,omitempty"`
}

// Validate checks the task id, and ok and exit against done.
func (r ResultItem) Validate() error {
	switch {
	case len(r.Task) != 16:
		return errors.New("result: task is 16 bytes")
	case r.Done && r.OK == nil:
		return errors.New("result: the done part says ok")
	case !r.Done && r.OK != nil:
		return errors.New("result: only the done part says ok")
	case !r.Done && r.Exit != nil:
		return errors.New("result: only the done part has an exit code")
	case len(r.Data) > 0 && !isCBORMap(r.Data):
		return errors.New("result: data is a map")
	case r.Done && r.Ctx != nil:
		return errors.New("result: the done part says no ctx: there is nothing to go on with")
	case len(r.Ctx) > MaxTransferCtx:
		return fmt.Errorf("result: ctx is %d bytes at most", MaxTransferCtx)
	}
	for _, p := range r.Ls {
		if err := p.Validate(); err != nil {
			return fmt.Errorf("result: %w", err)
		}
	}
	for _, p := range r.Reg {
		if err := p.Validate(); err != nil {
			return fmt.Errorf("result: %w", err)
		}
	}
	return nil
}

// AckItem says what its sender received: tasks (minion → core), or how far
// a file transfer got (Xfer with Next, the offset it has every byte before).
type AckItem struct {
	T     int      `cbor:"0,keyasint"`
	Tasks [][]byte `cbor:"1,keyasint,omitempty"`
	Xfer  []byte   `cbor:"2,keyasint,omitempty"`
	Next  *uint64  `cbor:"3,keyasint,omitempty"`
	// Hold, with Xfer: send nothing more of the transfer until an ack
	// without it (a stream waiting for its downloader; docs:
	// contracts/minion-messages.md, Streaming a file).
	Hold bool `cbor:"4,keyasint,omitempty"`
	// Ctx, with Xfer, is the transfer's ctx (MaxTransferCtx): a minion's ack
	// sets it, core's acks echo the last one the minion set.
	Ctx []byte `cbor:"5,keyasint,omitempty"`
}

// Validate checks the ids, and that a transfer comes with its offset.
func (a AckItem) Validate() error {
	for _, t := range a.Tasks {
		if len(t) != 16 {
			return errors.New("ack: a task is 16 bytes")
		}
	}
	switch {
	case (a.Xfer == nil) != (a.Next == nil):
		return errors.New("ack: xfer and next come together")
	case a.Xfer != nil && len(a.Xfer) != 16:
		return errors.New("ack: xfer is 16 bytes")
	case a.Next != nil && *a.Next > math.MaxInt64:
		return errors.New("ack: next overflows int64")
	case a.Hold && a.Xfer == nil:
		return errors.New("ack: hold comes with xfer")
	case a.Ctx != nil && a.Xfer == nil:
		return errors.New("ack: ctx comes with xfer")
	case len(a.Ctx) > MaxTransferCtx:
		return fmt.Errorf("ack: ctx is %d bytes at most", MaxTransferCtx)
	}
	return nil
}

// ErrItem reports a problem with a message or one of its items.
type ErrItem struct {
	T    int    `cbor:"0,keyasint"`
	Code int    `cbor:"1,keyasint"`
	Msg  string `cbor:"2,keyasint,omitempty"`
	Item *int   `cbor:"3,keyasint,omitempty"`
	// Task is the task an unknown_task names (16 bytes): core ends a task
	// its minion does not have, cancelled when it asked to stop it.
	Task []byte `cbor:"4,keyasint,omitempty"`
	// Ctx is the ctx of the item it is about (a chunk's, an ack's, a
	// result's: ItemCtx), echoed: a minion that keeps nothing between
	// messages finds there what to end or clean up (a partial file).
	Ctx []byte `cbor:"5,keyasint,omitempty"`
}

// Validate checks the task id and the ctx.
func (e ErrItem) Validate() error {
	switch {
	case e.Task != nil && len(e.Task) != 16:
		return errors.New("err: task is 16 bytes")
	case len(e.Ctx) > MaxTransferCtx:
		return fmt.Errorf("err: ctx is %d bytes at most", MaxTransferCtx)
	}
	return nil
}

// Error codes of ErrItem.
const (
	ErrItemBadMessage  = 1
	ErrItemUnknownItem = 2
	// ErrItemUnknownTask: a cancel, a reack (or a chunk) for a task the
	// minion does not have.
	ErrItemUnknownTask = 3
	ErrItemTooLarge    = 4
	// ErrItemSessionClosed: the session the message was sent under is
	// closed. The one code a minion starts over on.
	ErrItemSessionClosed = 5
	// ErrItemSessionReplaced: another process claimed the persisted session
	// the message was sent under. Start over without claiming it.
	ErrItemSessionReplaced = 6
	// ErrItemStale: a core message whose at is too far from the minion's
	// clock (StaleWindow): a replay, or clocks that disagree. msg says the
	// minion's time. Only a minion that checks at sends it.
	ErrItemStale = 7
)

// errCodeNames are the err codes' names, for people.
var errCodeNames = map[int]string{
	ErrItemBadMessage: "bad_message", ErrItemUnknownItem: "unknown_item", ErrItemUnknownTask: "unknown_task",
	ErrItemTooLarge: "too_large", ErrItemSessionClosed: "session_closed", ErrItemSessionReplaced: "session_replaced",
	ErrItemStale: "stale",
}

// ErrCodeName is an err code's name, for people: "code 42" for one it does
// not know.
func ErrCodeName(code int) string {
	if n, ok := errCodeNames[code]; ok {
		return n
	}
	return fmt.Sprintf("code %d", code)
}

// PollItem tells a minion that starts its exchanges to send its next
// message within Within milliseconds, sooner than its schedule would: core
// expects something of its to go on any moment (ItemPoll). It holds for
// that one wait; a minion that does not know it keeps its schedule.
type PollItem struct {
	T      int    `cbor:"0,keyasint"`
	Within uint64 `cbor:"1,keyasint"`
}

// MaxPollWithin is the longest a poll may say: a day.
const MaxPollWithin = 24 * 60 * 60 * 1000

// Validate checks the wait.
func (p PollItem) Validate() error {
	if p.Within > MaxPollWithin {
		return fmt.Errorf("poll: within is %d ms at most", MaxPollWithin)
	}
	return nil
}

// ItemCtx is the ctx a minion's item carries (a chunk's, an ack's, a
// result's), nil for none or an item that carries none: what core echoes
// on an err about it.
func ItemCtx(item cbor.RawMessage) []byte {
	// Only the ctx key is read: the rest of the item (a chunk's data) is
	// skipped, not decoded or copied.
	var ctx []byte
	var err error
	switch ItemType(item) {
	case ItemChunk:
		var c struct {
			Ctx []byte `cbor:"8,keyasint"`
		}
		err = cborDec.Unmarshal(item, &c)
		ctx = c.Ctx
	case ItemAck:
		var c struct {
			Ctx []byte `cbor:"5,keyasint"`
		}
		err = cborDec.Unmarshal(item, &c)
		ctx = c.Ctx
	case ItemResult:
		var c struct {
			Ctx []byte `cbor:"10,keyasint"`
		}
		err = cborDec.Unmarshal(item, &c)
		ctx = c.Ctx
	default:
		return nil
	}
	if err != nil || len(ctx) > MaxTransferCtx {
		return nil
	}
	return ctx
}

// StageKeySize is the RSA key size a stage's key must have.
const StageKeySize = 2048

var (
	cborEnc cbor.EncMode
	cborDec cbor.DecMode
)

// onlyFalseTrueNull refuses every simple value but false, true and null
// (20, 21, 22): undefined (23) and the unassigned ones are not in the
// formats' subset. 24 to 31 are not well-formed, refused anyway.
var onlyFalseTrueNull = func() *cbor.SimpleValueRegistry {
	var refuse []func(*cbor.SimpleValueRegistry) error
	for v := range 256 {
		if v < 20 || v == 23 || v >= 32 {
			refuse = append(refuse, cbor.WithRejectedSimpleValue(cbor.SimpleValue(v)))
		}
	}
	r, err := cbor.NewSimpleValueRegistryFromDefaults(refuse...)
	if err != nil {
		panic(err)
	}
	return r
}()

func init() {
	var err error
	// Preferred serialization: the shortest form of every integer, float
	// and length.
	if cborEnc, err = (cbor.EncOptions{
		Sort: cbor.SortNone, ShortestFloat: cbor.ShortestFloat16, IndefLength: cbor.IndefLengthForbidden,
		TagsMd: cbor.TagsForbidden,
	}).EncMode(); err != nil {
		panic(err)
	}
	// The subset both sides accept: keys once each, definite lengths, no
	// tags, no simple values but false, true and null, and limits checked
	// before a length is trusted.
	if cborDec, err = (cbor.DecOptions{
		SimpleValues:     onlyFalseTrueNull,
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		TagsMd:           cbor.TagsForbidden,
		MaxNestedLevels:  maxMinionNesting,
		MaxArrayElements: MaxMinionNestedElements,
		MaxMapPairs:      MaxMinionNestedElements,
		UTF8:             cbor.UTF8RejectInvalid,
		// Maps decoded into any (a hello's x) are map[string]any, so they
		// store and print as JSON objects; a key that is not text fails.
		DefaultMapType: reflect.TypeOf(map[string]any(nil)),
	}).DecMode(); err != nil {
		panic(err)
	}
}

// MarshalCBOR encodes v as the formats require.
func MarshalCBOR(v any) ([]byte, error) { return cborEnc.Marshal(v) }

// UnmarshalCBOR decodes data into v with the formats' rules and limits.
func UnmarshalCBOR(data []byte, v any) error {
	if len(data) > MaxMinionMessageSize {
		return fmt.Errorf("message of %d bytes is over %d", len(data), MaxMinionMessageSize)
	}
	return cborDec.Unmarshal(data, v)
}

// ItemType is the type of an item (its key 0), 0 when it has none.
func ItemType(item cbor.RawMessage) int {
	if t, ok := fastItemType(item); ok {
		return t
	}
	var head struct {
		T int `cbor:"0,keyasint"`
	}
	if err := cborDec.Unmarshal(item, &head); err != nil {
		return 0
	}
	return head.T
}

// cborHeadVal reads one definite-length CBOR head: its major type, its
// argument and the head's length in bytes; false for an empty or truncated
// head, an indefinite length or a reserved additional info.
func cborHeadVal(b []byte) (major byte, val uint64, headLen int, ok bool) {
	if len(b) == 0 {
		return 0, 0, 0, false
	}
	major = b[0] >> 5
	ai := b[0] & 0x1f
	switch {
	case ai < 24:
		return major, uint64(ai), 1, true
	case ai == 24:
		if len(b) < 2 {
			return 0, 0, 0, false
		}
		return major, uint64(b[1]), 2, true
	case ai == 25:
		if len(b) < 3 {
			return 0, 0, 0, false
		}
		return major, uint64(binary.BigEndian.Uint16(b[1:3])), 3, true
	case ai == 26:
		if len(b) < 5 {
			return 0, 0, 0, false
		}
		return major, uint64(binary.BigEndian.Uint32(b[1:5])), 5, true
	case ai == 27:
		if len(b) < 9 {
			return 0, 0, 0, false
		}
		return major, binary.BigEndian.Uint64(b[1:9]), 9, true
	}
	return 0, 0, 0, false
}

// fastItemType reads an item's key 0 without allocating when the item is a
// flat CBOR map keyed by 0..63, checking the formats' rules (each key once,
// UTF-8 text, allowed simple values, no tags, no trailing bytes); ok is
// false when nested containers or wider keys need cborDec.
func fastItemType(b []byte) (int, bool) {
	major, pairs, pos, ok := cborHeadVal(b)
	if !ok || major != 5 {
		return 0, true
	}
	if pairs > 64 {
		return 0, false
	}
	var seen uint64
	t := 0
	for range pairs {
		kmaj, kval, klen, kok := cborHeadVal(b[pos:])
		if !kok {
			return 0, true
		}
		if kmaj != 0 || kval >= 64 {
			return 0, false
		}
		bit := uint64(1) << kval
		if seen&bit != 0 {
			return 0, true
		}
		seen |= bit
		pos += klen

		vmaj, vval, vlen, vok := cborHeadVal(b[pos:])
		if !vok {
			return 0, true
		}
		if kval == 0 {
			if vmaj != 0 || vval > math.MaxInt32 {
				return 0, false
			}
			t = int(vval)
			pos += vlen
			continue
		}
		switch vmaj {
		case 0, 1:
			pos += vlen
		case 2, 3:
			pos += vlen
			if vval > uint64(len(b)-pos) {
				return 0, true
			}
			pos += int(vval)
		case 4, 5:
			return 0, false
		case 6:
			return 0, true
		case 7:
			switch b[pos] & 0x1f {
			case 20, 21, 22, 25, 26, 27:
				pos += vlen
			default:
				return 0, true
			}
		}
	}
	if pos != len(b) {
		return 0, true
	}
	return t, true
}

// skipCBOR steps past one definite-length CBOR value within the formats'
// nesting and element bounds.
func skipCBOR(b []byte, depth int) (int, bool) {
	if depth > maxMinionNesting {
		return 0, false
	}
	major, val, pos, ok := cborHeadVal(b)
	if !ok {
		return 0, false
	}
	switch major {
	case 0, 1:
		return pos, true
	case 2, 3:
		if val > uint64(len(b)-pos) {
			return 0, false
		}
		return pos + int(val), true
	case 4:
		if val > MaxMinionNestedElements {
			return 0, false
		}
		for range val {
			n, ok := skipCBOR(b[pos:], depth+1)
			if !ok {
				return 0, false
			}
			pos += n
		}
		return pos, true
	case 5:
		if val > MaxMinionNestedElements {
			return 0, false
		}
		for range val {
			kn, kok := skipCBOR(b[pos:], depth+1)
			if !kok {
				return 0, false
			}
			pos += kn
			vn, vok := skipCBOR(b[pos:], depth+1)
			if !vok {
				return 0, false
			}
			pos += vn
		}
		return pos, true
	case 6:
		return 0, false
	case 7:
		switch b[0] & 0x1f {
		case 20, 21, 22, 25, 26, 27:
			return pos, true
		}
	}
	return 0, false
}

// NewMessageID is a fresh random message id.
func NewMessageID() []byte {
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return id
}

// ValidateBuildMessage checks a minion's message under its build id, which
// it sends before it has a session: one stage, or one hello, alone. Core
// takes nothing else there; the rest goes under the session id the
// hello_response gives. A bind-call page's answer to core's own rehello is
// not checked here: core takes its hello, then the rest of that answer
// under the session the hello opens.
func ValidateBuildMessage(items []cbor.RawMessage) error {
	if len(items) == 1 && (ItemType(items[0]) == ItemStage || ItemType(items[0]) == ItemHello) {
		return nil
	}
	return errors.New("under a build id the only item taken is one stage or one hello")
}

// ValidateMessageHead checks what every message has: v, exactly one of id
// and re (16 bytes), and at most MaxMinionMessageItems items.
func ValidateMessageHead(v int, id, re []byte, items int) error {
	switch {
	case v != MinionMessageV3:
		return fmt.Errorf("v must be %d", MinionMessageV3)
	case (id == nil) == (re == nil):
		return errors.New("a message has exactly one of id and re")
	case id != nil && len(id) != 16, re != nil && len(re) != 16:
		return errors.New("id and re are 16 bytes")
	case items > MaxMinionMessageItems:
		return fmt.Errorf("more than %d items", MaxMinionMessageItems)
	}
	return nil
}

// ParseStageKey reads a stage's key: an RSA public key of StageKeySize bits,
// DER SubjectPublicKeyInfo.
func ParseStageKey(der []byte) (*rsa.PublicKey, error) {
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("stage key: %w", err)
	}
	pub, ok := k.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() != StageKeySize {
		return nil, fmt.Errorf("stage key must be RSA-%d", StageKeySize)
	}
	return pub, nil
}

// EncryptStageKeys encrypts a suite's key material (as CBOR) to a minion's
// stage key, with RSA-OAEP and SHA-256.
func EncryptStageKeys(pub *rsa.PublicKey, material []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, material, nil)
}

// DecryptStageKeys undoes EncryptStageKeys with the minion's private key.
func DecryptStageKeys(priv *rsa.PrivateKey, ciphertext []byte) ([]byte, error) {
	return priv.Decrypt(rand.Reader, ciphertext, &rsa.OAEPOptions{Hash: crypto.SHA256})
}
