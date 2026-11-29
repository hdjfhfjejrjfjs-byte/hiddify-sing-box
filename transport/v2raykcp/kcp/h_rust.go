package kcp

import (
	"runtime"
	"sync"

	"github.com/sagernet/sing-box/hiddify/rustffi"
	"github.com/xtls/xray-core/common/buf"
)

type Command byte

const (
	CommandACK       Command = 0
	CommandData      Command = 1
	CommandTerminate Command = 2
	CommandPing      Command = 3
)

type SegmentOption byte

const (
	SegmentOptionClose SegmentOption = 1
)

type Segment interface {
	Release()
	Conversation() uint16
	Command() Command
	ByteSize() int32
	Serialize([]byte)
}

const (
	DataSegmentOverhead = 18
	ackNumberLimit      = 128
)

type rawWireSegment []byte

func (r rawWireSegment) Release()             {}
func (r rawWireSegment) Conversation() uint16 { return 0 }
func (r rawWireSegment) Command() Command     { return 0 }
func (r rawWireSegment) ByteSize() int32      { return int32(len(r)) }
func (r rawWireSegment) Serialize(b []byte)   { copy(b, r) }

type DataSegment struct {
	Conv        uint16
	Option      SegmentOption
	Timestamp   uint32
	Number      uint32
	SendingNext uint32

	payload *buf.Buffer
}

func NewDataSegment() *DataSegment {
	return new(DataSegment)
}

func (s *DataSegment) Conversation() uint16 { return s.Conv }
func (*DataSegment) Command() Command       { return CommandData }

func (s *DataSegment) Detach() *buf.Buffer {
	r := s.payload
	s.payload = nil
	return r
}

func (s *DataSegment) Data() *buf.Buffer {
	if s.payload == nil {
		s.payload = buf.New()
	}
	return s.payload
}

func (s *DataSegment) Serialize(b []byte) {
	var data []byte
	if s.payload != nil {
		data = s.payload.Bytes()
	}
	rustffi.KcpSerializeData(b, s.Conv, uint8(s.Option), s.Timestamp, s.Number, s.SendingNext, data)
}

func (s *DataSegment) ByteSize() int32 {
	if s.payload == nil {
		return DataSegmentOverhead
	}
	return DataSegmentOverhead + s.payload.Len()
}

func (s *DataSegment) Release() {
	s.payload.Release()
	s.payload = nil
}

type AckSegment struct {
	Conv            uint16
	Option          SegmentOption
	ReceivingWindow uint32
	ReceivingNext   uint32
	Timestamp       uint32
	NumberList      []uint32
	Limit           int
}

func NewAckSegment(limit int) *AckSegment {
	if limit <= 0 {
		limit = 1
	}
	if limit > ackNumberLimit {
		limit = ackNumberLimit
	}
	return &AckSegment{Limit: limit}
}

func (s *AckSegment) Conversation() uint16 { return s.Conv }
func (*AckSegment) Command() Command       { return CommandACK }

func (s *AckSegment) PutTimestamp(timestamp uint32) {
	if timestamp-s.Timestamp < 0x7FFFFFFF {
		s.Timestamp = timestamp
	}
}

func (s *AckSegment) PutNumber(number uint32) {
	s.NumberList = append(s.NumberList, number)
}

func (s *AckSegment) IsFull() bool {
	return len(s.NumberList) == s.Limit
}

func (s *AckSegment) IsEmpty() bool {
	return len(s.NumberList) == 0
}

func (s *AckSegment) ByteSize() int32 {
	return 17 + int32(len(s.NumberList)*4)
}

func (s *AckSegment) Serialize(b []byte) {
	rustffi.KcpSerializeAck(b, s.Conv, uint8(s.Option), s.ReceivingWindow, s.ReceivingNext, s.Timestamp, s.NumberList)
}

func (*AckSegment) Release() {}

type CmdOnlySegment struct {
	Conv          uint16
	Cmd           Command
	Option        SegmentOption
	SendingNext   uint32
	ReceivingNext uint32
	PeerRTO       uint32
}

func NewCmdOnlySegment() *CmdOnlySegment {
	return new(CmdOnlySegment)
}

func (s *CmdOnlySegment) Conversation() uint16 { return s.Conv }
func (s *CmdOnlySegment) Command() Command     { return s.Cmd }
func (*CmdOnlySegment) ByteSize() int32        { return 16 }

func (s *CmdOnlySegment) Serialize(b []byte) {
	rustffi.KcpSerializeCmd(b, s.Conv, uint8(s.Cmd), uint8(s.Option), s.SendingNext, s.ReceivingNext, s.PeerRTO)
}

func (*CmdOnlySegment) Release() {}

func ReadSegment(raw []byte) (Segment, []byte) {
	parsed, ok := rustffi.KcpParseSegment(raw)
	if !ok {
		return nil, nil
	}
	extra := raw[parsed.Consumed:]
	switch parsed.Kind {
	case 1:
		seg := NewDataSegment()
		seg.Conv = parsed.Conv
		seg.Option = SegmentOption(parsed.Option)
		seg.Timestamp = parsed.U32A
		seg.Number = parsed.U32B
		seg.SendingNext = parsed.U32C
		seg.Data().Clear()
		seg.Data().Write(parsed.Payload)
		return seg, extra
	case 2:
		seg := NewAckSegment(ackNumberLimit)
		seg.Conv = parsed.Conv
		seg.Option = SegmentOption(parsed.Option)
		seg.ReceivingWindow = parsed.U32A
		seg.ReceivingNext = parsed.U32B
		seg.Timestamp = parsed.U32C
		seg.NumberList = parsed.Numbers
		return seg, extra
	default:
		seg := NewCmdOnlySegment()
		seg.Conv = parsed.Conv
		seg.Cmd = Command(parsed.Cmd)
		seg.Option = SegmentOption(parsed.Option)
		seg.SendingNext = parsed.U32A
		seg.ReceivingNext = parsed.U32B
		seg.PeerRTO = parsed.U32C
		return seg, extra
	}
}

// --- Rust-Backed SendingWorker ---

type SendingWorker struct {
	sync.RWMutex
	conn   *Connection
	handle uintptr
}

func NewSendingWorker(kcp *Connection) *SendingWorker {
	h := rustffi.KcpSendNew(
		kcp.Config.GetSendingInFlightSize(),
		kcp.Config.GetSendingBufferSize(),
		kcp.Config.CwndMultiplier,
	)
	w := &SendingWorker{
		conn:   kcp,
		handle: h,
	}
	runtime.SetFinalizer(w, func(obj *SendingWorker) {
		rustffi.KcpSendFree(obj.handle)
	})
	return w
}

func (w *SendingWorker) Release() {
	w.Lock()
	rustffi.KcpSendRelease(w.handle)
	runtime.KeepAlive(w)
	w.Unlock()
}

func (w *SendingWorker) ProcessReceivingNext(nextNumber uint32) {
	w.Lock()
	rustffi.KcpSendProcessReceivingNext(w.handle, nextNumber)
	runtime.KeepAlive(w)
	w.Unlock()
}

func (w *SendingWorker) ProcessSegment(current uint32, seg *AckSegment, rto uint32) {
	defer seg.Release()
	w.Lock()
	rtt, hasRTT := rustffi.KcpSendProcessAck(
		w.handle,
		current,
		seg.ReceivingWindow,
		seg.ReceivingNext,
		seg.Timestamp,
		seg.NumberList,
		rto,
	)
	runtime.KeepAlive(w)
	w.Unlock()
	if hasRTT {
		w.conn.roundTrip.Update(rtt, current)
	}
}

func (w *SendingWorker) Push(b *buf.Buffer) bool {
	w.Lock()
	ok := rustffi.KcpSendPush(w.handle, b.Bytes())
	runtime.KeepAlive(w)
	w.Unlock()
	if ok {
		b.Release()
	}
	return ok
}

func (w *SendingWorker) Flush(current uint32) {
	w.Lock()
	var opt uint8
	if w.conn.State() == StateReadyToClose {
		opt = uint8(SegmentOptionClose)
	}
	rawSegs, pingNeeded := rustffi.KcpSendFlush(
		w.handle,
		current,
		w.conn.roundTrip.Timeout(),
		w.conn.meta.Conversation,
		opt,
	)
	runtime.KeepAlive(w)
	for _, raw := range rawSegs {
		_ = w.conn.output.Write(rawWireSegment(raw))
	}
	w.Unlock()

	if pingNeeded {
		w.conn.Ping(current, CommandPing)
	}
}

func (w *SendingWorker) CloseWrite() {
	w.Lock()
	rustffi.KcpSendCloseWrite(w.handle)
	runtime.KeepAlive(w)
	w.Unlock()
}

func (w *SendingWorker) IsEmpty() bool {
	w.RLock()
	empty := rustffi.KcpSendIsEmpty(w.handle)
	runtime.KeepAlive(w)
	w.RUnlock()
	return empty
}

func (w *SendingWorker) UpdateNecessary() bool {
	return !w.IsEmpty()
}

func (w *SendingWorker) FirstUnacknowledged() uint32 {
	w.RLock()
	val := rustffi.KcpSendFirstUnacked(w.handle)
	runtime.KeepAlive(w)
	w.RUnlock()
	return val
}

// --- Rust-Backed ReceivingWindow & ReceivingWorker ---

type ReceivingWindow struct {
	handle uintptr
}

func newReceivingWindowParams(winSize, mssPlusOverhead uint32) *ReceivingWindow {
	h := rustffi.KcpRecvNew(winSize, mssPlusOverhead)
	rw := &ReceivingWindow{handle: h}
	runtime.SetFinalizer(rw, func(obj *ReceivingWindow) {
		rustffi.KcpRecvFree(obj.handle)
	})
	return rw
}

func NewReceivingWindow() *ReceivingWindow {
	return newReceivingWindowParams(64, 1350)
}

type ReceivingWorker struct {
	sync.RWMutex
	conn     *Connection
	leftOver buf.MultiBuffer
	window   *ReceivingWindow
	released bool
}

func NewReceivingWorker(kcp *Connection) *ReceivingWorker {
	return &ReceivingWorker{
		conn:   kcp,
		window: newReceivingWindowParams(kcp.Config.GetReceivingInFlightSize(), kcp.mss+DataSegmentOverhead),
	}
}

func (w *ReceivingWorker) Release() {
	w.Lock()
	buf.ReleaseMulti(w.leftOver)
	w.leftOver = nil
	w.released = true
	w.Unlock()
}

func (w *ReceivingWorker) ProcessSendingNext(number uint32) {
	w.Lock()
	rustffi.KcpRecvProcessSendingNext(w.window.handle, number)
	runtime.KeepAlive(w.window)
	w.Unlock()
}

func (w *ReceivingWorker) ProcessSegment(seg *DataSegment) {
	w.Lock()
	var payload []byte
	if seg.payload != nil {
		payload = seg.payload.Bytes()
	}
	rustffi.KcpRecvProcessSegment(w.window.handle, seg.Number, seg.Timestamp, seg.SendingNext, payload)
	runtime.KeepAlive(w.window)
	w.Unlock()
	seg.Release()
}

func (w *ReceivingWorker) ReadMultiBuffer() buf.MultiBuffer {
	w.Lock()
	defer w.Unlock()
	if w.leftOver != nil {
		mb := w.leftOver
		w.leftOver = nil
		return mb
	}
	if w.window == nil || w.window.handle == 0 {
		return nil
	}
	chunks := rustffi.KcpRecvDrain(w.window.handle)
	runtime.KeepAlive(w.window)
	if len(chunks) == 0 {
		return nil
	}
	mb := make(buf.MultiBuffer, 0, len(chunks))
	for _, raw := range chunks {
		b := buf.New()
		b.Write(raw)
		mb = append(mb, b)
	}
	return mb
}

func (w *ReceivingWorker) Read(b []byte) int {
	mb := w.ReadMultiBuffer()
	if mb.IsEmpty() {
		return 0
	}
	mb, nBytes := buf.SplitBytes(mb, b)
	if !mb.IsEmpty() {
		w.Lock()
		if w.released {
			buf.ReleaseMulti(mb)
		} else {
			w.leftOver = mb
		}
		w.Unlock()
	}
	return nBytes
}

func (w *ReceivingWorker) IsDataAvailable() bool {
	w.RLock()
	ok := w.window != nil && rustffi.KcpRecvIsDataAvailable(w.window.handle)
	runtime.KeepAlive(w.window)
	w.RUnlock()
	return ok
}

func (w *ReceivingWorker) NextNumber() uint32 {
	w.RLock()
	var n uint32
	if w.window != nil {
		n = rustffi.KcpRecvNextNumber(w.window.handle)
		runtime.KeepAlive(w.window)
	}
	w.RUnlock()
	return n
}

func (w *ReceivingWorker) Flush(current uint32) {
	w.Lock()
	var opt uint8
	if w.conn.State() == StateReadyToClose {
		opt = uint8(SegmentOptionClose)
	}
	rawSegs := rustffi.KcpRecvFlushAcks(
		w.window.handle,
		current,
		w.conn.roundTrip.Timeout(),
		w.conn.meta.Conversation,
		opt,
	)
	runtime.KeepAlive(w.window)
	w.Unlock()

	for _, raw := range rawSegs {
		_ = w.conn.output.Write(rawWireSegment(raw))
	}
}

func (*ReceivingWorker) CloseRead() {}

func (w *ReceivingWorker) UpdateNecessary() bool {
	w.RLock()
	ok := w.window != nil && rustffi.KcpRecvUpdateNecessary(w.window.handle)
	runtime.KeepAlive(w.window)
	w.RUnlock()
	return ok
}
