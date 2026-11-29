package sudoku

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/hiddify/rustffi"
)

const (
	IOBufferSize     = 32 * 1024
	minDecodeReadSz  = 64
)

var ErrInvalidSudokuMapMiss = errors.New("INVALID_SUDOKU_MAP_MISS")

type Grid [16]uint8

func GenerateAllGrids() []Grid {
	raw := rustffi.SudokuGenerateGrids()
	out := make([]Grid, len(raw))
	for i, g := range raw {
		out[i] = Grid(g)
	}
	return out
}

type ASCIIMode struct {
	Uplink    string
	Downlink  string
	canonical string
}

func ParseASCIIMode(mode string) (ASCIIMode, error) {
	up, down, canon, err := rustffi.SudokuParseASCIIMode(mode)
	if err != nil {
		return ASCIIMode{}, err
	}
	return ASCIIMode{Uplink: up, Downlink: down, canonical: canon}, nil
}

func NormalizeASCIIMode(mode string) (string, error) {
	m, err := ParseASCIIMode(mode)
	if err != nil {
		return "", err
	}
	return m.Canonical(), nil
}

func (m ASCIIMode) Canonical() string {
	if m.canonical != "" {
		return m.canonical
	}
	if m.Uplink == "ascii" && m.Downlink == "ascii" {
		return "prefer_ascii"
	}
	if m.Uplink == "entropy" && m.Downlink == "entropy" {
		return "prefer_entropy"
	}
	return "up_" + m.Uplink + "_down_" + m.Downlink
}

type byteLayout struct {
	hintTable [256]bool
}

func (l *byteLayout) isHint(b byte) bool {
	return l != nil && l.hintTable[b]
}

type Table struct {
	IsASCII  bool
	layout   *byteLayout
	opposite *Table
	hint     uint32
	handle   uintptr
}

func NewTable(key string, mode string) *Table {
	t, err := NewTableWithCustom(key, mode, "")
	if err != nil {
		panic(err)
	}
	return t
}

func NewTableWithCustom(key string, mode string, customPattern string) (*Table, error) {
	info, err := rustffi.SudokuNewTablePair(key, mode, customPattern)
	if err != nil {
		return nil, err
	}
	up := &Table{
		IsASCII: info.UpIsASCII,
		layout:  &byteLayout{hintTable: info.UpHintTable},
		hint:    info.Hint,
		handle:  info.UplinkHandle,
	}
	runtime.AddCleanup(up, rustffi.SudokuTableFree, info.UplinkHandle)
	if info.Symmetric {
		up.opposite = up
		return up, nil
	}
	down := &Table{
		IsASCII: info.DownIsASCII,
		layout:  &byteLayout{hintTable: info.DownHintTable},
		hint:    info.Hint,
		handle:  info.DownlinkHandle,
	}
	runtime.AddCleanup(down, rustffi.SudokuTableFree, info.DownlinkHandle)
	up.opposite = down
	down.opposite = up
	return up, nil
}

func (t *Table) OppositeDirection() *Table {
	if t == nil || t.opposite == nil {
		return t
	}
	return t.opposite
}

func (t *Table) Hint() uint32 {
	if t == nil {
		return 0
	}
	return t.hint
}

type TableSet struct {
	Tables []*Table
}

func NewTableSet(key string, mode string, patterns []string) (*TableSet, error) {
	if len(patterns) == 0 {
		t, err := NewTableWithCustom(key, mode, "")
		if err != nil {
			return nil, err
		}
		return &TableSet{Tables: []*Table{t}}, nil
	}
	tables := make([]*Table, 0, len(patterns))
	for i, pat := range patterns {
		t, err := NewTableWithCustom(key, mode, pat)
		if err != nil {
			return nil, fmt.Errorf("build table[%d] (%q): %w", i, pat, err)
		}
		tables = append(tables, t)
	}
	return &TableSet{Tables: tables}, nil
}

func (ts *TableSet) Candidates() []*Table {
	if ts == nil {
		return nil
	}
	return ts.Tables
}

type sudokuRand struct {
	seed     int64
	override bool
	applied  bool
}

func newSudokuRand(seed int64) *sudokuRand {
	return &sudokuRand{seed: seed, override: true}
}

type Conn struct {
	net.Conn
	table      *Table
	reader     *bufio.Reader
	recorder   *bytes.Buffer
	recording  atomic.Bool
	recordLock sync.Mutex

	rawBuf      []byte
	pendingData bytes.Buffer
	writeMu     sync.Mutex
	readMu      sync.Mutex
	codecHandle uintptr
}

func NewConn(c net.Conn, table *Table, pMin, pMax int, record bool) *Conn {
	var h uintptr
	if table != nil && table.handle != 0 {
		h = rustffi.SudokuStreamNew(table.handle, pMin, pMax)
	}
	sc := &Conn{
		Conn:        c,
		table:       table,
		reader:      bufio.NewReaderSize(c, IOBufferSize),
		rawBuf:      make([]byte, IOBufferSize),
		codecHandle: h,
	}
	if h != 0 {
		runtime.AddCleanup(sc, rustffi.SudokuStreamFree, h)
	}
	if record {
		sc.recorder = new(bytes.Buffer)
		sc.recording.Store(true)
	}
	return sc
}

func (sc *Conn) CloseWrite() error {
	if sc == nil || sc.Conn == nil {
		return nil
	}
	if cw, ok := sc.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (sc *Conn) CloseRead() error {
	if sc == nil || sc.Conn == nil {
		return nil
	}
	if cr, ok := sc.Conn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return nil
}

func (sc *Conn) StopRecording() {
	if sc == nil {
		return
	}
	sc.recordLock.Lock()
	sc.recording.Store(false)
	sc.recorder = nil
	sc.recordLock.Unlock()
}

func (sc *Conn) GetBufferedAndRecorded() []byte {
	if sc == nil {
		return nil
	}
	sc.recordLock.Lock()
	defer sc.recordLock.Unlock()

	var recorded []byte
	if sc.recorder != nil {
		recorded = sc.recorder.Bytes()
	}
	if sc.reader == nil {
		return recorded
	}
	buffered := sc.reader.Buffered()
	if buffered > 0 {
		peeked, _ := sc.reader.Peek(buffered)
		full := make([]byte, len(recorded)+len(peeked))
		copy(full, recorded)
		copy(full[len(recorded):], peeked)
		return full
	}
	return recorded
}

func (sc *Conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if sc == nil || sc.Conn == nil || sc.codecHandle == 0 {
		return 0, io.ErrClosedPipe
	}
	sc.writeMu.Lock()
	defer sc.writeMu.Unlock()

	wire := rustffi.SudokuStreamEncode(sc.codecHandle, p)
	if _, err := sc.Conn.Write(wire); err != nil {
		return len(p), err
	}
	return len(p), nil
}

func (sc *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if sc == nil || sc.Conn == nil || sc.reader == nil || sc.codecHandle == 0 {
		return 0, io.ErrClosedPipe
	}
	sc.readMu.Lock()
	defer sc.readMu.Unlock()

	if sc.pendingData.Len() > 0 {
		return sc.pendingData.Read(p)
	}
	for {
		limit := len(sc.rawBuf)
		if rem := len(p); rem > 0 && rem <= (limit-minDecodeReadSz)/9 {
			limit = rem*9 + minDecodeReadSz
		}
		nr, rErr := readRawFrom(sc.Conn, sc.reader, sc.rawBuf[:limit])
		if nr > 0 {
			chunk := sc.rawBuf[:nr]
			if sc.recording.Load() {
				sc.recordLock.Lock()
				if sc.recording.Load() && sc.recorder != nil {
					sc.recorder.Write(chunk)
				}
				sc.recordLock.Unlock()
			}
			decoded, ok := rustffi.SudokuStreamDecode(sc.codecHandle, chunk)
			if !ok {
				return 0, ErrInvalidSudokuMapMiss
			}
			if len(decoded) > 0 {
				sc.pendingData.Write(decoded)
				return sc.pendingData.Read(p)
			}
		}
		if rErr != nil {
			if sc.pendingData.Len() > 0 {
				return sc.pendingData.Read(p)
			}
			return 0, rErr
		}
	}
}

type PackedConn struct {
	net.Conn
	table       *Table
	reader      *bufio.Reader
	rawBuf      []byte
	pendingData bytes.Buffer
	writeMu     sync.Mutex
	readMu      sync.Mutex
	rng         *sudokuRand
	codecHandle uintptr
}

func NewPackedConn(c net.Conn, table *Table, pMin, pMax int) *PackedConn {
	var h uintptr
	if table != nil && table.handle != 0 {
		h = rustffi.SudokuPackedNew(table.handle, pMin, pMax)
	}
	pc := &PackedConn{
		Conn:        c,
		table:       table,
		reader:      bufio.NewReaderSize(c, IOBufferSize),
		rawBuf:      make([]byte, IOBufferSize),
		rng:         &sudokuRand{},
		codecHandle: h,
	}
	if h != 0 {
		runtime.AddCleanup(pc, rustffi.SudokuPackedFree, h)
	}
	return pc
}

func (pc *PackedConn) CloseWrite() error {
	if pc == nil || pc.Conn == nil {
		return nil
	}
	if cw, ok := pc.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (pc *PackedConn) CloseRead() error {
	if pc == nil || pc.Conn == nil {
		return nil
	}
	if cr, ok := pc.Conn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return nil
}

func (pc *PackedConn) syncSeedLocked() {
	if pc.rng != nil && pc.rng.override && !pc.rng.applied {
		rustffi.SudokuPackedSetSeed(pc.codecHandle, pc.rng.seed)
		pc.rng.applied = true
	}
}

func (pc *PackedConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if pc == nil || pc.Conn == nil || pc.codecHandle == 0 {
		return 0, io.ErrClosedPipe
	}
	pc.writeMu.Lock()
	defer pc.writeMu.Unlock()
	pc.syncSeedLocked()

	wire := rustffi.SudokuPackedEncode(pc.codecHandle, p)
	if len(wire) > 0 {
		if _, err := pc.Conn.Write(wire); err != nil {
			return len(p), err
		}
	}
	return len(p), nil
}

func (pc *PackedConn) Flush() error {
	if pc == nil || pc.Conn == nil || pc.codecHandle == 0 {
		return io.ErrClosedPipe
	}
	pc.writeMu.Lock()
	defer pc.writeMu.Unlock()
	pc.syncSeedLocked()

	wire := rustffi.SudokuPackedFlush(pc.codecHandle)
	if len(wire) > 0 {
		_, err := pc.Conn.Write(wire)
		return err
	}
	return nil
}

func (pc *PackedConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if pc == nil || pc.Conn == nil || pc.reader == nil || pc.codecHandle == 0 {
		return 0, io.ErrClosedPipe
	}
	pc.readMu.Lock()
	defer pc.readMu.Unlock()

	if pc.pendingData.Len() > 0 {
		return pc.pendingData.Read(p)
	}
	for {
		limit := len(pc.rawBuf)
		if rem := len(p); rem > 0 && rem <= (limit-minDecodeReadSz)/2 {
			limit = rem*2 + minDecodeReadSz
		}
		nr, rErr := readRawFrom(pc.Conn, pc.reader, pc.rawBuf[:limit])
		if nr > 0 {
			decoded, ok := rustffi.SudokuPackedDecode(pc.codecHandle, pc.rawBuf[:nr])
			if !ok {
				return 0, ErrInvalidSudokuMapMiss
			}
			if len(decoded) > 0 {
				pc.pendingData.Write(decoded)
				if rErr == io.EOF {
					rustffi.SudokuPackedOnEOF(pc.codecHandle)
				}
				return pc.pendingData.Read(p)
			}
		}
		if rErr != nil {
			if rErr == io.EOF {
				rustffi.SudokuPackedOnEOF(pc.codecHandle)
			}
			if pc.pendingData.Len() > 0 {
				return pc.pendingData.Read(p)
			}
			return 0, rErr
		}
	}
}

type DownlinkWriter struct {
	dataWriter io.Writer
	writeMu    sync.Mutex
}

type rustStreamWriter struct {
	writer      io.Writer
	codecHandle uintptr
}

func (w *rustStreamWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if w == nil || w.writer == nil || w.codecHandle == 0 {
		return 0, io.ErrClosedPipe
	}
	wire := rustffi.SudokuStreamEncode(w.codecHandle, p)
	if _, err := w.writer.Write(wire); err != nil {
		return len(p), err
	}
	return len(p), nil
}

func NewDownlinkWriter(raw io.Writer, table *Table, pMin, pMax int) *DownlinkWriter {
	var h uintptr
	if table != nil && table.handle != 0 {
		h = rustffi.SudokuStreamNew(table.handle, pMin, pMax)
	}
	sw := &rustStreamWriter{writer: raw, codecHandle: h}
	if h != 0 {
		runtime.AddCleanup(sw, rustffi.SudokuStreamFree, h)
	}
	return &DownlinkWriter{dataWriter: sw}
}

func NewPackedDownlinkWriter(raw net.Conn, table *Table, pMin, pMax int) (*PackedConn, *DownlinkWriter) {
	packed := NewPackedConn(raw, table, pMin, pMax)
	return packed, &DownlinkWriter{dataWriter: packed}
}

func NewServerDownlinkWriter(raw net.Conn, table *Table, pMin, pMax int, pure bool) (io.Writer, []func() error) {
	if pure {
		return NewDownlinkWriter(raw, table, pMin, pMax), nil
	}
	packed, writer := NewPackedDownlinkWriter(raw, table, pMin, pMax)
	return writer, []func() error{packed.Flush}
}

func (w *DownlinkWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if w == nil || w.dataWriter == nil {
		return 0, io.ErrClosedPipe
	}
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	return w.dataWriter.Write(p)
}

func readRawFrom(conn net.Conn, reader *bufio.Reader, dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if reader != nil && reader.Buffered() > 0 {
		return reader.Read(dst)
	}
	if conn == nil {
		return 0, io.ErrClosedPipe
	}
	return conn.Read(dst)
}
