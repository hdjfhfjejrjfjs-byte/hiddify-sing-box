package rust_tests

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"testing"
	"time"

	"github.com/anchore/go-lzo"
	"github.com/sagernet/sing-openvpn/proto"
)

func refPHash(newHash func() hash.Hash, secret, seed []byte, outLen int) []byte {
	out := make([]byte, 0, outLen)
	m := hmac.New(newHash, secret)
	m.Write(seed)
	a := m.Sum(nil)
	for len(out) < outLen {
		m2 := hmac.New(newHash, secret)
		m2.Write(a)
		m2.Write(seed)
		out = append(out, m2.Sum(nil)...)
		if len(out) >= outLen {
			break
		}
		m3 := hmac.New(newHash, secret)
		m3.Write(a)
		a = m3.Sum(nil)
	}
	return out[:outLen]
}

func refTLS1PRF(secret, seed []byte, outLen int) []byte {
	half := len(secret) / 2
	split := half + (len(secret) & 1)
	a := refPHash(md5.New, secret[:split], seed, outLen)
	b := refPHash(sha1.New, secret[half:half+split], seed, outLen)
	for i := range a {
		a[i] ^= b[i]
	}
	return a
}

func TestH_OpenVPN_FFI_PRFAndKeyMethod2(t *testing.T) {
	pm := bytes.Repeat([]byte{0x42}, 48)
	r1 := bytes.Repeat([]byte{0x11}, 32)
	r2 := bytes.Repeat([]byte{0x22}, 32)
	sr1 := bytes.Repeat([]byte{0x33}, 32)
	sr2 := bytes.Repeat([]byte{0x44}, 32)
	seed := append([]byte("OpenVPN master secret"), append(r1, sr1...)...)

	gotPRF := ffiOvpnTLS1PRF(pm, seed, 48)
	wantPRF := refTLS1PRF(pm, seed, 48)
	if !bytes.Equal(gotPRF, wantPRF) {
		t.Fatalf("TLS1 PRF mismatch: got %x want %x", gotPRF, wantPRF)
	}

	km := ffiOvpnDeriveKM(pm, r1, sr1, r2, sr2, [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, [8]byte{8, 7, 6, 5, 4, 3, 2, 1})
	if bytes.Equal(km[:], make([]byte, 256)) {
		t.Fatal("derived key material unexpectedly zero")
	}

	opts := []byte("V4,dev-type tun,cipher AES-256-GCM")
	pinfo := []byte("IV_VER=2.6.14\nIV_PROTO=10\n")
	gotPM, gotOpts, gotUser, gotPass, gotPinfo, err := ffiOvpnKM2Roundtrip(pm, r1, r2, opts, []byte("alice"), []byte("hunter2"), pinfo)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotPM, pm) || !bytes.Equal(gotOpts, opts) || gotUser != "alice" || gotPass != "hunter2" || !bytes.Equal(gotPinfo, pinfo) {
		t.Fatalf("km2 roundtrip mismatch")
	}
}

func TestH_OpenVPN_FFI_LZOInteropWithGoLZO(t *testing.T) {
	payloads := [][]byte{
		[]byte("short"),
		bytes.Repeat([]byte("OpenVPN-Rust-LZO-Block-"), 150),
		func() []byte {
			b := make([]byte, 4096)
			for i := range b {
				b[i] = byte((i*17 + i/13) & 0xff)
			}
			return b
		}(),
	}
	for _, p := range payloads {
		comp := ffiOvpnLZOCompress(p)
		goOut := make([]byte, 65536)
		n, err := lzo.Decompress(comp, goOut)
		if err != nil {
			t.Fatalf("go-lzo decompress failed: %v", err)
		}
		if !bytes.Equal(goOut[:n], p) {
			t.Fatalf("go-lzo decompress mismatch")
		}
		rsOut, err := ffiOvpnLZODecompress(comp, 65536)
		if err != nil {
			t.Fatalf("rust lzo decompress failed: %v", err)
		}
		if !bytes.Equal(rsOut, p) {
			t.Fatalf("rust lzo decompress mismatch")
		}
	}
}

func TestH_OpenVPN_FFI_ControlWrapAndCryptV2(t *testing.T) {
	mat := make([]byte, 256)
	for i := range mat {
		mat[i] = byte(i)
	}
	rawPkt := []byte{0x38, 1, 2, 3, 4, 5, 6, 7, 8, 'h', 'e', 'l', 'l', 'o'}
	dec, replayAccepted, err := ffiOvpnCtrlAuthRoundtrip(mat, "SHA256", rawPkt, uint32(time.Now().Unix()), time.Now().UnixNano())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec, rawPkt) {
		t.Fatal("ctrl_auth roundtrip mismatch")
	}
	if replayAccepted {
		t.Fatal("ctrl_auth replay should be rejected")
	}

	serverKey := make([]byte, 128)
	for i := range serverKey {
		serverKey[i] = byte(0xa0 ^ i)
	}
	clientKeyPlain := make([]byte, 256)
	for i := range clientKeyPlain {
		clientKeyPlain[i] = byte(0x55 ^ i)
	}
	totalLen := uint16(32 + len(clientKeyPlain) + 2)
	var lenBytes [2]byte
	binary.BigEndian.PutUint16(lenBytes[:], totalLen)
	m := hmac.New(sha256.New, serverKey[64:96])
	m.Write(lenBytes[:])
	m.Write(clientKeyPlain)
	tag := m.Sum(nil)
	blk, _ := aes.NewCipher(serverKey[:32])
	ct := make([]byte, len(clientKeyPlain))
	cipher.NewCTR(blk, tag[:16]).XORKeyStream(ct, clientKeyPlain)
	wrapped := append(append(append([]byte{}, tag...), ct...), lenBytes[:]...)

	unwrapped, err := ffiOvpnUnwrapCryptV2(wrapped, serverKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(unwrapped, clientKeyPlain) {
		t.Fatal("tls-crypt-v2 unwrap mismatch")
	}
}

func TestH_OpenVPN_FFI_FramingMSSAndReliable(t *testing.T) {
	payload := make([]byte, 800)
	for i := range payload {
		payload[i] = byte((i*53 + i/7) & 0xff)
	}
	fragCount, got, err := ffiOvpnFramingRoundtrip(1, payload, 200, time.Now().UnixNano())
	if err != nil {
		t.Fatal(err)
	}
	if fragCount < 3 || !bytes.Equal(got, payload) {
		t.Fatalf("framing roundtrip mismatch: frags=%d", fragCount)
	}

	pkt := make([]byte, 44)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 44)
	pkt[9] = 6
	pkt[32] = 6 << 4
	pkt[33] = 0x02
	pkt[40], pkt[41] = 2, 4
	binary.BigEndian.PutUint16(pkt[42:44], 1460)
	if !ffiOvpnMSSClamp(pkt, 1280) {
		t.Fatal("expected mss clamp to modify packet")
	}
	if mss := binary.BigEndian.Uint16(pkt[42:44]); mss != 1280 {
		t.Fatalf("clamped mss = %d, want 1280", mss)
	}

	outRel := proto.NewOutgoingReliableState()
	pktOut, err := outRel.InsertOutgoingPacket(4, func(acks []proto.PacketID) (*proto.Packet, error) {
		return &proto.Packet{ID: 1, Opcode: proto.OpcodeControlV1, AcknowledgmentIDs: acks, Payload: []byte("hello")}, nil
	})
	if err != nil || pktOut == nil {
		t.Fatalf("InsertOutgoingPacket failed: pkt=%v err=%v", pktOut, err)
	}
	if !outRel.HasInFlightPackets() {
		t.Fatal("expected in-flight packet")
	}
	ready := outRel.PacketsReadyToSend(time.Now())
	if len(ready) != 1 || ready[0].ID != 1 {
		t.Fatalf("unexpected ready packets: %+v", ready)
	}
	inRel := proto.NewIncomingReliableState()
	if !inRel.TryInsertIncomingPacket(&proto.Packet{ID: 2}) || !inRel.TryInsertIncomingPacket(&proto.Packet{ID: 1}) {
		t.Fatal("IncomingReliableState TryInsertIncomingPacket failed")
	}
	seq := inRel.NextOrderedSequence()
	if len(seq) != 2 || seq[0].ID != 1 || seq[1].ID != 2 {
		t.Fatalf("unexpected ordered sequence: %+v", seq)
	}
}
