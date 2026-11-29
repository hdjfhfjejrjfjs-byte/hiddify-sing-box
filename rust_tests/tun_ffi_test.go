package rust_tests

import "testing"

func TestH_Tun_FFI_FlowFragmentNATRewriteICMP(t *testing.T) {
	if err := ffiTunTestFlow(); err != nil {
		t.Fatal(err)
	}
}

func TestH_Tun_FFI_TCPWheelArenaRangeSetCongestion(t *testing.T) {
	if err := ffiTunTestTCP(); err != nil {
		t.Fatal(err)
	}
}
