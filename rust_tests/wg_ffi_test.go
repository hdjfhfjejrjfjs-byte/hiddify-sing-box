package rust_tests

import "testing"

func TestH_WG_FFI_ReplayTAI64NNoiseAEADAndAWGTags(t *testing.T) {
	if err := ffiWgTestAll(); err != nil {
		t.Fatal(err)
	}
}
