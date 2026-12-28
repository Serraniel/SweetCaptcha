//go:build !strictonly

package puzzle

import (
	"encoding/binary"
	"testing"
)

// Submitted answers come from the client. Checking any list of numbers against
// a stored answer must not panic, and a stored answer that fails to decode must
// not pass.
func FuzzCheck(f *testing.F) {
	f.Add(uint8(0), []byte{1, 0, 0, 0, 2, 0, 0, 0})
	f.Add(uint8(2), []byte{0xff, 0xff, 0xff, 0x7f})
	f.Add(uint8(4), []byte{})
	answers := make([]Answer, len(Families))
	for i, fam := range Families {
		_, a, err := Generate(fam)
		if err != nil {
			f.Fatal(err)
		}
		answers[i] = a
	}
	f.Fuzz(func(t *testing.T, family uint8, raw []byte) {
		var submitted []int
		for len(raw) >= 4 {
			submitted = append(submitted, int(int32(binary.LittleEndian.Uint32(raw)))) //nolint:gosec // Any 32-bit value is a valid test input.
			raw = raw[4:]
		}
		_ = Check(answers[int(family)%len(answers)], submitted)
		if Check(Answer{Family: "unknown"}, submitted) {
			t.Fatal("unknown family passed")
		}
	})
}
