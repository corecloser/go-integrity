package digest_test

import (
	"encoding/hex"
	"errors"
	"testing"

	"github.com/forkcloser/go-integrity/digest"
)

// FuzzParse: whatever the text, Parse refuses it with ErrInvalid and no
// digest, or accepts it, and what it accepts is its own text again, in
// lowercase hexadecimal of its algorithm's size, and what New makes of its
// bytes.
func FuzzParse(f *testing.F) {
	for _, known := range every {
		f.Add(string(known.algorithm) + ":" + known.abc)
	}

	for _, seed := range []string{"sha256:", "sha256", ":", "", "sha256:E3B0", "sha256:ab:cd", "md4:d41d8cd98f00b204e9800998ecf8427e"} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, text string) {
		parsed, err := digest.Parse(text)
		if err != nil {
			if !errors.Is(err, digest.ErrInvalid) || !parsed.IsZero() {
				t.Fatalf("Parse(%q) = %q, %v", text, parsed, err)
			}

			return
		}

		if parsed.String() != text || parsed.IsZero() {
			t.Fatalf("Parse(%q) reads %q", text, parsed.String())
		}

		raw, err := hex.DecodeString(parsed.Hex())
		if err != nil || hex.EncodeToString(raw) != parsed.Hex() || len(raw) != parsed.Algorithm().Size() {
			t.Fatalf("Parse(%q) took %q for a hash of %s", text, parsed.Hex(), parsed.Algorithm())
		}

		made, err := digest.New(parsed.Algorithm(), parsed.Bytes())
		if err != nil || made != parsed {
			t.Fatalf("New(%s, the bytes of %q) = %q, %v", parsed.Algorithm(), text, made, err)
		}
	})
}
