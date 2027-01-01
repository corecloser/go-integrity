package digest_test

import (
	"errors"
	"strings"
	"testing"

	"go.farcloser.world/integrity/digest"
)

// TestParseRefusesEveryByteThatIsNoLowercaseDigit: the bytes next to the
// two runs of digits, and the two ends of what a byte holds, at the first,
// a middle and the last place of the hash.
func TestParseRefusesEveryByteThatIsNoLowercaseDigit(t *testing.T) {
	t.Parallel()

	hash := digest.SHA256.Of([]byte("abc")).Hex()

	for _, wrong := range []byte{0, '/', ':', '@', 'A', 'F', 'G', '`', 'g', 0x7f, 0x80, 0xff} {
		for _, place := range []int{0, len(hash) / 2, len(hash) - 1} {
			text := "sha256:" + hash[:place] + string([]byte{wrong}) + hash[place+1:]

			parsed, err := digest.Parse(text)
			if !errors.Is(err, digest.ErrInvalid) || !parsed.IsZero() {
				t.Errorf("Parse(%q) = %q, %v; want no digest and ErrInvalid", text, parsed, err)
			}
		}
	}

	// The digits at the ends of the two runs are digits.
	for _, right := range []byte{'0', '9', 'a', 'f'} {
		text := "sha256:" + string([]byte{right}) + hash[1:]

		parsed, err := digest.Parse(text)
		if err != nil || parsed.String() != text {
			t.Errorf("Parse(%q) = %q, %v; want it read", text, parsed, err)
		}
	}
}

// TestTheZeroHashPanics: a Hash that no NewHash made is none, as its
// documentation says, and says so loudly and in its own words: a panic of the
// runtime's, for a read through nil, is not what it promises.
func TestTheZeroHashPanics(t *testing.T) {
	t.Parallel()

	for name, call := range map[string]func(*digest.Hash){
		"Write":  func(none *digest.Hash) { _, _ = none.Write([]byte("abc")) },
		"Digest": func(none *digest.Hash) { _ = none.Digest() },
	} {
		for which, none := range map[string]*digest.Hash{"the zero Hash": new(digest.Hash), "a nil Hash": nil} {
			t.Run(name+" on "+which, func(t *testing.T) {
				t.Parallel()

				defer func() {
					caught := recover()
					if said, own := caught.(string); !own || !strings.HasPrefix(said, "digest: ") {
						t.Errorf("%s on %s ended with %v, and not with a panic of the package's", name, which, caught)
					}
				}()

				call(none)
			})
		}
	}
}

// TestTwoAlgorithmsNameTheSameContentDifferently: digests are equal with ==
// for the same content under the same algorithm, and under two they are not.
func TestTwoAlgorithmsNameTheSameContentDifferently(t *testing.T) {
	t.Parallel()

	content := []byte("abc")

	named, again := digest.SHA256.Of(content), digest.SHA256.Of(content)
	if named != again {
		t.Error("the same content under SHA-256, twice, is two digests")
	}

	if named == digest.BLAKE3256.Of(content) || named == digest.BLAKE2b256.Of(content) {
		t.Error("the same content under two algorithms is one digest")
	}
}
