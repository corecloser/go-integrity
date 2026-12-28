package digest_test

import (
	"crypto/fips140"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"go.farcloser.world/integrity/digest"
)

// underFIPSOnly is set in the child TestFIPSOnlyHasNoMD5AndNoSHA1 runs.
const underFIPSOnly = "DIGEST_TEST_UNDER_FIPS_ONLY"

// TestFIPSOnlyHasNoMD5AndNoSHA1: in a program run with GODEBUG=fips140=only,
// MD5 and SHA-1 are no algorithm, and the others hash as they do anywhere.
// The mode is read once, when the process starts, so the test runs itself
// again as a child under it.
func TestFIPSOnlyHasNoMD5AndNoSHA1(t *testing.T) {
	t.Parallel()

	if os.Getenv(underFIPSOnly) != "" {
		if !fips140.Enforced() {
			t.Fatal("the child does not run under GODEBUG=fips140=only")
		}

		for _, known := range every {
			if known.algorithm == digest.MD5 || known.algorithm == digest.SHA1 {
				isNoAlgorithm(t, known.algorithm, known.size, known.abc)

				continue
			}

			hashesAsKnown(t, known.algorithm, known.size, known.abc)
		}

		// The mode is asked each time, not once: where the program lifts it,
		// both are algorithms again, and none once more after.
		fips140.WithoutEnforcement(func() {
			for _, known := range every {
				hashesAsKnown(t, known.algorithm, known.size, known.abc)
			}
		})

		for _, known := range every {
			if known.algorithm == digest.MD5 || known.algorithm == digest.SHA1 {
				isNoAlgorithm(t, known.algorithm, known.size, known.abc)
			}
		}

		return
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	child := exec.CommandContext(t.Context(), self, "-test.run=^"+t.Name()+"$")

	child.Env = append(os.Environ(), underFIPSOnly+"=1", "GODEBUG=fips140=only")

	said, err := child.CombinedOutput()
	if err == nil {
		return
	}

	// Where the mode cannot run at all (OpenBSD, a build with ASAN), the
	// process panics with this before any test starts.
	if strings.Contains(string(said), "panic: fips140: ") {
		t.Skipf("GODEBUG=fips140=only does not run here: %s", said)
	}

	t.Errorf("under GODEBUG=fips140=only: %v\n%s", err, said)
}

// hashesAsKnown holds an algorithm to its size and to the hash it has of "abc".
func hashesAsKnown(t *testing.T, algorithm digest.Algorithm, size int, abc string) {
	t.Helper()

	if made := algorithm.Of([]byte("abc")); made.Hex() != abc || algorithm.Size() != size {
		t.Errorf("%s of abc: %s, of size %d; want %s, of size %d", algorithm, made.Hex(), algorithm.Size(), abc, size)
	}
}

// isNoAlgorithm holds an algorithm to all that no algorithm is: no size, no
// digest from text or from bytes, and no hash. hashed is a hash it would
// have, of size bytes.
func isNoAlgorithm(t *testing.T, none digest.Algorithm, size int, hashed string) {
	t.Helper()

	if got := none.Size(); got != 0 {
		t.Errorf("%s has size %d, want 0", none, got)
	}

	text := string(none) + ":" + hashed

	parsed, err := digest.Parse(text)
	if !errors.Is(err, digest.ErrInvalid) || !parsed.IsZero() {
		t.Errorf("Parse(%q) = %q, %v; want no digest and ErrInvalid", text, parsed, err)
	}

	var decoded digest.Digest

	err = decoded.UnmarshalText([]byte(text))
	if !errors.Is(err, digest.ErrInvalid) || !decoded.IsZero() {
		t.Errorf("UnmarshalText(%q) = %v, leaving %q; want ErrInvalid and no digest", text, err, decoded)
	}

	made, err := digest.New(none, make([]byte, size))
	if !errors.Is(err, digest.ErrInvalid) || !made.IsZero() {
		t.Errorf("New(%s, %d bytes) = %q, %v; want no digest and ErrInvalid", none, size, made, err)
	}

	for name, compute := range map[string]func(){
		"NewHash": func() { none.NewHash() },
		"Of":      func() { none.Of([]byte("abc")) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s under %s did not panic", name, none)
				}
			}()

			compute()
		}()
	}
}
