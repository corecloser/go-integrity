package digest_test

import (
	"bytes"
	"crypto/sha512"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"go.farcloser.world/integrity/digest"
)

// TestParseReadsWhatStringWrites: a digest's text is the algorithm's name, a
// colon and the hash, and Parse gives back the digest it is of.
func TestParseReadsWhatStringWrites(t *testing.T) {
	t.Parallel()

	for _, known := range every {
		for _, hashed := range []string{known.empty, known.abc} {
			text := string(known.algorithm) + ":" + hashed

			parsed, err := digest.Parse(text)
			if err != nil {
				t.Errorf("Parse(%q): %v", text, err)

				continue
			}

			if parsed.Algorithm() != known.algorithm || parsed.Hex() != hashed || parsed.String() != text {
				t.Errorf("Parse(%q) is %q, %q, %q", text, parsed.Algorithm(), parsed.Hex(), parsed.String())
			}
		}

		if made := known.algorithm.Of([]byte("abc")); made.String() != string(known.algorithm)+":"+known.abc {
			t.Errorf("the digest of abc reads %q", made)
		}
	}
}

// TestParseRefusesWhatIsNoDigest: each with ErrInvalid, and with no digest.
func TestParseRefusesWhatIsNoDigest(t *testing.T) {
	t.Parallel()

	sha256 := every[2].abc

	for name, text := range map[string]string{
		"nothing":                  "",
		"no colon":                 "sha256" + sha256,
		"no algorithm":             ":" + sha256,
		"no hash":                  "sha256:",
		"an algorithm it has not":  "md4:" + every[0].abc,
		"the name in capitals":     "SHA256:" + sha256,
		"the hash in capitals":     "sha256:" + strings.ToUpper(sha256),
		"one digit short":          "sha256:" + sha256[1:],
		"one digit long":           "sha256:" + sha256 + "0",
		"another algorithm's hash": "sha256:" + every[0].abc,
		"a digit that is none":     "sha256:" + "g" + sha256[1:],
		"a second colon":           "sha256:" + sha256[:32] + ":" + sha256[33:],
		"a space before":           " sha256:" + sha256,
		"a space after":            "sha256:" + sha256 + " ",
		"a line end after":         "sha256:" + sha256 + "\n",
		"0x before the hash":       "sha256:0x" + sha256[2:],
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			parsed, err := digest.Parse(text)
			if !errors.Is(err, digest.ErrInvalid) || !parsed.IsZero() {
				t.Errorf("Parse(%q) = %q, %v; want no digest and ErrInvalid", text, parsed, err)
			}
		})
	}
}

// TestARefusalIsNotTheSizeOfWhatItRefuses: a megabyte that is no digest, or
// no algorithm, is quoted as far as a digest goes and no further, whatever
// its bytes. NUL and 0xff quote at four bytes each, the longest a byte does.
func TestARefusalIsNotTheSizeOfWhatItRefuses(t *testing.T) {
	t.Parallel()

	// The longest digest's text with every byte quoted at its longest, and
	// the sentence around it.
	const bound = 4*(len("blake2b-512:")+2*sha512.Size) + 128

	for filled, megabyte := range map[string]string{
		"hexadecimal": strings.Repeat("0123456789abcdef", 1<<16),
		"NUL":         strings.Repeat("\x00", 1<<20),
		"0xff":        strings.Repeat("\xff", 1<<20),
	} {
		t.Run(filled, func(t *testing.T) {
			t.Parallel()

			texts := map[string]string{
				"no colon":          megabyte,
				"no such algorithm": megabyte + ":" + every[2].abc,
			}
			if filled == "hexadecimal" {
				texts["a hash in capitals"] = "sha256:" + strings.ToUpper(megabyte)
			}

			for _, known := range every {
				texts["a hash too long for "+string(known.algorithm)] = string(known.algorithm) + ":" + megabyte
			}

			for name, text := range texts {
				opens := strings.TrimSuffix(fmt.Sprintf("%q", text[:32]), `"`)

				_, err := digest.Parse(text)
				if !errors.Is(err, digest.ErrInvalid) || len(err.Error()) > bound ||
					!strings.Contains(err.Error(), opens) {
					t.Errorf("%s: an error of %d bytes; want ErrInvalid in under %d, quoting how the text opens",
						name, len(fmt.Sprint(err)), bound)
				}

				var into digest.Digest

				err = into.UnmarshalText([]byte(text))
				if !errors.Is(err, digest.ErrInvalid) || len(fmt.Sprint(err)) > bound {
					t.Errorf("%s, decoded: an error of %d bytes", name, len(fmt.Sprint(err)))
				}
			}

			opens := strings.TrimSuffix(fmt.Sprintf("%q", megabyte[:32]), `"`)

			_, err := digest.New(digest.Algorithm(megabyte), nil)
			if !errors.Is(err, digest.ErrInvalid) || len(err.Error()) > bound || !strings.Contains(err.Error(), opens) {
				t.Errorf("New under a megabyte of name: an error of %d bytes", len(fmt.Sprint(err)))
			}

			defer func() {
				if said := fmt.Sprint(recover()); len(said) > bound || !strings.Contains(said, opens) {
					t.Errorf("NewHash under a megabyte of name panicked with %d bytes", len(said))
				}
			}()

			digest.Algorithm(megabyte).NewHash()
		})
	}
}

// TestAShortRefusalQuotesItAll: what is no longer than a digest is whole in
// its refusal.
func TestAShortRefusalQuotesItAll(t *testing.T) {
	t.Parallel()

	// The longest digest there is: the longest name, and the longest hash.
	whole := "blake2b-512:" + strings.Repeat("G", 2*sha512.Size)

	_, err := digest.Parse(whole)
	if err == nil || !strings.Contains(err.Error(), whole) || strings.Contains(err.Error(), "more") {
		t.Errorf("%v; want the text whole", err)
	}

	_, err = digest.Parse(whole + "G")
	if err == nil || strings.Contains(err.Error(), whole+"G") ||
		!strings.Contains(err.Error(), whole+`" and 1 bytes more`) {
		t.Errorf("%v; want the text cut by one byte, and said so", err)
	}
}

// TestNewIsTheDigestOfItsBytes: New takes what Bytes gives, and refuses
// bytes that are not a hash of the algorithm.
func TestNewIsTheDigestOfItsBytes(t *testing.T) {
	t.Parallel()

	for _, known := range every {
		made := known.algorithm.Of([]byte("abc"))

		again, err := digest.New(known.algorithm, made.Bytes())
		if err != nil || again != made {
			t.Errorf("New(%s, its bytes) = %q, %v; want %q", known.algorithm, again, err, made)
		}

		for _, raw := range [][]byte{nil, made.Bytes()[1:], append(made.Bytes(), 0)} {
			refused, err := digest.New(known.algorithm, raw)
			if !errors.Is(err, digest.ErrInvalid) || !refused.IsZero() {
				t.Errorf("New(%s, %d bytes) = %q, %v; want no digest and ErrInvalid",
					known.algorithm, len(raw), refused, err)
			}
		}
	}

	// No algorithm has a hash of no bytes either: its size is 0, and a digest
	// made of that would be an algorithm's name and nothing.
	for _, none := range []digest.Algorithm{"", "md4", "SHA256"} {
		for _, raw := range [][]byte{nil, {}, make([]byte, 32)} {
			refused, err := digest.New(none, raw)
			if !errors.Is(err, digest.ErrInvalid) || !refused.IsZero() {
				t.Errorf("New(%q, %d bytes) = %q, %v; want no digest and ErrInvalid", none, len(raw), refused, err)
			}
		}
	}
}

// TestADigestIsAValue: equal when of the same content under the same
// algorithm and not otherwise, a map's key, and nothing when zero.
func TestADigestIsAValue(t *testing.T) {
	t.Parallel()

	one, same := digest.SHA256.Of([]byte("abc")), digest.SHA256.Of([]byte("abc"))
	if one != same {
		t.Errorf("%q and %q are not equal", one, same)
	}

	other, elsewise := digest.SHA256.Of([]byte("abd")), digest.BLAKE2b256.Of([]byte("abc"))
	if one == other || one == elsewise {
		t.Errorf("%q equals %q or %q", one, other, elsewise)
	}

	held := map[digest.Digest]string{one: "abc", other: "abd"}
	if held[same] != "abc" || len(held) != 2 {
		t.Errorf("as keys: %v", held)
	}

	var none digest.Digest
	if !none.IsZero() || none.String() != "" || none.Hex() != "" || none.Algorithm() != "" || len(none.Bytes()) != 0 {
		t.Errorf("no digest is %q, %q, %q, %d bytes", none.String(), none.Hex(), none.Algorithm(), len(none.Bytes()))
	}

	if one.IsZero() || none == one {
		t.Error("a digest is no digest")
	}

	// What Bytes gives is the caller's: writing to it changes no digest.
	raw := one.Bytes()
	raw[0] ^= 0xff

	if one != same || bytes.Equal(raw, one.Bytes()) {
		t.Error("writing to a digest's bytes changed it")
	}
}

// TestADigestTravelsAsItsText: through an encoder that knows nothing of it,
// there and back, and no digest as the empty text, under both of the standard
// library's JSON encoders.
func TestADigestTravelsAsItsText(t *testing.T) {
	t.Parallel()

	type record struct {
		Content digest.Digest            `json:"content"`
		Absent  digest.Digest            `json:"absent"`
		Named   map[digest.Digest]string `json:"named"`
	}

	sent := record{
		Content: digest.SHA256.Of([]byte("abc")),
		Named:   map[digest.Digest]string{digest.BLAKE3256.Of(nil): "nothing"},
	}

	const want = `{"content":"sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",` +
		`"absent":"",` +
		`"named":{"blake3-256:af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262":"nothing"}}`

	for name, encoder := range map[string]struct {
		marshal   func(any) ([]byte, error)
		unmarshal func([]byte, any) error
	}{
		"encoding/json": {json.Marshal, json.Unmarshal},
		"encoding/json/v2": {
			func(in any) ([]byte, error) { return jsonv2.Marshal(in) },
			func(in []byte, out any) error { return jsonv2.Unmarshal(in, out) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			written, err := encoder.marshal(sent)
			if err != nil {
				t.Fatal(err)
			}

			if string(written) != want {
				t.Errorf("written as %s, want %s", written, want)
			}

			var read record
			if err = encoder.unmarshal(written, &read); err != nil {
				t.Fatal(err)
			}

			if read.Content != sent.Content || !read.Absent.IsZero() ||
				read.Named[digest.BLAKE3256.Of(nil)] != "nothing" {
				t.Errorf("read back as %+v", read)
			}

			// Text that is no digest fails the decoding, and leaves what was there.
			kept := sent.Content

			err = encoder.unmarshal([]byte(`{"content":"sha256:ABC"}`), &struct {
				Content *digest.Digest `json:"content"`
			}{&kept})
			if !errors.Is(err, digest.ErrInvalid) || kept != sent.Content {
				t.Errorf("decoding what is no digest: %v, leaving %q", err, kept)
			}
		})
	}

	// The empty text is no digest, over whatever was there.
	kept := sent.Content
	if err := kept.UnmarshalText(nil); err != nil || !kept.IsZero() {
		t.Errorf("the empty text: %v, leaving %q", err, kept)
	}
}

// TestADigestAppendsItsText: what MarshalText writes, after what the buffer
// holds and in the buffer's own room when it has it.
func TestADigestAppendsItsText(t *testing.T) {
	t.Parallel()

	const held = "held:"

	for _, named := range []digest.Digest{{}, digest.MD5.Of(nil), digest.BLAKE2b512.Of([]byte("abc"))} {
		marshalled, err := named.MarshalText()
		if err != nil || string(marshalled) != named.String() {
			t.Fatalf("MarshalText of %q = %q, %v", named, marshalled, err)
		}

		// A buffer with no room: what it held is neither moved nor written.
		full := slices.Clip([]byte(held))

		appended, err := named.AppendText(full)
		if err != nil || string(appended) != held+string(marshalled) || string(full) != held {
			t.Errorf("AppendText of %q to a full buffer = %q, %v, leaving %q", named, appended, err, full)
		}

		// A buffer with room: the text is written there, and nowhere else.
		roomy := append(make([]byte, 0, 256), held...)

		appended, err = named.AppendText(roomy)
		if err != nil || string(appended) != held+string(marshalled) ||
			string(roomy[:len(held)+len(marshalled)]) != held+string(marshalled) {
			t.Errorf("AppendText of %q to a buffer with room = %q, %v", named, appended, err)
		}
	}

	if appended, err := (digest.Digest{}).AppendText(nil); err != nil || appended != nil {
		t.Errorf("AppendText of no digest to no buffer = %q, %v; want nothing", appended, err)
	}
}

// TestADigestAppendsWithoutAllocating: a buffer with room is all AppendText
// needs.
//
//nolint:paralleltest // testing.AllocsPerRun panics in a parallel test.
func TestADigestAppendsWithoutAllocating(t *testing.T) {
	named := digest.BLAKE2b512.Of([]byte("abc"))
	roomy := make([]byte, 0, 256)

	if allocated := testing.AllocsPerRun(100, func() { _, _ = named.AppendText(roomy) }); allocated != 0 {
		t.Errorf("AppendText to a buffer with room allocated %v times", allocated)
	}
}
