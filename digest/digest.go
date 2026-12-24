package digest

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// longest is the length of the longest digest's text.
const longest = len(BLAKE2b512) + len(":") + 2*maxSize

// ErrInvalid is the error of [Parse], [New] and [Digest.UnmarshalText] for
// what is not a digest.
var ErrInvalid = errors.New("invalid digest")

// Digest is the hash of some content under an algorithm. The zero value is
// no digest, which [Digest.IsZero] reports.
type Digest struct {
	algorithm Algorithm
	hex       string
}

// New is the digest whose hash is raw, the bytes an algorithm's hash sums to.
func New(algorithm Algorithm, raw []byte) (Digest, error) {
	size := algorithm.Size()
	if size == 0 {
		return Digest{}, fmt.Errorf("%w: no algorithm named %s", ErrInvalid, shown(string(algorithm)))
	}

	if len(raw) != size {
		return Digest{}, fmt.Errorf("%w: %s hashes to %d bytes, not %d", ErrInvalid, algorithm, size, len(raw))
	}

	return Digest{algorithm: algorithm, hex: hex.EncodeToString(raw)}, nil
}

// Parse reads a digest from its text: the algorithm's name, a colon, and the
// hash in lowercase hexadecimal, whole.
func Parse(text string) (Digest, error) {
	name, encoded, found := strings.Cut(text, ":")
	if !found {
		return Digest{}, fmt.Errorf("%w: %s has no colon", ErrInvalid, shown(text))
	}

	algorithm := Algorithm(name)

	size := algorithm.Size()
	if size == 0 {
		return Digest{}, fmt.Errorf("%w: %s names no algorithm", ErrInvalid, shown(text))
	}

	if len(encoded) != hex.EncodedLen(size) || !lowerHex(encoded) {
		return Digest{}, fmt.Errorf("%w: %s is not %d lowercase hexadecimal digits after the colon",
			ErrInvalid, shown(text), hex.EncodedLen(size))
	}

	return Digest{algorithm: algorithm, hex: encoded}, nil
}

// shown is text as an error quotes it, cut past the length of any digest: a
// refusal is never the size of what it refuses.
func shown(text string) string {
	if len(text) <= longest {
		return strconv.Quote(text)
	}

	return fmt.Sprintf("%q and %d bytes more", text[:longest], len(text)-longest)
}

// lowerHex reports whether text is lowercase hexadecimal, the one spelling
// of a hash: hex.DecodeString would take capitals too, and two spellings of
// one digest would not be equal.
func lowerHex(text string) bool {
	for _, char := range []byte(text) {
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') {
			return false
		}
	}

	return true
}

// Algorithm is the algorithm the digest was made with, and none for no
// digest.
func (d Digest) Algorithm() Algorithm {
	return d.algorithm
}

// Hex is the hash in lowercase hexadecimal, without the algorithm, and empty
// for no digest.
func (d Digest) Hex() string {
	return d.hex
}

// Bytes is the hash's bytes, as [New] takes them, and none for no digest.
func (d Digest) Bytes() []byte {
	raw := make([]byte, hex.DecodedLen(len(d.hex)))
	_, _ = hex.Decode(raw, []byte(d.hex))

	return raw
}

// String is the digest's text, as [Parse] reads it, and empty for no digest.
func (d Digest) String() string {
	if d.IsZero() {
		return ""
	}

	return string(d.algorithm) + ":" + d.hex
}

// IsZero reports no digest.
func (d Digest) IsZero() bool {
	return d == Digest{}
}

// MarshalText is [Digest.String], so that a digest travels as its text
// through every encoder that honours encoding.TextMarshaler. No digest
// travels as the empty text.
func (d Digest) MarshalText() ([]byte, error) {
	return d.AppendText(make([]byte, 0, len(d.algorithm)+len(":")+len(d.hex)))
}

// AppendText appends [Digest.String] to text, for an encoder that honours
// encoding.TextAppender and writes into a buffer of its own. No digest
// appends nothing.
func (d Digest) AppendText(text []byte) ([]byte, error) {
	if d.IsZero() {
		return text, nil
	}

	text = append(text, d.algorithm...)
	text = append(text, ':')

	return append(text, d.hex...), nil
}

// UnmarshalText is [Parse], and no digest for the empty text, so that an
// optional digest comes back as it left.
func (d *Digest) UnmarshalText(text []byte) error {
	if len(text) == 0 {
		*d = Digest{}

		return nil
	}

	parsed, err := Parse(string(text))
	if err != nil {
		return err
	}

	*d = parsed

	return nil
}
