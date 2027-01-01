package digest

import (
	"encoding/hex"
	"hash"
)

// Hash computes the digest of the content written to it. An
// [Algorithm.NewHash] makes one, and the zero value is none, as a nil one is:
// its methods panic. It is not for several goroutines at once.
type Hash struct {
	algorithm Algorithm
	state     hash.Hash
}

// NewHash returns a hash that has seen no content. It panics for what is no
// algorithm: a digest computed under none would compare equal to no digest.
// An algorithm read from data is asked its [Algorithm.Size] first, and a
// digest read from data whether it [Digest.IsZero].
func (a Algorithm) NewHash() *Hash {
	_, start := a.spec()
	if start == nil {
		panic("digest: no algorithm named " + shown(string(a)))
	}

	return &Hash{algorithm: a, state: start()}
}

// Write adds content. It never fails.
func (h *Hash) Write(content []byte) (int, error) {
	h.made()

	return h.state.Write(content) //nolint:wrapcheck // a hash.Hash returns no error
}

// Digest is the digest of everything written so far. More may be written
// after it.
func (h *Hash) Digest() Digest {
	h.made()

	return Digest{algorithm: h.algorithm, hex: hex.EncodeToString(h.state.Sum(nil))}
}

// made panics for a Hash that no NewHash made. It is said here and not left to
// the read through nil: that is a fault of the machine's, and not every Windows
// host lets a program recover from one.
func (h *Hash) made() {
	if h == nil || h.state == nil {
		panic("digest: a Hash that no NewHash made")
	}
}
