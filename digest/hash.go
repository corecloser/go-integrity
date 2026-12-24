package digest

import (
	"encoding/hex"
	"hash"
)

// Hash computes the digest of the content written to it. An
// [Algorithm.NewHash] makes one, and the zero value is none: its methods
// panic. It is not for several goroutines at once.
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
	return h.state.Write(content) //nolint:wrapcheck // a hash.Hash returns no error
}

// Digest is the digest of everything written so far. More may be written
// after it.
func (h *Hash) Digest() Digest {
	return Digest{algorithm: h.algorithm, hex: hex.EncodeToString(h.state.Sum(nil))}
}
