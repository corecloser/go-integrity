// Package digest names content by its hash: a [Digest] is an algorithm and
// the hash of some content under it, written "sha256:" and the hash in
// lowercase hexadecimal.
//
// A Digest is a value: two of the same content under the same algorithm are
// equal with ==, one is a map key, and the zero value is no digest. One comes
// from content, through [Algorithm.Of] or a [Hash], from text through
// [Parse], or from the hash's bytes through [New], and from nowhere else: a
// Digest that is not zero is always well formed.
package digest
