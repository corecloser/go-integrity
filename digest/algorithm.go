package digest

import (
	"crypto/fips140"
	"crypto/md5"  // #nosec G501 -- content others published under MD5 is still named, and checked, by it
	"crypto/sha1" // #nosec G505 -- content others published under SHA-1 is still named, and checked, by it
	"crypto/sha256"
	"crypto/sha512"
	"hash"

	"go.farcloser.world/blake3/v2"
	"golang.org/x/crypto/blake2b"
)

// Algorithm is the hash a digest is made with, by the name it has in a
// digest's text. Any other value, the zero value among them, is no algorithm:
// its Size is 0, and it makes no hash.
type Algorithm string

// The algorithms. MD5 and SHA-1 are here for content someone else already
// named with them: neither resists a collision made on purpose. Neither is an
// algorithm while [fips140.Enforced] is true, in a program run with
// GODEBUG=fips140=only. Inside [fips140.WithoutEnforcement] both are, and a
// Hash or a Digest of either made there is used there: outside it is of no
// algorithm.
const (
	MD5        Algorithm = "md5"
	SHA1       Algorithm = "sha1"
	SHA256     Algorithm = "sha256"
	SHA384     Algorithm = "sha384"
	SHA512     Algorithm = "sha512"
	BLAKE2b256 Algorithm = "blake2b-256"
	BLAKE2b512 Algorithm = "blake2b-512"
	BLAKE3256  Algorithm = "blake3-256"
)

// MaxSize is the size in bytes of the longest hash an algorithm makes: a
// buffer of MaxSize bytes holds the hash of any [Digest]. A later version
// never makes it smaller, and makes it larger when it adds an algorithm whose
// hash is longer.
const MaxSize = sha512.Size

// Size is the size in bytes of the algorithm's hash, and 0 for what is no
// algorithm.
func (a Algorithm) Size() int {
	size, _ := a.spec()

	return size
}

// Of is the digest of content. It panics for what is no algorithm, as
// [Algorithm.NewHash] does.
func (a Algorithm) Of(content []byte) Digest {
	hashed := a.NewHash()
	_, _ = hashed.Write(content)

	return hashed.Digest()
}

// spec is what the package knows of an algorithm: the size of its hash and
// how one starts, and nothing for what is no algorithm.
func (a Algorithm) spec() (int, func() hash.Hash) {
	// Under that mode crypto/md5 and crypto/sha1 still make a hash, whose Write
	// fails and whose Sum panics.
	if (a == MD5 || a == SHA1) && fips140.Enforced() {
		return 0, nil
	}

	switch a {
	case MD5:
		return md5.Size, md5.New // #nosec G401 -- see the import
	case SHA1:
		return sha1.Size, sha1.New // #nosec G401 -- see the import
	case SHA256:
		return sha256.Size, sha256.New
	case SHA384:
		return sha512.Size384, sha512.New384
	case SHA512:
		return sha512.Size, sha512.New
	case BLAKE2b256:
		return blake2b.Size256, unkeyed(blake2b.New256)
	case BLAKE2b512:
		return blake2b.Size, unkeyed(blake2b.New512)
	case BLAKE3256:
		return blake3.Size, func() hash.Hash { return blake3.New() }
	default:
		return 0, nil
	}
}

// unkeyed is a BLAKE2b hash with no key, which is all that makes one fail.
func unkeyed(keyed func(key []byte) (hash.Hash, error)) func() hash.Hash {
	return func() hash.Hash {
		made, err := keyed(nil)
		if err != nil {
			panic(err)
		}

		return made
	}
}
