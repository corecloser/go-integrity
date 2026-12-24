package digest_test

import (
	"fmt"
	"testing"

	"go.farcloser.world/integrity/digest"
)

// every is each algorithm with the hash of no content and of "abc", as
// md5(1), shasum(1), openssl dgst and Python's hashlib print them. BLAKE3 has
// no second tool here: its hash of no content is its specification's, and
// its hash of abc is this implementation's, held by the specification's
// vectors in the test below.
//
//nolint:gochecknoglobals // the table every test here ranges over
var every = []struct {
	algorithm  digest.Algorithm
	size       int
	empty, abc string
}{
	{digest.MD5, 16, "d41d8cd98f00b204e9800998ecf8427e", "900150983cd24fb0d6963f7d28e17f72"},
	{digest.SHA1, 20, "da39a3ee5e6b4b0d3255bfef95601890afd80709", "a9993e364706816aba3e25717850c26c9cd0d89d"},
	{
		digest.SHA256, 32,
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
	},
	{
		digest.SHA384, 48,
		"38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
		"cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
	},
	{
		digest.SHA512, 64,
		"cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce" +
			"47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
		"ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
			"2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
	},
	{
		digest.BLAKE2b256, 32,
		"0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8",
		"bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319",
	},
	{
		digest.BLAKE2b512, 64,
		"786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419" +
			"d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
		"ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1" +
			"7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
	},
	{
		digest.BLAKE3256, 32,
		"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
		"6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
	},
}

// TestEveryAlgorithmHashesAsItsOwnToolsDo: the digest of content is the one
// the algorithm's other implementations give, of the size it says.
func TestEveryAlgorithmHashesAsItsOwnToolsDo(t *testing.T) {
	t.Parallel()

	for _, known := range every {
		t.Run(string(known.algorithm), func(t *testing.T) {
			t.Parallel()

			if got := known.algorithm.Of(nil).Hex(); got != known.empty {
				t.Errorf("of no content: %s, want %s", got, known.empty)
			}

			made := known.algorithm.Of([]byte("abc"))
			if made.Hex() != known.abc {
				t.Errorf("of abc: %s, want %s", made.Hex(), known.abc)
			}

			if made.Algorithm() != known.algorithm {
				t.Errorf("made with %q, want %q", made.Algorithm(), known.algorithm)
			}

			if size := known.algorithm.Size(); size != known.size || len(made.Bytes()) != size {
				t.Errorf("Size is %d and the hash %d bytes, want %d", size, len(made.Bytes()), known.size)
			}
		})
	}
}

// TestMaxSizeIsTheLongestHash: every algorithm's hash fits in MaxSize bytes,
// and one fills them.
func TestMaxSizeIsTheLongestHash(t *testing.T) {
	t.Parallel()

	longest := 0

	for _, known := range every {
		hashed := known.algorithm.Of(nil).Bytes()
		if len(hashed) > digest.MaxSize {
			t.Errorf("%s hashes to %d bytes, past MaxSize %d", known.algorithm, len(hashed), digest.MaxSize)
		}

		var held [digest.MaxSize]byte
		if copied := copy(held[:], hashed); copied != known.algorithm.Size() {
			t.Errorf("%d bytes of %s held, want %d", copied, known.algorithm, known.algorithm.Size())
		}

		longest = max(longest, len(hashed))
	}

	if longest != digest.MaxSize {
		t.Errorf("the longest hash is %d bytes, and MaxSize %d", longest, digest.MaxSize)
	}
}

// pattern is the content BLAKE3's specification hashes in its test vectors:
// the bytes 0 to 250, over and over.
func pattern(length int) []byte {
	content := make([]byte, length)
	for at := range content {
		content[at] = byte(at % 251)
	}

	return content
}

// TestBLAKE3HashesAsItsSpecificationDoes: past one block and past one chunk,
// where an implementation that is wrong is wrong without failing.
func TestBLAKE3HashesAsItsSpecificationDoes(t *testing.T) {
	t.Parallel()

	for length, want := range map[int]string{
		1:    "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
		1024: "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
		2048: "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
		3072: "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2",
	} {
		if got := digest.BLAKE3256.Of(pattern(length)).Hex(); got != want {
			t.Errorf("of %d bytes: %s, want %s", length, got, want)
		}
	}
}

// TestAHashIsOfWhatWasWrittenHoweverItWasCut: content written in pieces has
// the digest of the whole, and a digest read on the way is of what came
// before it and stops nothing.
func TestAHashIsOfWhatWasWrittenHoweverItWasCut(t *testing.T) {
	t.Parallel()

	const mebibyte = 1 << 20

	content := pattern(mebibyte + 12345)

	for _, known := range every {
		whole := known.algorithm.Of(content)

		for _, piece := range []int{1, 63, 1024, 1025, 32 * 1024, mebibyte} {
			t.Run(fmt.Sprintf("%s by %d", known.algorithm, piece), func(t *testing.T) {
				t.Parallel()

				hashed := known.algorithm.NewHash()

				for from := 0; from < len(content); from += piece {
					upto := min(from+piece, len(content))

					written, err := hashed.Write(content[from:upto])
					if err != nil || written != upto-from {
						t.Fatalf("Write of %d bytes: %d, %v", upto-from, written, err)
					}

					if from == 0 {
						if midway := hashed.Digest(); midway != known.algorithm.Of(content[:upto]) {
							t.Fatalf("after %d bytes: %s, want the digest of those", upto, midway)
						}
					}
				}

				if got := hashed.Digest(); got != whole {
					t.Errorf("%s, want %s", got, whole)
				}
			})
		}
	}
}

// TestNoAlgorithmMakesNoHash: a digest computed under no algorithm would be
// no digest, and equal to every other, so there is none.
func TestNoAlgorithmMakesNoHash(t *testing.T) {
	t.Parallel()

	for _, none := range []digest.Algorithm{"", "md4", "SHA256", "sha256 ", "blake3"} {
		if size := none.Size(); size != 0 {
			t.Errorf("%q has size %d, want 0", none, size)
		}

		for name, compute := range map[string]func(){
			"NewHash": func() { none.NewHash() },
			"Of":      func() { none.Of([]byte("abc")) },
		} {
			func() {
				defer func() {
					if recover() == nil {
						t.Errorf("%s under %q did not panic", name, none)
					}
				}()

				compute()
			}()
		}
	}
}
