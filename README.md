# integrity

What a program needs to tell that content is what it expects: the digest that
names it.

## digest

`digest` names content by its hash. A `Digest` is an algorithm and a hash,
written `sha256:` and the hash in lowercase hexadecimal. It is a value: two
digests of the same content under the same algorithm are equal with `==`, one
is a map's key, the zero value is no digest, and it travels as its text
through JSON, TOML and every encoder that honours `encoding.TextMarshaler`.

```go
import "go.farcloser.world/integrity/digest"

// Of content in memory, or of a stream.
named := digest.SHA256.Of(content)

hashed := digest.BLAKE3256.NewHash()
_, err := io.Copy(hashed, file)
named = hashed.Digest()

// From text, refusing what is not one.
wanted, err := digest.Parse("sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

// Is this stream the content that was named? A digest that travelled may be
// none, and no digest names nothing: ask before hashing.
if wanted.IsZero() {
    return errNotNamed
}

check := wanted.Algorithm().NewHash()
_, err = io.Copy(check, download)
intact := check.Digest() == wanted
```

The empty text decodes to no digest, so that an optional digest comes back as
it left; and an `Algorithm` is a string, which decodes from any. Neither
makes a hash: `NewHash` and `Of` panic for what is no algorithm, since a
digest computed under none would equal every other missing one. What comes
from data is asked first, `Digest.IsZero` or `Algorithm.Size`, which is 0 for
what is no algorithm.

The algorithms are SHA-256, SHA-384, SHA-512, BLAKE2b-256, BLAKE2b-512 and
BLAKE3-256, and MD5 and SHA-1 for content someone else already named with
them: neither resists a collision made on purpose, and neither is an algorithm
in a program run under Go's FIPS 140-3 only mode (`GODEBUG=fips140=only`).
Which of them a program accepts is the program's to say, with
`Digest.Algorithm`. A buffer of `digest.MaxSize` bytes holds the hash of any of
them.

Whether the publisher a program pins signed that content is
[go-trust](https://github.com/corecloser/go-trust)'s, one package for each scheme a
publisher signs with.

## Developing

Every workflow runs through `just`: `just lint`, `just test`, `just fix`;
`just --list` shows the rest. The contributor rules are in `AGENTS.md`.
