# integrity

What a program needs to tell that content is what it expects: the digest that
names it, and whether the publisher it pins signed it.

```go
import "github.com/forkcloser/go-integrity"
```

## Did the publisher I pin sign this?

A program pins a publisher where it is written, reads the pin once, and asks
of each thing it fetched whether that publisher signed it. The content is
handed over as a function that writes it, so a file of any size is read where
it is kept:

```go
publisher, err := minisign.ParsePublisher(pin)
if err != nil {
    return err // the pin is no key: nothing was fetched yet
}

err = publisher.Signed(func(into io.Writer) error {
    _, err := io.Copy(into, file)
    return err
}, signature)
```

`Signed` returns nil when the signature is the publisher's over that content.
Every verification that does not hold is `integrity.ErrRefused` to
`errors.Is`, and its text says why; any other error is the content's own, and
no verdict. `integrity.Bytes` is content already in memory.

Nothing here reads a clock, the environment or the system's trust store: what
a verification depends on is in its arguments.

| Package | The pin | The signature |
| --- | --- | --- |
| `minisign` | the public key as minisign prints it, Ed25519 or SLH-DSA | the `.minisig` or `.minisig2` file |

A program's tests need a publisher that signs. `minisign/minisigntest` is one:
it gives out its pin and its signatures, and never its key.

## Developing

Every workflow runs through `just`: `just lint`, `just test`, `just fix`;
`just --list` shows the rest. The contributor rules are in `AGENTS.md`.
