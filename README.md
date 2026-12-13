# integrity

What a program needs to tell that content is what it expects: the digest that
names it, and whether the publisher it pins signed it.

```go
import "github.com/forkcloser/go-integrity"
```

## Developing

Every workflow runs through `just`: `just lint`, `just test`, `just fix`;
`just --list` shows the rest. The contributor rules are in `AGENTS.md`.
