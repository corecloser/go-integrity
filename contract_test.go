package integrity_test

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/forkcloser/go-integrity"
)

var errFull = errors.New("the writer is full")

type full struct{}

func (full) Write([]byte) (int, error) { return 0, errFull }

// TestBytesIsTheContentWhole: written as it is, each time it is asked for,
// and a writer's error is the one that comes back.
func TestBytesIsTheContentWhole(t *testing.T) {
	t.Parallel()

	for _, held := range [][]byte{nil, {}, []byte("what the publisher released"), bytes.Repeat([]byte{0, 0xff}, 1<<16)} {
		content := integrity.Bytes(held)

		for range 2 {
			var into bytes.Buffer
			if err := content(&into); err != nil || !bytes.Equal(into.Bytes(), held) {
				t.Errorf("%d bytes held: %d written, %v", len(held), into.Len(), err)
			}
		}
	}

	if err := integrity.Bytes([]byte("content"))(full{}); !errors.Is(err, errFull) {
		t.Errorf("into a writer that is full: %v, want its error", err)
	}

	if err := integrity.Bytes(nil)(io.Discard); err != nil {
		t.Errorf("no content, into a writer that takes anything: %v", err)
	}
}

// TestARefusalIsNoOtherError: ErrRefused is itself, and not what a reader
// or a writer returns.
func TestARefusalIsNoOtherError(t *testing.T) {
	t.Parallel()

	if !errors.Is(integrity.ErrRefused, integrity.ErrRefused) || errors.Is(errFull, integrity.ErrRefused) ||
		errors.Is(io.ErrUnexpectedEOF, integrity.ErrRefused) {
		t.Error("ErrRefused is not told from another error")
	}
}
