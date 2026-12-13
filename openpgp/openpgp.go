// Package openpgp tells whether the publisher a program pins by its OpenPGP
// key's fingerprint signed some content.
//
// The pin is the whole fingerprint of the key that signs, a subkey's when a
// subkey does: 40 hexadecimal digits. The publisher serves the key itself, as
// an armored public key block, and a signature: detached, armored or not, or
// within a clearsigned message. The key block is no one's word, it is only
// where the key pinned is looked for.
//
//	publisher, err := openpgp.ParsePublisher(fingerprint)
//	// ...
//	keys, err := publisher.Keys(block)
//	// ...
//	err = keys.Signed(content, signature)
//
// Keys of RSA and Ed25519 are read, version 4, with a SHA-2 digest. The pin
// is the whole of the trust: no expiry, no revocation, no web of trust.
package openpgp

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/forkcloser/go-integrity"
	wire "github.com/forkcloser/go-integrity/internal/openpgp"
	"github.com/forkcloser/go-integrity/internal/refusal"
)

// ErrNoKey is the refusal that is the key block's doing and not the
// signature's: the block served does not hold the key pinned, and no key it
// does hold signed. It is an [integrity.ErrRefused] as every refusal is.
var ErrNoKey = errors.New("openpgp: the key block does not hold the key pinned")

var (
	errNoPublisher = errors.New("openpgp: no publisher is pinned")
	errFingerprint = errors.New("openpgp: not a key's whole fingerprint, 40 hexadecimal digits")
)

const fingerprintDigits = 40

// Publisher is who a program pins: the holder of an OpenPGP key. The zero
// value is nobody, and has signed nothing.
type Publisher struct{ fingerprint wire.Fingerprint }

// ParsePublisher reads a pin, a key's whole fingerprint in either case, and
// refuses what is not one. It reads nothing else, so a pin is checked where
// it is written, before anything is fetched.
func ParsePublisher(fingerprint string) (Publisher, error) {
	if len(fingerprint) != fingerprintDigits || strings.Trim(fingerprint, "0123456789abcdefABCDEF") != "" {
		return Publisher{}, fmt.Errorf("%w: %q", errFingerprint, fingerprint)
	}

	return Publisher{fingerprint: wire.Fingerprint(strings.ToUpper(fingerprint))}, nil
}

// Keys is a publisher with the key block it serves: what a signature is
// checked against. The zero value is nobody's, and nothing is signed by it.
type Keys struct {
	fingerprint wire.Fingerprint
	pinned, all []wire.Key
}

// Keys reads block, the armored public key block as the publisher serves it,
// and refuses what is not one. A block that does not hold the key pinned is
// read all the same: what it holds tells who did sign, and the refusal, an
// [ErrNoKey], comes with the signature.
func (p Publisher) Keys(block []byte) (Keys, error) {
	if p.fingerprint == "" {
		return Keys{}, refusal.Of(errNoPublisher)
	}

	all, err := wire.ParseKeys(block)
	if err != nil {
		return Keys{}, refusal.Of(err)
	}

	pinned := slices.DeleteFunc(slices.Clone(all), func(key wire.Key) bool {
		return key.Fingerprint != p.fingerprint
	})

	return Keys{fingerprint: p.fingerprint, pinned: pinned, all: all}, nil
}

// Signed reports whether signature, a detached signature as the publisher
// serves it, armored or not, is the publisher's over content: the bytes as
// they are. One of several signatures in the file is enough. It returns nil
// when it is, an error that is [integrity.ErrRefused] when it is not, and
// the content's own error when the content could not be read.
func (k Keys) Signed(content integrity.Content, signature []byte) error {
	if k.fingerprint == "" {
		return refusal.Of(errNoPublisher)
	}

	var unread error

	reading := func(into io.Writer) error {
		err := content(into)
		if err != nil {
			unread = err
		}

		return err
	}

	_, err := wire.VerifyDetached(reading, signature, k.pinned)
	if err == nil {
		return nil
	}

	other, otherErr := wire.VerifyDetached(reading, signature, k.all)

	switch {
	case unread != nil:
		return fmt.Errorf("openpgp: reading the content: %w", unread)
	case otherErr == nil:
		return k.another(other)
	default:
		return k.refused(err)
	}
}

// Clearsigned reports whether message, a clearsigned message as the
// publisher serves it, is signed by the publisher, and returns the text the
// signature covers: line ends as line feeds, with one after the last line,
// and no blank at the end of a line. That text is all of the message a
// caller may read. One of several signatures is enough. The error is an
// [integrity.ErrRefused] when the message is not the publisher's.
func (k Keys) Clearsigned(message []byte) ([]byte, error) {
	if k.fingerprint == "" {
		return nil, refusal.Of(errNoPublisher)
	}

	verified, err := wire.VerifyClearsigned(message, k.pinned)
	if err == nil {
		return verified.Text, nil
	}

	if other, otherErr := wire.VerifyClearsigned(message, k.all); otherErr == nil {
		return nil, k.another(other.Signer)
	}

	return nil, k.refused(err)
}

// another refuses what a key of the block signed, which is not the one pinned.
func (k Keys) another(signer wire.Fingerprint) error {
	return refusal.Of(fmt.Errorf("%w: signed by the key %s, not by the one pinned, %s",
		wire.ErrSignature, signer, k.fingerprint))
}

// refused is the refusal of what no key of the block signed.
func (k Keys) refused(err error) error {
	if len(k.pinned) == 0 {
		return refusal.Of(fmt.Errorf("%w, %s", ErrNoKey, k.fingerprint))
	}

	return refusal.Of(err)
}
