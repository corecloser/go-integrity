// Package cms tells whether the publisher a program pins by its certificate
// signed some content: a detached CMS signature (RFC 5652, the PKCS#7 file a
// vendor publishes beside a download) by a code-signing certificate.
//
// A certificate authority's root vouches for every customer it sold a
// certificate to, so the root alone pins nobody. The pin is the root, by the
// SHA-256 of its certificate, and the publisher's name as its certificate
// writes it: common name and organization.
//
//	publisher, err := cms.ParsePublisher(cms.Pin{Root: root, CommonName: name, Organization: organization})
//	// ...
//	err = publisher.Signed(content, signature, time.Now())
//
// The time is the caller's to give: nothing here reads a clock. A certificate
// lasts a year or three, and what it signed is used for longer; a pin that
// names a timestamp authority's root too holds the certificate to the time
// that authority says the signature was made (RFC 3161), for as long as the
// authority is believed.
//
// No root is looked for in the system's store, and no revocation is read.
package cms

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/forkcloser/go-integrity"
	wire "github.com/forkcloser/go-integrity/internal/cms"
	"github.com/forkcloser/go-integrity/internal/refusal"
)

var (
	errNoPublisher = errors.New("cms: no publisher is pinned")
	errNoTime      = errors.New("cms: no time is given to hold the certificate to")
	errName        = errors.New("cms: a pin names the publisher by common name and organization, both")
	errAnother     = errors.New("cms: signed by the certificate")
	errRoot        = errors.New("cms: not the SHA-256 of a root certificate, 64 hexadecimal digits")
)

// Pin is who a program pins.
type Pin struct {
	// Root is the SHA-256 of the root certificate the publisher's certificate
	// chains to, in hexadecimal.
	Root string
	// CommonName and Organization are the publisher's, as its certificate
	// writes them: the one organization it names.
	CommonName, Organization string
	// TimestampRoot, when it is not empty, is the SHA-256 of the root
	// certificate of the timestamp authority trusted to say when a signature
	// was made. Only a signature that authority dated is the publisher's then.
	TimestampRoot string
}

// Publisher is a pin read, with the certificates served for it. The zero
// value is nobody, and has signed nothing.
type Publisher struct {
	pin    Pin
	served []*x509.Certificate
}

// ParsePublisher reads a pin and refuses what is not one. It reads nothing
// else, so a pin is checked where it is written, before anything is fetched.
func ParsePublisher(pin Pin) (Publisher, error) {
	if pin.CommonName == "" || pin.Organization == "" {
		return Publisher{}, errName
	}

	roots := []*string{&pin.Root}
	if pin.TimestampRoot != "" {
		roots = append(roots, &pin.TimestampRoot)
	}

	for _, root := range roots {
		if len(*root) != fingerprintDigits || strings.Trim(*root, "0123456789abcdefABCDEF") != "" {
			return Publisher{}, fmt.Errorf("%w: %q", errRoot, *root)
		}

		*root = strings.ToLower(*root)
	}

	return Publisher{pin: pin}, nil
}

const fingerprintDigits = 64

// Roots is the publisher with the certificates of served added to those a
// pinned root is looked for among: a file an authority publishes, as PEM, as
// DER or as a certificates-only PKCS#7. It refuses what is none. A signature
// may carry its root, and Roots is then not needed; it is called once for
// each file served otherwise, the timestamp authority's included. A
// certificate is trusted for the pin that names it, never for being served.
func (p Publisher) Roots(served []byte) (Publisher, error) {
	if p.pin.Root == "" {
		return Publisher{}, refusal.Of(errNoPublisher)
	}

	certificates, err := wire.ParseCertificates(served)
	if err != nil {
		return Publisher{}, refusal.Of(fmt.Errorf("cms: %w", err))
	}

	p.served = slices.Concat(p.served, certificates)

	return p, nil
}

// Signed reports whether signature, a detached CMS signature as the
// publisher serves it, is over content by a code-signing certificate that
// bears the name pinned and chains to the root pinned.
//
// The certificate is held to now, the present as the caller gives it. When
// the pin names a timestamp authority, it is held to the time that authority
// dated the signature instead, which is not after now, and a signature the
// authority did not date is refused.
//
// It returns nil when the signature is the publisher's, an error that is
// [integrity.ErrRefused] when it is not, and the content's own error when
// the content could not be read.
func (p Publisher) Signed(content integrity.Content, signature []byte, now time.Time) error {
	switch {
	case p.pin.Root == "":
		return refusal.Of(errNoPublisher)
	// A chain verified at no time is verified at the clock's.
	case now.IsZero():
		return refusal.Of(errNoTime)
	}

	var unread error

	reading := func(into io.Writer) error {
		err := content(into)
		if err != nil {
			unread = err
		}

		return err
	}

	var (
		verified wire.Verified
		err      error
	)

	if p.pin.TimestampRoot == "" {
		verified, err = wire.Verify(reading, signature, p.served, p.pin.Root, now)
	} else {
		authority := wire.Authority{Roots: p.served, Fingerprint: p.pin.TimestampRoot}
		verified, err = wire.VerifyDated(reading, signature, p.served, p.pin.Root, authority, now)
	}

	switch {
	case err == nil:
	case unread != nil:
		return fmt.Errorf("cms: reading the content: %w", unread)
	default:
		return refusal.Of(fmt.Errorf("cms: %w", err))
	}

	subject := verified.Signer.Subject
	if subject.CommonName != p.pin.CommonName || !slices.Equal(subject.Organization, []string{p.pin.Organization}) {
		return refusal.Of(fmt.Errorf("%w of %q (%q), not of %q (%q)", errAnother,
			subject.CommonName, strings.Join(subject.Organization, ", "), p.pin.CommonName, p.pin.Organization))
	}

	return nil
}
