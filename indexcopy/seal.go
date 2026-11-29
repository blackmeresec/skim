package indexcopy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

type kind struct {
	context string

	title string

	what string

	noun string

	errSignature error
}

var (
	theCopy = kind{
		context:      signingContext,
		title:        bodyTitle,
		what:         "the copy of the Index",
		noun:         "copy",
		errSignature: ErrSignature,
	}
	theList = kind{
		context:      "blackmere suspicious list 1\n",
		title:        "blackmere suspicious list",
		what:         "the suspicious list",
		noun:         "list",
		errSignature: ErrSuspiciousSignature,
	}
)

func (k kind) signed(payload []byte) []byte {
	message := make([]byte, 0, len(k.context)+len(payload))
	message = append(message, k.context...)
	return append(message, payload...)
}

func openSigned(data []byte, trusted []ed25519.PublicKey, k kind) ([]byte, error) {
	if len(data) > MaxFile {
		return nil, fmt.Errorf("%s is %d bytes, over the %d this program takes", k.what, len(data), MaxFile)
	}
	if len(data) < headerLen || string(data[:len(magic)]) != magic {
		return nil, k.errSignature
	}
	id := data[len(magic) : len(magic)+keyIDLen]
	signature := data[len(magic)+keyIDLen : headerLen]
	payload := data[headerLen:]

	held := false
	for _, key := range trusted {
		if len(key) != ed25519.PublicKeySize {
			continue
		}
		if want := KeyID(key); !bytes.Equal(id, want[:]) {
			continue
		}
		if ed25519.Verify(key, k.signed(payload), signature) {
			held = true
			break
		}
	}
	if !held {
		return nil, k.errSignature
	}

	zr, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("%s is signed but cannot be read: %w", k.what, err)
	}

	zr.Multistream(false)
	body, err := io.ReadAll(io.LimitReader(zr, MaxBody+1))
	if err != nil {
		return nil, fmt.Errorf("%s is signed but cannot be read: %w", k.what, err)
	}
	if len(body) > MaxBody {
		return nil, fmt.Errorf("%s is larger than the %d bytes this program takes", k.what, MaxBody)
	}
	return body, nil
}

func lines(body []byte) *bufio.Scanner {
	s := bufio.NewScanner(bytes.NewReader(body))
	s.Buffer(make([]byte, 0, 64<<10), maxLine)
	return s
}

func readHead(s *bufio.Scanner, body []byte, k kind) (Head, int, error) {
	if !s.Scan() {
		return Head{}, 0, fmt.Errorf("%s is empty", k.what)
	}
	title, form, _ := strings.Cut(s.Text(), "\t")
	if title != k.title {
		return Head{}, 0, fmt.Errorf("%s does not begin as one", k.what)
	}
	if form != bodyForm {
		return Head{}, 0, fmt.Errorf("%s is written in form %q, which this version of the program cannot read: a newer one can", k.what, form)
	}

	var (
		head     Head
		declared = -1
		haveMade bool
	)
	for s.Scan() {
		line := s.Text()
		if line == "" {
			break
		}
		name, value, _ := strings.Cut(line, "\t")
		switch name {
		case "made":

			made, err := time.Parse(time.RFC3339, value)
			if err != nil || made.IsZero() || made.UTC().Format(time.RFC3339) != value {
				return Head{}, 0, fmt.Errorf("%s has a time that is not one: %q", k.what, value)
			}
			head.Made, haveMade = made.UTC(), true
		case "seq":
			seq, err := strconv.ParseUint(value, 10, 64)
			if err != nil || seq == 0 {
				return Head{}, 0, fmt.Errorf("%s has a sequence number that is not one: %q", k.what, value)
			}
			head.Seq = seq
		case "entries":
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 {
				return Head{}, 0, fmt.Errorf("%s has a count that is not one: %q", k.what, value)
			}
			declared = n
		}
	}
	if !haveMade || head.Seq == 0 || declared < 0 {
		return Head{}, 0, fmt.Errorf("%s does not say when it was made, its sequence number or how many entries it has", k.what)
	}

	if most := len(body) / minEntryLine; declared > most {
		return Head{}, 0, fmt.Errorf("%s says it has %d entries and is too small to hold them", k.what, declared)
	}
	return head, declared, nil
}

func checkSealing(head Head, key ed25519.PrivateKey, k kind) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("the signing key is not an Ed25519 private key")
	}
	if head.Seq == 0 {
		return fmt.Errorf("a %s needs a sequence number above zero", k.noun)
	}
	if head.Made.IsZero() {
		return fmt.Errorf("a %s needs the time it was made", k.noun)
	}
	return nil
}

func writeHead(body *bytes.Buffer, head Head, entries int, k kind) {
	fmt.Fprintf(body, "%s\t%s\n", k.title, bodyForm)
	fmt.Fprintf(body, "made\t%s\n", head.Made.UTC().Format(time.RFC3339))
	fmt.Fprintf(body, "seq\t%d\n", head.Seq)
	fmt.Fprintf(body, "entries\t%d\n", entries)
	body.WriteByte('\n')
}

func writeSigned(w io.Writer, body []byte, key ed25519.PrivateKey, k kind) error {
	if len(body) > MaxBody {
		return fmt.Errorf("the body is %d bytes, over the %d a reader takes", len(body), MaxBody)
	}

	var payload bytes.Buffer
	zw, err := gzip.NewWriterLevel(&payload, gzip.BestCompression)
	if err != nil {
		return err
	}
	if _, err := zw.Write(body); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if headerLen+payload.Len() > MaxFile {
		return fmt.Errorf("the %s is %d bytes, over the %d a reader takes", k.noun, headerLen+payload.Len(), MaxFile)
	}

	public, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return errors.New("the signing key has no Ed25519 public half")
	}
	id := KeyID(public)
	signature := ed25519.Sign(key, k.signed(payload.Bytes()))

	for _, part := range [][]byte{[]byte(magic), id[:], signature, payload.Bytes()} {
		if _, err := w.Write(part); err != nil {
			return err
		}
	}
	return nil
}
