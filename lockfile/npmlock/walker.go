package npmlock

import (
	"bytes"
	"encoding/json"
	"fmt"

	"blackmere.dev/skim/lockfile"
)

type walker struct {
	dec *json.Decoder

	data []byte
	base int

	depth int

	line    int
	counted int
}

func newWalker(data []byte, start int) *walker {
	dec := json.NewDecoder(bytes.NewReader(data[start:]))

	dec.UseNumber()
	return &walker{dec: dec, data: data, base: start, line: 1}
}

func (w *walker) offset() int {
	return w.base + int(w.dec.InputOffset())
}

func (w *walker) lineNow() int {
	end := w.offset()
	w.line += bytes.Count(w.data[w.counted:end], []byte{'\n'})
	w.counted = end
	return w.line
}

func (w *walker) malformed(what string) error {
	return fmt.Errorf("package-lock.json, line %d: %s: %w", w.lineNow(), what, lockfile.ErrMalformed)
}

func (w *walker) token() (json.Token, error) {
	tok, err := w.dec.Token()
	if err != nil {
		return nil, w.malformed("it is not valid JSON")
	}
	switch tok {
	case json.Delim('{'), json.Delim('['):
		w.depth++
		if w.depth > lockfile.MaxDepth {
			return nil, fmt.Errorf("package-lock.json, line %d: nested more than %d deep: %w",
				w.lineNow(), lockfile.MaxDepth, lockfile.ErrTooLarge)
		}
	case json.Delim('}'), json.Delim(']'):
		w.depth--
	}
	return tok, nil
}

func (w *walker) object(member func(key string) error) error {
	seen := make(map[string]bool)
	for w.dec.More() {
		tok, err := w.token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			return w.malformed("an object has a key that is not a string")
		}
		if seen[key] {
			return w.malformed("a key comes twice in one object")
		}
		seen[key] = true
		if err := member(key); err != nil {
			return err
		}
	}
	tok, err := w.token()
	if err != nil {
		return err
	}
	if tok != json.Delim('}') {
		return w.malformed("an object does not end")
	}
	return nil
}

func (w *walker) open() (bool, error) {
	tok, err := w.token()
	if err != nil {
		return false, err
	}
	switch tok {
	case nil:
		return false, nil
	case json.Delim('{'):
		return true, nil
	}
	return false, w.malformed("a value that has to be an object is not one")
}

func (w *walker) text() (string, error) {
	tok, err := w.token()
	if err != nil {
		return "", err
	}
	switch v := tok.(type) {
	case string:
		return v, nil
	case nil:
		return "", nil
	}
	return "", w.malformed("a name, version or address is not a string")
}

func (w *walker) flag() (bool, error) {
	tok, err := w.token()
	if err != nil {
		return false, err
	}
	switch v := tok.(type) {
	case bool:
		return v, nil
	case nil:
		return false, nil
	}
	return false, w.malformed("a value that has to be true or false is not")
}

func (w *walker) skipValue() error {
	tok, err := w.token()
	if err != nil {
		return err
	}
	return w.skip(tok)
}

func (w *walker) skip(tok json.Token) error {
	if tok != json.Delim('{') && tok != json.Delim('[') {
		return nil
	}
	outside := w.depth - 1
	for w.depth > outside {
		if _, err := w.token(); err != nil {
			return err
		}
	}
	return nil
}
