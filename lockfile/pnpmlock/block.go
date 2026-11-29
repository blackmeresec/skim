package pnpmlock

import (
	"bytes"
	"fmt"

	"blackmere.dev/skim/lockfile"
)

type frame struct {
	indent int
	seq    bool
	key    []byte
}

type blockLine struct {
	seq bool

	explicit bool
	hasKey   bool
	key      []byte

	keyCol int

	keyLine int

	value []byte
}

type explicitKey struct {
	key    []byte
	indent int
	line   int
}

type pendingEntry struct {
	key           []byte
	line          int
	res           resolution
	hasResolution bool
}

type blockReader struct {
	c       *collector
	style   keyStyle
	version string
	frames  []frame

	open int

	literal    int
	pending    explicitKey
	hasPending bool
	entry      pendingEntry
	inEntry    bool
}

func readBlockDocument(doc document, c *collector) (string, error) {
	r := blockReader{c: c, frames: []frame{{}}, open: -1, literal: -1}
	num := doc.first
	for rest := doc.body; len(rest) > 0; num++ {
		var raw []byte
		raw, rest, _ = bytes.Cut(rest, []byte("\n"))
		if err := r.line(bytes.TrimSuffix(raw, []byte("\r")), num); err != nil {
			return "", err
		}
	}
	if r.version == "" {
		return "", fmt.Errorf("pnpm-lock.yaml with no lockfileVersion: %w", lockfile.ErrNotThisFormat)
	}
	if r.hasPending {
		return "", malformed(r.pending.line, "a YAML explicit key with no value")
	}
	return r.version, r.finishEntry()
}

func (r *blockReader) line(raw []byte, num int) error {
	indent := 0
	for indent < len(raw) && raw[indent] == ' ' {
		indent++
	}
	text := raw[indent:]

	if r.version == "" && len(text) > 0 && text[0] != '#' && (indent != 0 || !bytes.HasPrefix(text, []byte("lockfileVersion:"))) {
		return fmt.Errorf("pnpm-lock.yaml starts with lockfileVersion, and this file does not: %w", lockfile.ErrNotThisFormat)
	}
	if i := bytes.IndexAny(raw, "\t\r"); i >= 0 {
		if raw[i] == '\t' {
			return malformed(num, "a tab, where pnpm indents with spaces and writes no tab")
		}

		return malformed(num, "a carriage return that does not end a line")
	}
	if r.literal >= 0 {
		if len(text) == 0 || indent > r.literal {
			return nil
		}
		r.literal = -1
	}
	if len(text) == 0 || text[0] == '#' {
		return nil
	}
	if indent == 0 && documentMarker(text) {
		return malformed(num, "a YAML document after the ones pnpm writes")
	}
	return r.content(text, indent, num)
}

func documentMarker(line []byte) bool {
	if len(line) < 3 || (string(line[:3]) != "---" && string(line[:3]) != "...") {
		return false
	}
	return len(line) == 3 || isBlank(line[3])
}

func (r *blockReader) content(text []byte, indent, num int) error {
	if r.hasPending {
		r.hasPending = false
		return r.explicitValue(text, indent, num)
	}
	l, err := parseLine(text, indent, num)
	if err != nil {
		return err
	}
	if l.explicit {
		if err := r.place(indent, false, num); err != nil {
			return err
		}
		r.pending, r.hasPending = explicitKey{key: l.key, indent: indent, line: num}, true
		return nil
	}
	return r.handle(l, indent, num)
}

func (r *blockReader) explicitValue(text []byte, indent, num int) error {
	p := r.pending
	if indent != p.indent || text[0] != ':' || (len(text) > 1 && text[1] != ' ') {
		return malformed(num, "a YAML explicit key with no value after it")
	}
	rest := bytes.TrimLeft(text[1:], " ")
	nested := false
	if len(rest) > 0 && rest[0] != '#' && rest[0] != '|' && rest[0] != '>' {
		if rest[0] == '-' && (len(rest) == 1 || rest[1] == ' ') {
			nested = true
		} else {
			_, _, isKey, err := cutKey(rest, num)
			if err != nil {
				return err
			}
			nested = isKey
		}
	}
	l := blockLine{hasKey: true, key: p.key, keyCol: indent, keyLine: p.line}
	if !nested && (len(rest) == 0 || rest[0] != '#') {
		l.value = rest
	}
	if err := r.handle(l, indent, num); err != nil {
		return err
	}
	if nested {
		return r.content(rest, indent+len(text)-len(rest), num)
	}
	return nil
}

func parseLine(text []byte, indent, num int) (blockLine, error) {
	l := blockLine{keyCol: indent, keyLine: num}
	if text[0] == '?' && (len(text) == 1 || text[1] == ' ') {
		key := bytes.TrimLeft(text[1:], " ")
		if len(key) == 0 || key[0] == '#' {
			return l, malformed(num, "a YAML explicit key with nothing in it")
		}
		key, err := scalar(key, num)
		l.explicit, l.hasKey, l.key = true, true, key
		return l, err
	}
	if text[0] == '-' && (len(text) == 1 || text[1] == ' ') {
		l.seq = true
		rest := bytes.TrimLeft(text[1:], " ")
		l.keyCol = indent + len(text) - len(rest)
		text = rest
		if len(text) == 0 || text[0] == '#' {
			return l, nil
		}
		if text[0] == '-' && (len(text) == 1 || text[1] == ' ') {
			return l, malformed(num, "a list inside a list on one line")
		}
	}
	key, value, isKey, err := cutKey(text, num)
	if err != nil {
		return l, err
	}
	if !isKey {
		if !l.seq {
			return l, malformed(num, "a line that is neither a key nor a list item")
		}
		l.value = text
		return l, nil
	}
	l.hasKey, l.key = true, key
	l.value = bytes.TrimLeft(value, " ")
	if len(l.value) > 0 && l.value[0] == '#' {
		l.value = nil
	}
	return l, nil
}

func cutKey(text []byte, num int) (key, rest []byte, isKey bool, err error) {
	switch text[0] {
	case '\'', '"':
		k, n, err := quoted(text, num)
		if err != nil {
			return nil, nil, false, err
		}
		after := text[n:]
		if len(after) > 0 && after[0] == ':' && (len(after) == 1 || after[1] == ' ') {
			return k, after[1:], true, nil
		}
		return nil, nil, false, nil
	case '{', '[', '|', '>':
		return nil, nil, false, nil
	}
	if err := plainStart(text, false, num); err != nil {
		return nil, nil, false, err
	}
	for i, b := range text {
		switch {
		case b == ':' && (i+1 == len(text) || text[i+1] == ' '):
			key := bytes.TrimRight(text[:i], " ")
			if string(key) == "<<" {
				return nil, nil, false, malformed(num, "a YAML merge key")
			}
			return key, text[i+1:], true, nil
		case b == '#' && i > 0 && text[i-1] == ' ':
			return nil, nil, false, nil
		}
	}
	return nil, nil, false, nil
}

func (r *blockReader) place(indent int, seq bool, num int) error {
	if r.open >= 0 {
		if indent > r.open {
			if err := r.push(frame{indent: indent, seq: seq}, num); err != nil {
				return err
			}
		}
		r.open = -1
	}
	for len(r.frames) > 1 && r.frames[len(r.frames)-1].indent > indent {
		r.frames = r.frames[:len(r.frames)-1]
	}
	top := r.frames[len(r.frames)-1]
	if top.indent != indent {
		return malformed(num, "an indentation that matches no line above it")
	}
	if top.seq != seq {
		return malformed(num, "a list item and a key at one indentation")
	}
	return nil
}

func (r *blockReader) push(f frame, num int) error {
	if len(r.frames) >= lockfile.MaxDepth {
		return tooDeep(num)
	}
	r.frames = append(r.frames, f)
	return nil
}

func (r *blockReader) handle(l blockLine, indent, num int) error {
	if err := r.place(indent, l.seq, num); err != nil {
		return err
	}
	if !l.seq {
		r.frames[len(r.frames)-1].key = l.key
	} else if l.hasKey {
		if err := r.push(frame{indent: l.keyCol, key: l.key}, num); err != nil {
			return err
		}
	}
	if err := r.checkShape(num); err != nil {
		return err
	}
	if len(l.value) == 0 {
		r.open = l.keyCol
		if !l.hasKey {
			r.open = indent
		}
	}
	if !l.hasKey {
		return r.anyValue(l.value, indent, num)
	}
	return r.keyLine(len(r.frames)-1, l, num)
}

func (r *blockReader) checkShape(num int) error {
	if string(r.frames[0].key) != "packages" {
		return nil
	}
	for i := 1; i < len(r.frames) && i <= 3; i++ {
		if r.frames[i].seq && (i < 3 || string(r.frames[2].key) == "resolution") {
			return malformed(num, "a list where pnpm writes a map")
		}
	}
	return nil
}

func (r *blockReader) keyLine(kd int, l blockLine, num int) error {
	if kd == 0 {
		if err := r.finishEntry(); err != nil {
			return err
		}
		return r.topKey(l, num)
	}
	switch section := r.frames[0].key; {
	case string(section) == "packages":
		return r.packagesKey(kd, l, num)
	case string(section) == "importers":
		return r.dependencyKey(2, kd, l, num)
	case dependencyGroup(section):
		return r.dependencyKey(0, kd, l, num)
	}
	return r.anyValue(l.value, l.keyCol, num)
}

func (r *blockReader) topKey(l blockLine, num int) error {
	switch string(l.key) {
	case "lockfileVersion":
		if r.version != "" {
			return malformed(num, "lockfileVersion twice")
		}
		v, err := scalar(l.value, num)
		if err != nil {
			return err
		}
		if !lockfile.PlainField(string(v)) {
			return malformed(num, "a lockfileVersion that is not a plain version")
		}
		style, err := styleOf(string(v))
		if err != nil {
			return err
		}
		r.version, r.style = string(v), style
		return nil
	case "packages", "importers", "dependencies", "devDependencies", "optionalDependencies":
		return blockOnly(l.value, num)
	}
	return r.anyValue(l.value, 0, num)
}

func (r *blockReader) packagesKey(kd int, l blockLine, num int) error {
	switch {
	case kd == 1:
		if err := r.finishEntry(); err != nil {
			return err
		}
		r.entry, r.inEntry = pendingEntry{key: l.key, line: l.keyLine}, true
		return blockOnly(l.value, num)
	case kd == 2 && string(l.key) == "resolution":
		return r.resolutionLine(l.value, num)
	case kd == 3 && string(r.frames[2].key) == "resolution" && sourceField(l.key) != 0:
		if len(l.value) == 0 {
			return malformed(num, "a field of a resolution with no value")
		}
		v, err := scalar(l.value, num)
		if err != nil {
			return err
		}
		return r.entry.res.field(sourceField(l.key), v, num)
	}
	return r.anyValue(l.value, l.keyCol, num)
}

func (r *blockReader) resolutionLine(v []byte, num int) error {
	if r.entry.hasResolution {
		return malformed(num, "an entry with two resolutions")
	}
	r.entry.hasResolution = true
	if len(v) == 0 {
		return nil
	}
	if v[0] != '{' {
		return malformed(num, "a resolution that is not a map")
	}
	return flowLine(v, num, func(f *flowReader, key []byte) error {
		bit := sourceField(key)
		if bit == 0 {
			return f.skip(1)
		}
		value, err := f.scalarValue()
		if err != nil {
			return err
		}
		return r.entry.res.field(bit, value, num)
	})
}

func (r *blockReader) dependencyKey(g, kd int, l blockLine, num int) error {
	switch {
	case kd < g:
		return blockOnly(l.value, num)
	case kd == g:
		if dependencyGroup(l.key) {
			return blockOnly(l.value, num)
		}
	case !dependencyGroup(r.frames[g].key):
	case kd == g+1:

		if len(l.value) == 0 || l.value[0] == '{' {
			return blockOnly(l.value, num)
		}
		v, err := scalar(l.value, num)
		if err != nil || !isLink(v) {
			return err
		}
		return r.c.link(l.key, num)
	case kd == g+2 && string(l.key) == "version":
		v, err := scalar(l.value, num)
		if err != nil || !isLink(v) {
			return err
		}
		return r.c.link(r.frames[g+1].key, num)
	}
	return r.anyValue(l.value, l.keyCol, num)
}

func (r *blockReader) finishEntry() error {
	if !r.inEntry {
		return nil
	}
	r.inEntry = false
	return r.c.entry(r.style, r.entry.key, r.entry.line, r.entry.res)
}

func (r *blockReader) anyValue(v []byte, col, num int) error {
	if len(v) == 0 {
		return nil
	}
	switch v[0] {
	case '{', '[':
		return flowLine(v, num, nil)
	case '|', '>':
		if !blockScalarHeader(v) {
			return malformed(num, "a YAML block scalar with a header pnpm does not write")
		}
		r.literal = col
		return nil
	}
	_, err := scalar(v, num)
	return err
}

func blockScalarHeader(v []byte) bool {
	rest := v[1:]
	for range 2 {
		if len(rest) > 0 && (rest[0] == '+' || rest[0] == '-' || (rest[0] >= '1' && rest[0] <= '9')) {
			rest = rest[1:]
		}
	}
	return onlyComment(rest)
}

func blockOnly(v []byte, num int) error {
	if len(v) == 0 {
		return nil
	}
	if v[0] == '{' {
		empty := true
		err := flowLine(v, num, func(f *flowReader, _ []byte) error {
			empty = false
			return f.skip(1)
		})
		if err != nil || empty {
			return err
		}
	}
	return malformed(num, "a value where pnpm writes a block on the lines below")
}

func flowLine(v []byte, num int, each func(f *flowReader, key []byte) error) error {
	f := flowReader{src: v, line: num}
	var err error
	if each == nil {
		err = f.skip(0)
	} else {
		err = f.mapping(1, func(key []byte) error { return each(&f, key) })
	}
	if err != nil {
		return err
	}
	f.space()
	if f.pos != len(f.src) {
		return malformed(num, "something after a flow collection on its line")
	}
	return nil
}

func scalar(v []byte, num int) ([]byte, error) {
	if len(v) == 0 {
		return nil, nil
	}
	switch v[0] {
	case '\'', '"':
		text, n, err := quoted(v, num)
		if err != nil {
			return nil, err
		}
		if !onlyComment(v[n:]) {
			return nil, malformed(num, "something after a quoted value")
		}
		return text, nil
	case '{', '[':
		return nil, malformed(num, "a collection where pnpm writes a single value")
	}
	if err := plainStart(v, false, num); err != nil {
		return nil, err
	}
	text := v
	if i := bytes.Index(v, []byte(" #")); i >= 0 {
		text = v[:i]
	}
	text = bytes.TrimRight(text, " ")
	if bytes.Contains(text, []byte(": ")) || bytes.HasSuffix(text, []byte(":")) {
		return nil, malformed(num, "a key inside a value")
	}
	return text, nil
}

func onlyComment(rest []byte) bool {
	t := bytes.TrimLeft(rest, " ")
	return len(t) == 0 || (t[0] == '#' && len(t) < len(rest))
}
