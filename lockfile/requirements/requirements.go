package requirements

import (
	"fmt"
	"strings"

	"blackmere.dev/skim/lockfile"
)

const format = "requirements.txt"

type reader struct {
	packages    []lockfile.Package
	unpinned    int
	notRegistry int

	other string

	noIndex bool

	known   bool
	unknown bool
}

func Read(data []byte) (lockfile.Result, error) {
	if len(data) > lockfile.MaxFile {
		return lockfile.Result{}, fmt.Errorf("a requirements file of %d bytes: %w", len(data), lockfile.ErrTooLarge)
	}
	text, err := decode(data)
	if err != nil {
		return lockfile.Result{}, err
	}
	var r reader
	if err := r.read(text); err != nil {
		return lockfile.Result{}, err
	}
	if r.unknown && !r.known {
		return lockfile.Result{}, fmt.Errorf("no line reads as a requirement or an option: %w", lockfile.ErrNotThisFormat)
	}
	from, registry := lockfile.Public, ""
	if r.other != "" {
		from, registry = lockfile.OtherRegistry, r.other
	}
	for i := range r.packages {
		r.packages[i].From = from
		r.packages[i].Registry = registry
	}
	return lockfile.Result{
		Packages:    lockfile.Finish(r.packages),
		NotRegistry: r.notRegistry,
		Unpinned:    r.unpinned,
		Format:      format,
	}, nil
}

func (r *reader) read(text string) error {
	var joined []byte
	start := 0
	for number := 1; text != ""; number++ {
		var line string
		line, text = nextLine(text)
		comment := isComment(line)
		if strings.HasSuffix(line, `\`) && !comment {
			if start == 0 {
				start = number
			}
			joined = append(joined, strings.Trim(line, `\`)...)
			continue
		}
		if start == 0 {
			if err := r.line(number, line); err != nil {
				return err
			}
			continue
		}
		if comment {
			joined = append(joined, ' ')
		}
		joined = append(joined, line...)
		if err := r.line(start, string(joined)); err != nil {
			return err
		}
		joined = joined[:0]
		start = 0
	}
	if start != 0 {
		return r.line(start, string(joined))
	}
	return nil
}

func (r *reader) line(number int, line string) error {
	line = trimSpace(cutComment(line))
	if line == "" {
		return nil
	}
	args, options := splitArgs(line)
	if args != "" {
		r.requirement(number, args)
	} else {
		r.options(options)
	}
	if len(r.packages)+r.unpinned+r.notRegistry > lockfile.MaxPackages {
		return fmt.Errorf("a requirements file naming more than %d packages: %w", lockfile.MaxPackages, lockfile.ErrTooLarge)
	}
	return nil
}

func (r *reader) requirement(number int, args string) {
	if isURL(args) {
		r.known = true
		r.notRegistry++
		return
	}

	spec, _, _ := strings.Cut(args, ";")
	spec = trimSpace(spec)
	if isArchive(spec) {
		r.known = true
		r.notRegistry++
		return
	}
	req, ok := parseRequirement(spec)
	switch {
	case ok && req.url:
		r.known = true
		r.notRegistry++
	case ok:
		r.known = true
		version, pinned := pin(req.clauses)
		if pinned && validName(req.name) && lockfile.PlainField(version) {
			r.packages = append(r.packages, lockfile.Package{
				Ecosystem: lockfile.PyPI,
				Name:      req.name,
				Version:   version,
				Line:      number,
			})
		} else {
			r.unpinned++
		}
	case looksLikePath(spec):

		r.notRegistry++
	default:
		r.unknown = true
		r.unpinned++
	}
}

func (r *reader) options(s string) {
	o, ok := parseOptions(s)
	if !ok {
		r.unknown = true
		return
	}
	if o.count == 0 {
		return
	}
	r.known = true
	if o.editable {
		r.notRegistry++
		return
	}

	if o.noIndex {
		r.noIndex = true
		r.other = ""
	}
	if r.noIndex {
		return
	}
	if o.index != "" {
		r.other = otherRegistry(o.index)
	}
	for _, extra := range o.extras {
		if r.other == "" {
			r.other = otherRegistry(extra)
		}
	}
}

func otherRegistry(address string) string {
	from, host := lockfile.RegistryOf(lockfile.PyPI, address)
	if from != lockfile.OtherRegistry {
		return ""
	}
	return host
}
