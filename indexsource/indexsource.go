package indexsource

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"blackmere.dev/skim/indexcopy"
)

const (
	DefaultURL = "https://api.blackmere.dev/index/v1/copy"

	DefaultListURL = "https://api.blackmere.dev/index/v1/suspicious"

	fetchTimeout = 45 * time.Second

	recheckAfter = time.Hour
)

var ErrNoCopy = errors.New("there is no copy of the Index to check against")

var ErrNoList = errors.New("there is no suspicious list to check against")

type Source struct {
	URL string

	Dir string

	Keys []ed25519.PublicKey

	Agent string

	Client *http.Client

	Now func() time.Time
}

type Got struct {
	Copy *indexcopy.Copy

	Problem string
}

type GotList struct {
	List *indexcopy.SuspiciousList

	Problem string
}

type file struct {
	kept, etag, checked string

	unreachable, address, short, what string
	none                              error
	open                              func(data []byte, keys []ed25519.PublicKey) (any, uint64, error)
}

var (
	copyFile = file{
		kept: "index-copy", etag: "index-copy.etag", checked: "index-copy.checked",
		unreachable: "The Index", address: "the Index's address", short: "the copy", what: "the copy of the Index",
		none: ErrNoCopy,
		open: func(data []byte, keys []ed25519.PublicKey) (any, uint64, error) {
			c, err := indexcopy.Open(data, keys)
			if err != nil {
				return nil, 0, err
			}
			return c, c.Seq, nil
		},
	}
	listFile = file{
		kept: "suspicious-list", etag: "suspicious-list.etag", checked: "suspicious-list.checked",
		unreachable: "The suspicious list", address: "the suspicious list's address", short: "the list", what: "the suspicious list",
		none: ErrNoList,
		open: func(data []byte, keys []ed25519.PublicKey) (any, uint64, error) {
			l, err := indexcopy.OpenSuspicious(data, keys)
			if err != nil {
				return nil, 0, err
			}
			return l, l.Seq, nil
		},
	}
)

func FromFile(path string, keys []ed25519.PublicKey) (*indexcopy.Copy, error) {
	data, err := readBounded(path)
	if err != nil {
		return nil, err
	}
	return indexcopy.Open(data, keys)
}

func ListFromFile(path string, keys []ed25519.PublicKey) (*indexcopy.SuspiciousList, error) {
	data, err := readBounded(path)
	if err != nil {
		return nil, err
	}
	return indexcopy.OpenSuspicious(data, keys)
}

func (s Source) Get(ctx context.Context) (Got, error) {
	v, problem, err := s.get(ctx, copyFile)
	if err != nil {
		return Got{}, err
	}
	return Got{Copy: v.(*indexcopy.Copy), Problem: problem}, nil
}

func (s Source) GetList(ctx context.Context) (GotList, error) {
	v, problem, err := s.get(ctx, listFile)
	if err != nil {
		return GotList{}, err
	}
	return GotList{List: v.(*indexcopy.SuspiciousList), Problem: problem}, nil
}

func (s Source) get(ctx context.Context, f file) (any, string, error) {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	kept, keptSeq := s.kept(f)

	if kept != nil && s.Dir != "" {
		if info, err := os.Stat(filepath.Join(s.Dir, f.checked)); err == nil {
			if age := now().Sub(info.ModTime()); age >= 0 && age < recheckAfter {
				return kept, "", nil
			}
		}
	}

	data, etag, unchanged, err := s.fetch(ctx, f, kept != nil)
	switch {
	case err != nil:
		return s.fallBack(f, kept, f.unreachable+" could not be reached ("+err.Error()+").")
	case unchanged:
		return kept, notKept(f, s.touchChecked(f, now())), nil
	}

	served, seq, err := f.open(data, s.Keys)
	if err != nil {
		return s.fallBack(f, kept, "What "+f.address+" served was refused: "+err.Error()+".")
	}
	if kept != nil && seq < keptSeq {
		return s.fallBack(f, kept, "What "+f.address+" served is older than "+f.short+" kept here, and was refused.")
	}

	return served, notKept(f, s.keep(f, data, etag, now())), nil
}

func notKept(f file, err error) string {
	if err == nil {
		return ""
	}
	return capital(f.what) + " could not be kept on this machine (" + plain(err).Error() + "), so it is fetched again on the next run."
}

func (s Source) fallBack(f file, kept any, problem string) (any, string, error) {
	if kept == nil {
		return nil, "", fmt.Errorf("%w: %s", f.none, strings.TrimSuffix(problem, "."))
	}
	return kept, problem, nil
}

func (s Source) kept(f file) (any, uint64) {
	if s.Dir == "" {
		return nil, 0
	}
	data, err := readBounded(filepath.Join(s.Dir, f.kept))
	if err != nil {
		return nil, 0
	}
	v, seq, err := f.open(data, s.Keys)
	if err != nil {
		return nil, 0
	}
	return v, seq
}

func (s Source) fetch(ctx context.Context, f file, haveKept bool) (data []byte, etag string, unchanged bool, err error) {
	if err := allowed(s.URL); err != nil {
		return nil, "", false, err
	}
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return nil, "", false, err
	}
	if s.Agent != "" {
		request.Header.Set("User-Agent", s.Agent)
	}
	if haveKept && s.Dir != "" {
		if tag, err := os.ReadFile(filepath.Join(s.Dir, f.etag)); err == nil && len(tag) > 0 && len(tag) < 256 {
			request.Header.Set("If-None-Match", strings.TrimSpace(string(tag)))
		}
	}
	client := s.Client
	if client == nil {
		client = &http.Client{}
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, "", false, plain(err)
	}
	defer func() {
		if closeErr := response.Body.Close(); err == nil && closeErr != nil {
			data, etag, unchanged, err = nil, "", false, plain(closeErr)
		}
	}()

	switch response.StatusCode {
	case http.StatusNotModified:
		if !haveKept {
			return nil, "", false, errors.New("the server said nothing has changed, and there is nothing kept to have changed")
		}
		return nil, "", true, nil
	case http.StatusOK:
	case http.StatusTooManyRequests:
		return nil, "", false, limited(response.Header, s.now())
	default:
		return nil, "", false, fmt.Errorf("the server answered %d", response.StatusCode)
	}
	data, err = io.ReadAll(io.LimitReader(response.Body, indexcopy.MaxFile+1))
	if err != nil {
		return nil, "", false, plain(err)
	}
	if len(data) > indexcopy.MaxFile {
		return nil, "", false, errors.New("what the server sent is larger than any copy")
	}
	return data, response.Header.Get("ETag"), false, nil
}

func (s Source) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func limited(h http.Header, now time.Time) error {
	what := "this address has asked for the Index's files more often than the Index allows"
	if q, w, ok := policy(h.Get("RateLimit-Policy")); ok {
		what = fmt.Sprintf("this address has asked for the Index's files %d times in %s, the most one address may", q, span(time.Duration(w)*time.Second))
	}
	if wait, ok := retryAfter(h.Get("Retry-After"), now); ok {
		what += "; it may ask again in " + span(wait)
	}
	return errors.New(what)
}

func policy(field string) (q, w int, ok bool) {
	first, _, _ := strings.Cut(field, ",")
	for _, param := range strings.Split(first, ";")[1:] {
		name, value, _ := strings.Cut(strings.TrimSpace(param), "=")
		n, err := strconv.Atoi(value)
		if err != nil || n <= 0 {
			continue
		}
		switch name {
		case "q":
			q = n
		case "w":
			w = n
		}
	}
	return q, w, q > 0 && w > 0
}

func retryAfter(field string, now time.Time) (time.Duration, bool) {
	field = strings.TrimSpace(field)
	if field == "" {
		return 0, false
	}
	if seconds, err := strconv.Atoi(field); err == nil {
		if seconds < 0 {
			return 0, false
		}
		return time.Duration(seconds) * time.Second, true
	}
	when, err := http.ParseTime(field)
	if err != nil {
		return 0, false
	}
	return max(when.Sub(now), 0), true
}

func span(d time.Duration) string {
	switch minutes := int((d + time.Minute - 1) / time.Minute); {
	case minutes <= 1:
		return "a minute"
	case minutes < 60:
		return fmt.Sprintf("%d minutes", minutes)
	case minutes%60 == 0 && minutes == 60:
		return "an hour"
	case minutes%60 == 0:
		return fmt.Sprintf("%d hours", minutes/60)
	default:
		return fmt.Sprintf("%d minutes", minutes)
	}
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func (s Source) keep(f file, data []byte, etag string, now time.Time) error {
	if s.Dir == "" {
		return nil
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	if err := replace(filepath.Join(s.Dir, f.kept), data); err != nil {
		return err
	}

	tagPath := filepath.Join(s.Dir, f.etag)
	if etag != "" && len(etag) < 256 {
		if err := replace(tagPath, []byte(etag)); err != nil {
			return err
		}
	} else if err := os.Remove(tagPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return s.touchChecked(f, now)
}

func (s Source) touchChecked(f file, now time.Time) error {
	if s.Dir == "" {
		return nil
	}
	path := filepath.Join(s.Dir, f.checked)
	if err := replace(path, nil); err != nil {
		return err
	}
	return os.Chtimes(path, now, now)
}

func replace(path string, data []byte) (err error) {
	temporary, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			if removeErr := os.Remove(temporary.Name()); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				err = errors.Join(err, removeErr)
			}
		}
	}()
	if _, err = temporary.Write(data); err != nil {
		return errors.Join(err, temporary.Close())
	}
	if err = temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}

func readBounded(path string) (data []byte, err error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, plain(err)
	}
	defer func() {
		if closeErr := file.Close(); err == nil && closeErr != nil {
			data, err = nil, plain(closeErr)
		}
	}()
	data, err = io.ReadAll(io.LimitReader(file, indexcopy.MaxFile+1))
	if err != nil {
		return nil, plain(err)
	}
	if len(data) > indexcopy.MaxFile {
		return nil, fmt.Errorf("%s is larger than any copy of the Index", filepath.Base(path))
	}
	return data, nil
}

func allowed(address string) error {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%q is not an address", address)
	}
	if u.User != nil {
		return errors.New("the Index's address may not carry a name or a password")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if host := u.Hostname(); host == "127.0.0.1" || host == "::1" || host == "localhost" {
			return nil
		}
	}
	return fmt.Errorf("the Index's address must be https: %q is not", address)
}

func plain(err error) error {
	var urlError *url.Error
	if errors.As(err, &urlError) {
		if urlError.Timeout() {
			return errors.New("it took too long")
		}
		return urlError.Err
	}
	var pathError *os.PathError
	if errors.As(err, &pathError) {
		return fmt.Errorf("%s: %w", filepath.Base(pathError.Path), pathError.Err)
	}
	return err
}
