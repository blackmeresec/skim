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
	"strings"
	"time"

	"blackmere.dev/skim/indexcopy"
)

const (
	DefaultURL = "https://api.blackmere.dev/index/v1/copy"

	fetchTimeout = 45 * time.Second

	recheckAfter = time.Hour

	keptName    = "index-copy"
	etagName    = "index-copy.etag"
	checkedName = "index-copy.checked"
)

var ErrNoCopy = errors.New("there is no copy of the Index to check against")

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

func FromFile(path string, keys []ed25519.PublicKey) (*indexcopy.Copy, error) {
	data, err := readBounded(path)
	if err != nil {
		return nil, err
	}
	return indexcopy.Open(data, keys)
}

func (s Source) Get(ctx context.Context) (Got, error) {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	kept := s.kept()

	if kept != nil && s.Dir != "" {
		if info, err := os.Stat(filepath.Join(s.Dir, checkedName)); err == nil {
			if age := now().Sub(info.ModTime()); age >= 0 && age < recheckAfter {
				return Got{Copy: kept}, nil
			}
		}
	}

	data, etag, unchanged, err := s.fetch(ctx, kept != nil)
	switch {
	case err != nil:
		return s.fallBack(kept, "The Index could not be reached ("+err.Error()+").")
	case unchanged:
		return Got{Copy: kept, Problem: notKept(s.touchChecked(now()))}, nil
	}

	served, err := indexcopy.Open(data, s.Keys)
	if err != nil {
		return s.fallBack(kept, "What the Index's address served was refused: "+err.Error()+".")
	}
	if kept != nil && served.Seq < kept.Seq {
		return s.fallBack(kept, "What the Index's address served is older than the copy kept here, and was refused.")
	}

	return Got{Copy: served, Problem: notKept(s.keep(data, etag, now()))}, nil
}

func notKept(err error) string {
	if err == nil {
		return ""
	}
	return "The copy of the Index could not be kept on this machine (" + plain(err).Error() + "), so it is fetched again on the next run."
}

func (s Source) fallBack(kept *indexcopy.Copy, problem string) (Got, error) {
	if kept == nil {
		return Got{}, fmt.Errorf("%w: %s", ErrNoCopy, strings.TrimSuffix(problem, "."))
	}
	return Got{Copy: kept, Problem: problem}, nil
}

func (s Source) kept() *indexcopy.Copy {
	if s.Dir == "" {
		return nil
	}
	data, err := readBounded(filepath.Join(s.Dir, keptName))
	if err != nil {
		return nil
	}
	c, err := indexcopy.Open(data, s.Keys)
	if err != nil {
		return nil
	}
	return c
}

func (s Source) fetch(ctx context.Context, haveKept bool) (data []byte, etag string, unchanged bool, err error) {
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
		if tag, err := os.ReadFile(filepath.Join(s.Dir, etagName)); err == nil && len(tag) > 0 && len(tag) < 256 {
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

func (s Source) keep(data []byte, etag string, now time.Time) error {
	if s.Dir == "" {
		return nil
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	if err := replace(filepath.Join(s.Dir, keptName), data); err != nil {
		return err
	}

	tagPath := filepath.Join(s.Dir, etagName)
	if etag != "" && len(etag) < 256 {
		if err := replace(tagPath, []byte(etag)); err != nil {
			return err
		}
	} else if err := os.Remove(tagPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return s.touchChecked(now)
}

func (s Source) touchChecked(now time.Time) error {
	if s.Dir == "" {
		return nil
	}
	path := filepath.Join(s.Dir, checkedName)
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
