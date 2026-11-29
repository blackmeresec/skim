package update

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"blackmere.dev/skim/release"
	"blackmere.dev/skim/version"
)

const (
	DefaultBase = "https://skim.blackmere.dev/releases"

	LatestFile = "latest.txt"

	maxLatest = 64
	maxSums   = 64 << 10
	maxSig    = 1 << 10
)

var maxProgram int64 = 128 << 20

type Source struct {
	Base string

	Agent string

	Client *http.Client

	Keys []*ecdsa.PublicKey
}

var releaseVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*(-[A-Za-z0-9]+)?$`)

func IsRelease(v string) bool {
	return len(v) <= 32 && releaseVersion.MatchString(v) && !strings.HasPrefix(v, "0.0.0")
}

func Newer(current, latest string) bool {
	if !IsRelease(current) || !IsRelease(latest) {
		return false
	}
	order, ok := version.Compare(version.NPM, latest, current)
	return ok && order > 0
}

func ParseLatest(body []byte) (string, error) {
	text := strings.TrimSpace(string(body))
	if !IsRelease(text) {
		return "", errors.New("the newest release's version, as the server gave it, is not a release's version")
	}
	return text, nil
}

func (s Source) Latest(ctx context.Context) (string, error) {
	body, err := s.get(ctx, LatestFile, maxLatest)
	if err != nil {
		return "", err
	}
	return ParseLatest(body)
}

func (s Source) Apply(ctx context.Context, current, latest, goos, goarch, exe string) error {
	if !Newer(current, latest) {
		return fmt.Errorf("%s is not newer than %s", latest, current)
	}
	name, ok := release.ProgramFor(goos, goarch)
	if !ok {
		return fmt.Errorf("the releases have no program for this system and chip (%s, %s)", goos, goarch)
	}
	sums, err := s.get(ctx, latest+"/"+release.SumsFile, maxSums)
	if err != nil {
		return err
	}
	signature, err := s.get(ctx, latest+"/"+release.SigFile, maxSig)
	if err != nil {
		return err
	}
	list, err := release.VerifySums(sums, signature, s.Keys)
	if err != nil {
		return fmt.Errorf("release %s: %w", latest, err)
	}
	want := ""
	for _, sum := range list {
		if sum.Name == name {
			want = sum.SHA256
		}
	}
	if want == "" {
		return fmt.Errorf("release %s lists no %s", latest, name)
	}
	return s.replace(ctx, latest+"/"+name, want, goos, exe)
}

func (s Source) replace(ctx context.Context, path, want, goos, exe string) (err error) {
	response, err := s.open(ctx, path)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := response.Body.Close(); err == nil && closeErr != nil {
			err = fmt.Errorf("downloading %s: %w", path, closeErr)
		}
	}()

	dir := filepath.Dir(exe)
	temporary, err := os.CreateTemp(dir, ".blackmere-update-*")
	if err != nil {
		return fmt.Errorf("making room for the new program beside the old: %w", err)
	}
	placed := false
	defer func() {
		if placed {
			return
		}
		if removeErr := os.Remove(temporary.Name()); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) && err == nil {
			err = fmt.Errorf("removing the download that was not used: %w", removeErr)
		}
	}()

	hash := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(temporary, hash), io.LimitReader(response.Body, maxProgram+1))
	if err := errors.Join(copyErr, closeIfOpen(temporary, copyErr)); err != nil {
		return fmt.Errorf("downloading %s: %w", path, err)
	}
	if written > maxProgram {
		return errors.Join(fmt.Errorf("%s is larger than any release's program", path), temporary.Close())
	}
	if got := hex.EncodeToString(hash.Sum(nil)); got != want {
		return errors.Join(fmt.Errorf("%s is not the program SHA256SUMS lists: what was downloaded is not what was released", path), temporary.Close())
	}
	if err := errors.Join(temporary.Chmod(0o755), temporary.Sync(), temporary.Close()); err != nil {
		return fmt.Errorf("writing the new program: %w", err)
	}
	if err := put(temporary.Name(), exe, goos); err != nil {
		return err
	}
	placed = true
	return nil
}

func closeIfOpen(f *os.File, copyErr error) error {
	if copyErr == nil {
		return nil
	}
	return f.Close()
}

func put(from, exe, goos string) error {
	if goos != "windows" {
		if err := os.Rename(from, exe); err != nil {
			return fmt.Errorf("putting the new program in place: %w", err)
		}
		return nil
	}
	old := OldFile(exe)
	if err := os.Remove(old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing %s: %w", old, err)
	}
	if err := os.Rename(exe, old); err != nil {
		return fmt.Errorf("setting the old program aside: %w", err)
	}
	if err := os.Rename(from, exe); err != nil {
		return errors.Join(fmt.Errorf("putting the new program in place: %w", err), os.Rename(old, exe))
	}
	return nil
}

func OldFile(exe string) string { return exe + ".old" }

func (s Source) get(ctx context.Context, path string, limit int64) (data []byte, err error) {
	response, err := s.open(ctx, path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := response.Body.Close(); err == nil && closeErr != nil {
			data, err = nil, fmt.Errorf("reading %s: %w", path, closeErr)
		}
	}()
	data, err = io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than it can be", path)
	}
	return data, nil
}

func (s Source) open(ctx context.Context, path string) (*http.Response, error) {
	address, err := joined(s.Base, path)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, fmt.Errorf("asking for %s: %w", path, err)
	}
	if s.Agent != "" {
		request.Header.Set("User-Agent", s.Agent)
	}
	client := s.Client
	if client == nil {
		client = &http.Client{}
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("asking for %s: %w", path, plain(err))
	}
	if response.StatusCode != http.StatusOK {
		return nil, errors.Join(fmt.Errorf("asking for %s: the server answered %s", path, response.Status), response.Body.Close())
	}
	return response, nil
}

func joined(base, path string) (string, error) {
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%q is not an address for releases", base)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%q is not an address for releases", base)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if host := u.Hostname(); host != "127.0.0.1" && host != "::1" && host != "localhost" {
			return "", fmt.Errorf("the address for releases must be https: %q is not", base)
		}
	default:
		return "", fmt.Errorf("the address for releases must be https: %q is not", base)
	}
	return u.String() + "/" + path, nil
}

func plain(err error) error {
	var urlError *url.Error
	if errors.As(err, &urlError) {
		return urlError.Err
	}
	return err
}
