package release

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type Sum struct {
	Name   string
	SHA256 string
}

var ErrSignature = errors.New("the signature on SHA256SUMS does not hold under this key")

func ParseSums(data []byte) ([]Sum, error) {
	if len(data) > maxSums {
		return nil, fmt.Errorf("%s is larger than any release's", SumsFile)
	}
	text := string(data)
	if text == "" {
		return nil, fmt.Errorf("%s names no file", SumsFile)
	}
	if !strings.HasSuffix(text, "\n") {
		return nil, fmt.Errorf("%s does not end with the end of a line", SumsFile)
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	sums := make([]Sum, 0, len(lines))
	seen := make(map[string]bool, len(lines))
	for i, line := range lines {
		hash, name, ok := strings.Cut(line, "  ")
		if !ok || !isSHA256(hash) {
			return nil, fmt.Errorf("%s, line %d, is not a SHA-256 in lowercase hex, two spaces and a name", SumsFile, i+1)
		}
		if !plainName(name) {
			return nil, fmt.Errorf("%s, line %d, names %q, which is not a plain file name of the folder", SumsFile, i+1, name)
		}
		if name == SumsFile || name == SigFile {
			return nil, fmt.Errorf("%s, line %d, names %s, which it cannot", SumsFile, i+1, name)
		}
		if seen[name] {
			return nil, fmt.Errorf("%s names %s twice", SumsFile, name)
		}
		seen[name] = true
		sums = append(sums, Sum{Name: name, SHA256: hash})
	}
	return sums, nil
}

func isSHA256(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}
	for i := range len(s) {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func plainName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case i > 0 && (c == '.' || c == '-' || c == '_'):
		default:
			return false
		}
	}
	return true
}

func Verify(dir string, key *ecdsa.PublicKey) ([]Sum, error) {
	data, err := readSmall(filepath.Join(dir, SumsFile), maxSums)
	if err != nil {
		return nil, err
	}
	signature, err := readSmall(filepath.Join(dir, SigFile), maxSig)
	if err != nil {
		return nil, err
	}
	if _, err := VerifySums(data, signature, []*ecdsa.PublicKey{key}); err != nil {
		return nil, err
	}
	return checkContents(dir, data)
}

func VerifySums(data, signature []byte, keys []*ecdsa.PublicKey) ([]Sum, error) {
	if len(data) > maxSums {
		return nil, fmt.Errorf("%s is larger than it can be", SumsFile)
	}
	if len(signature) > maxSig {
		return nil, fmt.Errorf("%s is larger than it can be", SigFile)
	}
	digest := sha256.Sum256(data)
	signed := false
	for _, key := range keys {
		if key != nil && ecdsa.VerifyASN1(key, digest[:], signature) {
			signed = true
			break
		}
	}
	if !signed {
		return nil, ErrSignature
	}
	return ParseSums(data)
}

func ProgramFor(goos, goarch string) (string, bool) {
	name := "blackmere-" + goos + "-" + goarch
	if goos == "windows" {
		name += ".exe"
	}
	for _, p := range Programs {
		if p == name {
			return name, true
		}
	}
	return "", false
}

func CheckFolder(dir string) ([]Sum, error) {
	data, err := readSmall(filepath.Join(dir, SumsFile), maxSums)
	if err != nil {
		return nil, err
	}
	return checkContents(dir, data)
}

func Sign(dir string, key *ecdsa.PrivateKey) error {
	data, err := readSmall(filepath.Join(dir, SumsFile), maxSums)
	if err != nil {
		return err
	}
	if _, err := checkContents(dir, data); err != nil {
		return fmt.Errorf("not signed: %w", err)
	}
	digest := sha256.Sum256(data)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return fmt.Errorf("signing: %w", err)
	}
	if err := writeInPlace(filepath.Join(dir, SigFile), signature); err != nil {
		return err
	}
	if _, err := Verify(dir, &key.PublicKey); err != nil {
		return fmt.Errorf("signed, and the folder does not verify: %w", err)
	}
	return nil
}

func writeInPlace(path string, data []byte) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("writing %s: %w", filepath.Base(path), err)
	}
	defer func() {
		if err != nil {
			if removeErr := os.Remove(f.Name()); removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
				err = errors.Join(err, removeErr)
			}
		}
	}()
	if _, err := f.Write(data); err != nil {
		return errors.Join(fmt.Errorf("writing %s: %w", filepath.Base(path), err), f.Close())
	}
	if err := f.Chmod(0o644); err != nil {
		return errors.Join(fmt.Errorf("writing %s: %w", filepath.Base(path), err), f.Close())
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("writing %s: %w", filepath.Base(path), err)
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return fmt.Errorf("writing %s: %w", filepath.Base(path), err)
	}
	return nil
}

func checkContents(dir string, data []byte) ([]Sum, error) {
	sums, err := ParseSums(data)
	if err != nil {
		return nil, err
	}
	named := make(map[string]bool, len(sums))
	for _, s := range sums {
		named[s.Name] = true
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("the folder: %w", err)
	}
	for _, entry := range entries {
		if name := entry.Name(); !named[name] && name != SumsFile && name != SigFile {
			return nil, fmt.Errorf("%s is in the folder and %s does not name it", name, SumsFile)
		}
	}
	for _, s := range sums {
		got, err := hashFile(filepath.Join(dir, s.Name))
		if err != nil {
			return nil, fmt.Errorf("%s names %s: %w", SumsFile, s.Name, err)
		}
		if got != s.SHA256 {
			return nil, fmt.Errorf("%s does not have the checksum %s gives it", s.Name, SumsFile)
		}
	}
	return sums, nil
}

func regularFile(path string) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, reason(err)
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("it is not a file (a link, a folder or a device is not read)")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, reason(err)
	}
	after, err := f.Stat()
	if err != nil {
		return nil, errors.Join(reason(err), f.Close())
	}
	if !os.SameFile(before, after) {
		return nil, errors.Join(errors.New("it changed while it was opened"), f.Close())
	}
	return f, nil
}

func readSmall(path string, limit int64) (data []byte, err error) {
	f, err := regularFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	defer func() {
		if closeErr := f.Close(); err == nil && closeErr != nil {
			data, err = nil, fmt.Errorf("%s: %w", filepath.Base(path), closeErr)
		}
	}()
	data, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than it can be", filepath.Base(path))
	}
	return data, nil
}

func hashFile(path string) (sum string, err error) {
	f, err := regularFile(path)
	if err != nil {
		return "", err
	}
	defer func() {
		if closeErr := f.Close(); err == nil && closeErr != nil {
			sum, err = "", closeErr
		}
	}()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxFile+1))
	if err != nil {
		return "", err
	}
	if n > maxFile {
		return "", errors.New("it is larger than any program of a release")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func reason(err error) error {
	var pathError *fs.PathError
	if errors.As(err, &pathError) {
		return pathError.Err
	}
	return err
}
