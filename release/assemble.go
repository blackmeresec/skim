package release

import (
	"crypto/ecdsa"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

//go:embed install.sh.in
var installTemplate string

type Release struct {
	Version string

	Commit string

	BaseURL string

	AllowHTTP bool

	Image     string
	GoVersion string

	Notes []byte

	Key *ecdsa.PublicKey
}

var (
	versionPattern = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*(-[A-Za-z0-9]+)?$`)
	commitPattern  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	imagePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9._/:-]*@sha256:[0-9a-f]{64}$`)
	urlPattern     = regexp.MustCompile(`^(https?)://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?(/[A-Za-z0-9._~-]+)*$`)
)

func (r Release) check() error {
	switch {
	case r.Version == "0.0.0-dev":
		return errors.New("the version is 0.0.0-dev, which is no release: set VERSION to the release's version")
	case len(r.Version) > 64 || !versionPattern.MatchString(r.Version):
		return fmt.Errorf("the version %q is not digits and dots with an optional -word after", r.Version)
	case !commitPattern.MatchString(r.Commit):
		return fmt.Errorf("the commit %q is not a commit in full: a release is made from a commit, with no change beside it", r.Commit)
	case !imagePattern.MatchString(r.Image):
		return fmt.Errorf("the build image %q is not named by its digest", r.Image)
	case !strings.HasPrefix(r.GoVersion, "go") || strings.ContainsAny(r.GoVersion, " \n\t`"):
		return fmt.Errorf("the Go version %q is not one", r.GoVersion)
	case r.Key == nil:
		return errors.New("there is no public key: a release carries its key, and there is no default one")
	}
	match := urlPattern.FindStringSubmatch(r.BaseURL)
	switch {
	case match == nil:
		return fmt.Errorf("the address %q is not an https:// address of a host and a path of plain words, with no \"/\" at its end", r.BaseURL)
	case match[1] == "http" && !r.AllowHTTP:
		return fmt.Errorf("the address %q is http://: a release is fetched over https:// only", r.BaseURL)
	}
	notes := strings.TrimSpace(string(r.Notes))
	switch {
	case notes == "":
		return errors.New("the notes say nothing: a release says what changed")
	case len(r.Notes) > maxNotes:
		return fmt.Errorf("the notes are longer than %d bytes", maxNotes)
	case !utf8.Valid(r.Notes):
		return errors.New("the notes are not UTF-8 text")
	}
	for _, c := range notes {
		if c < 0x20 && c != '\n' && c != '\t' || c == 0x7f {
			return errors.New("the notes have a character in them that is not text")
		}
	}
	return nil
}

func InstallScript(r Release) ([]byte, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	key, err := PublicKeyPEM(r.Key)
	if err != nil {
		return nil, err
	}
	allow := "no"
	if r.AllowHTTP {
		allow = "yes"
	}
	values := map[string]string{
		"@VERSION@":    r.Version,
		"@BASE_URL@":   r.BaseURL,
		"@ALLOW_HTTP@": allow,
		"@PUBLIC_KEY@": strings.TrimSuffix(string(key), "\n"),
	}
	pairs := make([]string, 0, 2*len(values))
	for placeholder, value := range values {
		if !strings.Contains(installTemplate, placeholder) {
			return nil, fmt.Errorf("install.sh.in has no %s", placeholder)
		}
		pairs = append(pairs, placeholder, value)
	}
	script := strings.NewReplacer(pairs...).Replace(installTemplate)
	if left := regexp.MustCompile(`@[A-Z_]+@`).FindString(script); left != "" {
		return nil, fmt.Errorf("install.sh.in has %s, which nothing fills", left)
	}
	return []byte(script), nil
}

func Notes(r Release, sums []Sum) ([]byte, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	key, err := PublicKeyPEM(r.Key)
	if err != nil {
		return nil, err
	}
	fingerprint, err := Fingerprint(r.Key)
	if err != nil {
		return nil, err
	}
	var text []string
	line := func(format string, a ...any) { text = append(text, fmt.Sprintf(format, a...)) }
	block := func(s string) { line("```\n%s\n```", strings.TrimSuffix(s, "\n")) }

	line("# blackmere %s", r.Version)
	line("")
	line("Blackmere's command line program, `blackmere`, version %s. It is built from commit `%s` of its source, with %s in the image `%s`.", r.Version, r.Commit, strings.Replace(r.GoVersion, "go", "Go ", 1), r.Image)
	line("")
	line("This folder is the whole release: the program for each system and chip (`blackmere-<system>-<chip>`), `install.sh` (the install line's script), this file, `SHA256SUMS` (the SHA-256 of each of those) and `SHA256SUMS.sig` (the release key's signature on `SHA256SUMS`: ECDSA on P-256 with SHA-256, as `openssl dgst -sha256 -sign` makes it).")
	line("")
	line("## What changed")
	line("")
	line("%s", strings.TrimSpace(string(r.Notes)))
	line("")
	line("## Install")
	line("")
	line("On Linux or macOS, as yourself:")
	line("")
	block(fmt.Sprintf("curl -fsSL %s/install.sh | sh", r.BaseURL))
	line("")
	line("It downloads the program for this machine with `SHA256SUMS` and `SHA256SUMS.sig`, checks the signature with `openssl` and the key below, checks the program against its line in `SHA256SUMS`, and only then puts it in place: in `$BLACKMERE_INSTALL_DIR` if it is set, else over a `blackmere` already installed as a plain file, else in `/usr/local/bin` for root or `~/.local/bin`. Run again, it updates or repairs the one that is there. It never puts the program over a link. If a check does not hold, it installs nothing. It asks for no administrator rights. It is short: read it first, at %s/install.sh.", r.BaseURL)
	line("")
	line("## By hand")
	line("")
	line("Save the key below as `blackmere-release.pub.pem`. Then, for Linux on x86-64:")
	line("")
	block(fmt.Sprintf("curl -fsSL -O %[1]s/blackmere-linux-amd64 -O %[1]s/SHA256SUMS -O %[1]s/SHA256SUMS.sig\n"+
		"openssl dgst -sha256 -verify blackmere-release.pub.pem -signature SHA256SUMS.sig SHA256SUMS\n"+
		"grep ' blackmere-linux-amd64$' SHA256SUMS | sha256sum -c", r.BaseURL))
	line("")
	line("The second must print `Verified OK` and the third `blackmere-linux-amd64: OK`. Then `chmod 755 blackmere-linux-amd64` and move it, as `blackmere`, into a folder on your `PATH`.")
	line("")
	line("For another system or chip, name its file instead (they are listed under Checksums). On macOS the third command is `grep ' blackmere-darwin-arm64$' SHA256SUMS | shasum -a 256 -c` (`-amd64` on an Intel Mac).")
	line("")
	line("On Windows there is no install line. Download `blackmere-windows-amd64.exe` (or `blackmere-windows-arm64.exe`), `SHA256SUMS` and `SHA256SUMS.sig`; check the signature with the same `openssl` command, where openssl is installed; check the program with `certutil -hashfile blackmere-windows-amd64.exe SHA256` and compare what it prints with the program's line in `SHA256SUMS`.")
	line("")
	line("## The release key")
	line("")
	block(string(key))
	line("")
	line("Its fingerprint, the SHA-256 of the key in DER (`openssl pkey -pubin -in blackmere-release.pub.pem -outform DER | sha256sum`), is `%s`.", fingerprint)
	line("")
	line("## Checksums")
	line("")
	sumLines := make([]string, 0, len(sums))
	for _, s := range sums {
		sumLines = append(sumLines, s.SHA256+"  "+s.Name)
	}
	block(strings.Join(sumLines, "\n"))
	line("")
	line("`SHA256SUMS` has these, and the line for this file.")
	line("")
	line("## Build it again")
	line("")
	line("The same commit gives the same programs, byte for byte. With Docker, from a checkout of commit `%s` with no change in it:", r.Commit)
	line("")
	block("scripts/in-container --fresh -- scripts/build /tmp/a")
	line("")
	line("builds every program from nothing in the same image and prints its checksums: the programs' are the ones above.")
	return []byte(strings.Join(text, "\n") + "\n"), nil
}

func Assemble(r Release, programs, out string) (err error) {
	if err := r.check(); err != nil {
		return err
	}
	if _, err := os.Lstat(out); err == nil {
		return fmt.Errorf("%s is there already: a release folder is made from nothing", out)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s: %w", out, err)
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return fmt.Errorf("the folder for the release: %w", err)
	}
	if err := os.Mkdir(out, 0o755); err != nil {
		return fmt.Errorf("the release folder: %w", err)
	}
	defer func() {
		if err != nil {
			if removeErr := os.RemoveAll(out); removeErr != nil {
				err = errors.Join(err, removeErr)
			}
		}
	}()
	if err := os.Chmod(out, 0o755); err != nil {
		return fmt.Errorf("the release folder: %w", err)
	}

	var sums []Sum
	for _, name := range Programs {
		sum, err := copyProgram(filepath.Join(programs, name), filepath.Join(out, name))
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		sums = append(sums, Sum{Name: name, SHA256: sum})
	}
	script, err := InstallScript(r)
	if err != nil {
		return err
	}
	sum, err := writeFile(filepath.Join(out, InstallFile), script, 0o644)
	if err != nil {
		return err
	}
	sums = append(sums, Sum{Name: InstallFile, SHA256: sum})
	notes, err := Notes(r, sums)
	if err != nil {
		return err
	}
	if sum, err = writeFile(filepath.Join(out, NotesFile), notes, 0o644); err != nil {
		return err
	}
	sums = append(sums, Sum{Name: NotesFile, SHA256: sum})

	slices.SortFunc(sums, func(a, b Sum) int { return strings.Compare(a.Name, b.Name) })
	list := make([]byte, 0, len(sums)*(2*64+32))
	for _, s := range sums {
		list = append(list, s.SHA256+"  "+s.Name+"\n"...)
	}
	if _, err := writeFile(filepath.Join(out, SumsFile), list, 0o644); err != nil {
		return err
	}
	if _, err := CheckFolder(out); err != nil {
		return fmt.Errorf("the folder made does not check: %w", err)
	}
	return nil
}

func copyProgram(from, to string) (sum string, err error) {
	src, err := regularFile(from)
	if err != nil {
		return "", err
	}
	defer func() {
		if closeErr := src.Close(); err == nil && closeErr != nil {
			sum, err = "", closeErr
		}
	}()
	data, err := io.ReadAll(io.LimitReader(src, maxFile+1))
	if err != nil {
		return "", err
	}
	if len(data) > maxFile {
		return "", errors.New("it is larger than any program of a release")
	}
	return writeFile(to, data, 0o755)
}

func writeFile(path string, data []byte, mode os.FileMode) (string, error) {
	if err := writeNew(path, data, mode); err != nil {
		return "", err
	}
	return hashFile(path)
}
