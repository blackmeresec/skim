package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"blackmere.dev/skim/release"
)

const (
	exitDone    = 0
	exitRefused = 1
	exitAsked   = 2
)

const usage = `Usage: blackmere-release <command>

Commands:
  keygen --out DIR       Make a new release key (P-256): DIR/release-key.pem, readable by
                         its owner only, and DIR/release-key.pub.pem. For tests, and for a key
                         kept on a server if that is ever decided.
  sign --key KEY DIR     Sign DIR/SHA256SUMS into DIR/SHA256SUMS.sig, once the folder holds
                         what SHA256SUMS says and nothing else. The same signature as
                         openssl dgst -sha256 -sign KEY -out SHA256SUMS.sig SHA256SUMS.
  verify --pub PUB DIR   Check a release folder: the signature on SHA256SUMS under PUB, then
                         every file it names, then that nothing else is there.
  assemble ...           Put a release folder together, unsigned: what scripts/release runs.
                         "blackmere-release assemble --help" says more.
  help                   Print this.

It ends with 0 when it did what was asked, 1 when it refused or failed, 2 when it was asked
wrongly.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

type output struct {
	w   io.Writer
	err error
}

func (o *output) printf(format string, a ...any) {
	if o.err != nil {
		return
	}
	if _, err := fmt.Fprintf(o.w, format, a...); err != nil {
		o.err = err
	}
}

func run(args []string, stdout, stderr io.Writer) int {
	out, errOut := &output{w: stdout}, &output{w: stderr}
	code := dispatch(args, out, errOut)

	if code == exitDone && (out.err != nil || errOut.err != nil) {
		return exitRefused
	}
	return code
}

func dispatch(args []string, out, errOut *output) int {
	if len(args) == 0 {
		errOut.printf("%s", usage)
		return exitAsked
	}
	switch args[0] {
	case "keygen":
		return keygen(args[1:], out, errOut)
	case "sign":
		return sign(args[1:], out, errOut)
	case "verify":
		return verify(args[1:], out, errOut)
	case "assemble":
		return assemble(args[1:], out, errOut)
	case "help", "--help", "-h":
		out.printf("%s", usage)
		return exitDone
	}
	errOut.printf("blackmere-release: there is no command %q\n\n%s", args[0], usage)
	return exitAsked
}

func parse(fs *flag.FlagSet, args []string, folder bool, errOut *output) (dir string, ok bool) {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		errOut.printf("blackmere-release %s: %v\n", fs.Name(), err)
		return "", false
	}
	switch {
	case folder && fs.NArg() != 1:
		errOut.printf("blackmere-release %s: name one folder, after the options\n", fs.Name())
		return "", false
	case !folder && fs.NArg() != 0:
		errOut.printf("blackmere-release %s: it takes no argument but its options\n", fs.Name())
		return "", false
	case folder:
		return fs.Arg(0), true
	}
	return "", true
}

func refused(command string, err error, errOut *output) int {
	errOut.printf("blackmere-release %s: %v\n", command, err)
	return exitRefused
}

func keygen(args []string, out, errOut *output) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	dir := fs.String("out", "", "the folder to write the key into")
	if _, ok := parse(fs, args, false, errOut); !ok {
		return exitAsked
	}
	if *dir == "" {
		errOut.printf("blackmere-release keygen: --out DIR is needed\n")
		return exitAsked
	}
	key, err := release.GenerateKey(*dir)
	if err != nil {
		return refused("keygen", err, errOut)
	}
	fingerprint, err := release.Fingerprint(key)
	if err != nil {
		return refused("keygen", err, errOut)
	}
	out.printf("A new release key:\n  %s (the private half: keep it, readable by you only)\n  %s (the public half)\n  fingerprint %s\n",
		filepath.Join(*dir, release.PrivateKeyFile), filepath.Join(*dir, release.PublicKeyFile), fingerprint)
	return exitDone
}

func sign(args []string, out, errOut *output) int {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	keyFile := fs.String("key", "", "the release key, the private half")
	dir, ok := parse(fs, args, true, errOut)
	if !ok {
		return exitAsked
	}
	if *keyFile == "" {
		errOut.printf("blackmere-release sign: --key KEY is needed\n")
		return exitAsked
	}
	key, err := release.ReadPrivateKey(*keyFile)
	if err != nil {
		return refused("sign", err, errOut)
	}
	if err := release.Sign(dir, key); err != nil {
		return refused("sign", err, errOut)
	}
	fingerprint, err := release.Fingerprint(&key.PublicKey)
	if err != nil {
		return refused("sign", err, errOut)
	}
	out.printf("Signed %s with the key %s.\n", filepath.Join(dir, release.SigFile), fingerprint)
	return exitDone
}

func verify(args []string, out, errOut *output) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	pubFile := fs.String("pub", "", "the public half of the release key")
	dir, ok := parse(fs, args, true, errOut)
	if !ok {
		return exitAsked
	}
	if *pubFile == "" {
		errOut.printf("blackmere-release verify: --pub PUB is needed\n")
		return exitAsked
	}
	key, err := release.ReadPublicKey(*pubFile)
	if err != nil {
		return refused("verify", err, errOut)
	}
	sums, err := release.Verify(dir, key)
	if err != nil {
		return refused("verify", err, errOut)
	}
	fingerprint, err := release.Fingerprint(key)
	if err != nil {
		return refused("verify", err, errOut)
	}
	out.printf("%s holds: signed by the key %s; its %d files are there with their checksums, and nothing else is.\n", dir, fingerprint, len(sums))
	return exitDone
}

const assembleUsage = `Usage: blackmere-release assemble --programs DIR --pub PUB --base-url URL --version V
         --commit C --notes FILE --image IMAGE [--allow-http] --out DIR

Puts a release folder together at --out, which must not be there yet: the programs from
--programs (as scripts/build leaves them), install.sh with the version, the address and the
public key in it, RELEASE.md, and SHA256SUMS. It does not sign. scripts/release runs it.

  --allow-http   lets --base-url be http://. It is for tests, which serve a release on a
                 network of their own; a release is fetched over https only.
`

func assemble(args []string, out, errOut *output) int {
	fs := flag.NewFlagSet("assemble", flag.ContinueOnError)
	programs := fs.String("programs", "", "")
	pubFile := fs.String("pub", "", "")
	baseURL := fs.String("base-url", "", "")
	version := fs.String("version", "", "")
	commit := fs.String("commit", "", "")
	notesFile := fs.String("notes", "", "")
	image := fs.String("image", "", "")
	allowHTTP := fs.Bool("allow-http", false, "")
	dir := fs.String("out", "", "")
	help := fs.Bool("help", false, "")
	if _, ok := parse(fs, args, false, errOut); !ok {
		errOut.printf("\n%s", assembleUsage)
		return exitAsked
	}
	if *help {
		out.printf("%s", assembleUsage)
		return exitDone
	}
	for _, option := range []struct{ name, value string }{
		{"--programs", *programs}, {"--pub", *pubFile}, {"--base-url", *baseURL}, {"--version", *version},
		{"--commit", *commit}, {"--notes", *notesFile}, {"--image", *image}, {"--out", *dir},
	} {
		if option.value == "" {
			errOut.printf("blackmere-release assemble: %s is needed: there is no default\n\n%s", option.name, assembleUsage)
			return exitAsked
		}
	}
	key, err := release.ReadPublicKey(*pubFile)
	if err != nil {
		return refused("assemble", err, errOut)
	}
	notes, err := os.ReadFile(*notesFile)
	if err != nil {
		return refused("assemble", fmt.Errorf("the notes: %w", err), errOut)
	}
	r := release.Release{
		Version: *version, Commit: *commit, BaseURL: *baseURL, AllowHTTP: *allowHTTP,
		Image: *image, GoVersion: runtime.Version(), Notes: notes, Key: key,
	}
	if err := release.Assemble(r, *programs, *dir); err != nil {
		return refused("assemble", err, errOut)
	}
	sums, err := release.CheckFolder(*dir)
	if err != nil {
		return refused("assemble", err, errOut)
	}
	out.printf("Made %s, unsigned: %d files.\n", *dir, len(sums))
	return exitDone
}
