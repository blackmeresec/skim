package release

const (
	SumsFile    = "SHA256SUMS"
	SigFile     = "SHA256SUMS.sig"
	InstallFile = "install.sh"
	NotesFile   = "RELEASE.md"
)

var Programs = []string{
	"blackmere-darwin-amd64",
	"blackmere-darwin-arm64",
	"blackmere-linux-amd64",
	"blackmere-linux-arm64",
	"blackmere-windows-amd64.exe",
	"blackmere-windows-arm64.exe",
}

const (
	maxKeyFile = 16 << 10
	maxSums    = 64 << 10
	maxSig     = 1 << 10
	maxFile    = 256 << 20
	maxNotes   = 64 << 10
)
