package stateify

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestReadPackageDirsDeduplicatesAndNormalizes(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	pkgFile := filepath.Join(dir, "packages.txt")
	content := `# comment line
pkg/sentry/socket/netfilter
pkg/sentry/socket/netfilter tier2 # inline comment
./pkg/sentry/fsimpl/sys/ tier2
pkg/gvx tier1
pkg/bitmap
`
	if err := os.WriteFile(pkgFile, []byte(content), 0o600); err != nil {
		t.Fatalf("write packages file: %v", err)
	}

	got, err := ReadPackageDirs(pkgFile)
	if err != nil {
		t.Fatalf("ReadPackageDirs: %v", err)
	}
	want := []string{
		"pkg/bitmap",
		"pkg/gvx",
		"pkg/sentry/fsimpl/sys",
		"pkg/sentry/socket/netfilter",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ReadPackageDirs = %v, want %v", got, want)
	}
}
