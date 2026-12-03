package cli

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestExistingStreamFilesListsOnlyTheFilesOfTheStream(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{
		"ctrld.log",
		"ctrld.log.1",
		"ctrld.log.7",
		"ctrld.log.rotating",
		"ctrld.log.old",
		"ctrld.log.1.bak",
		"ctrld-journal.log",
		"other.log",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "ctrld.log.2"), 0o700); err != nil {
		t.Fatal(err)
	}

	var got []string
	for _, path := range existingStreamFiles(filepath.Join(dir, "ctrld.log")) {
		got = append(got, filepath.Base(path))
	}
	slices.Sort(got)
	want := []string{"ctrld.log", "ctrld.log.1", "ctrld.log.7", "ctrld.log.rotating"}
	if !slices.Equal(got, want) {
		t.Fatalf("existingStreamFiles() = %v, want %v", got, want)
	}
}
