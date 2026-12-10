package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBackupRotate(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	bdir := BackupDir(dir)
	if err := os.MkdirAll(bdir, 0o750); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(bdir, "pre-migration-0002-20260101-000000.db")
	if err := os.WriteFile(other, []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		if _, err := st.BackupRotate(context.Background(), bdir, 3, start.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := filepath.Glob(filepath.Join(bdir, "easy-nms-*.db"))
	if len(got) != 3 {
		t.Fatalf("kept %d scheduled backups, want 3: %v", len(got), got)
	}
	if filepath.Base(got[0]) != "easy-nms-20260101-020000.db" {
		t.Fatalf("oldest kept = %s, want the third", filepath.Base(got[0]))
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("pre-migration snapshot was removed")
	}
	// The snapshot is a usable database.
	b, err := OpenPath(got[2])
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
}

func TestNoSnapshotForNewDatabase(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if _, err := os.Stat(BackupDir(dir)); !os.IsNotExist(err) {
		t.Fatal("a new database should not create a pre-migration snapshot")
	}
}
