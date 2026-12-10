package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const scheduledPrefix = "easy-nms-"

// BackupRotate writes a timestamped snapshot into dir and keeps only the newest keep scheduled
// snapshots. Pre-migration snapshots and other files in dir are left alone.
func (s *Store) BackupRotate(ctx context.Context, dir string, keep int, now time.Time) (string, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	dest := filepath.Join(dir, scheduledPrefix+now.Format("20060102-150405")+".db")
	if err := s.Backup(ctx, dest); err != nil {
		return "", err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return dest, err
	}
	var names []string
	for _, e := range entries {
		n := e.Name()
		if !e.IsDir() && strings.HasPrefix(n, scheduledPrefix) && strings.HasSuffix(n, ".db") {
			names = append(names, n)
		}
	}
	sort.Strings(names) // timestamps sort oldest first
	if keep < 1 {
		keep = 1
	}
	for len(names) > keep {
		if err := os.Remove(filepath.Join(dir, names[0])); err != nil {
			return dest, fmt.Errorf("remove old backup: %w", err)
		}
		names = names[1:]
	}
	return dest, nil
}
