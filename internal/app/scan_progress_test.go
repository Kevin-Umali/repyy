package app

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/Kevin-Umali/repyy/internal/config"
	"github.com/Kevin-Umali/repyy/internal/model"
)

func TestScanProgressAggregatesConcurrentRepositories(t *testing.T) {
	t.Parallel()
	opts, err := parseScanArgs(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"first", "second"} {
		dir := t.TempDir()
		for _, file := range []string{"a.txt", "b.txt", "c.txt"} {
			if err := os.WriteFile(filepath.Join(dir, file), []byte(name+file), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		opts.targets = append(opts.targets, dir)
	}
	opts.jobs = 2
	report := model.Report{Results: make([]model.RepoResult, len(opts.targets))}
	var completed atomic.Int64
	var finalFiles int
	var finalBytes int64
	var sawLiveProgress bool
	observer := &scanObserver{
		complete: func() { completed.Add(1) },
		update: func(files int, bytes int64) {
			if files < finalFiles || bytes < finalBytes {
				t.Error("aggregate progress went backwards when another repository reported")
			}
			finalFiles, finalBytes = files, bytes
			if files > 0 && completed.Load() == 0 {
				sawLiveProgress = true
			}
		},
	}
	if err := scanTargets(context.Background(), &report, opts, nil, config.Suppressions{}, nil, observer); err != nil {
		t.Fatal(err)
	}
	var wantFiles int
	var wantBytes int64
	for _, result := range report.Results {
		if !result.Coverage.Complete || result.Error != "" {
			t.Fatalf("fixture scan did not complete: %+v", result)
		}
		wantFiles += result.Coverage.FilesScanned
		wantBytes += result.Coverage.BytesScanned
	}
	if !sawLiveProgress || completed.Load() != 2 || finalFiles != 6 || finalFiles != wantFiles || finalBytes != wantBytes || finalBytes == 0 {
		t.Fatalf("progress=(%d files, %d bytes, %d complete, live=%v), coverage=(%d, %d)",
			finalFiles, finalBytes, completed.Load(), sawLiveProgress, wantFiles, wantBytes)
	}
}
