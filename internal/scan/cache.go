package scan

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/Kevin-Umali/repyy/internal/model"
)

const maxCacheBytes = 128 << 20

// A cache entry replaces only file-local detectors. Traversal, confined reads,
// metadata, dependency inventories, correlations, and report policy run afresh.
type cachedFile struct {
	Digest   string          `json:"digest"`
	Mode     os.FileMode     `json:"mode"`
	Coverage model.Coverage  `json:"coverage"`
	Findings []model.Finding `json:"findings,omitempty"`
}

type cacheIndex struct {
	Root     string                `json:"root"`
	Identity string                `json:"identity"`
	Files    map[string]cachedFile `json:"files"`
}

type fileCache struct {
	root     *os.Root
	name     string
	index    cacheIndex
	previous map[string]cachedFile
	mu       sync.Mutex
	bytes    int
	dirty    bool
}

var executableDigest struct {
	sync.Once
	value string
	err   error
}

// detectorDigest binds reuse to the actual implementation, including development
// builds whose release version and rule version have not changed.
func detectorDigest() (string, error) {
	executableDigest.Do(func() {
		path, err := os.Executable()
		if err != nil {
			executableDigest.err = err
			return
		}
		file, err := os.Open(path)
		if err != nil {
			executableDigest.err = err
			return
		}
		defer file.Close()
		hash := sha256.New()
		_, executableDigest.err = io.Copy(hash, file)
		executableDigest.value = hex.EncodeToString(hash.Sum(nil))
	})
	return executableDigest.value, executableDigest.err
}

// ResolveCacheDirectory validates containment without creating the cache and
// returns its canonical path, including any not-yet-created suffix.
func ResolveCacheDirectory(root, directory string) (string, error) {
	root, err := resolveCachePath(root)
	if err != nil {
		return "", err
	}
	path, err := resolveCachePath(directory)
	if err != nil {
		return "", err
	}
	rootInfo, err := os.Stat(root)
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	for ancestor := path; ; ancestor = filepath.Dir(ancestor) {
		// A missing target has no inode. Reject ambiguous spelling before MkdirAll can create it.
		inside := strings.EqualFold(ancestor, root)
		if rootInfo != nil {
			info, err := os.Stat(ancestor)
			inside = err == nil && os.SameFile(rootInfo, info)
		}
		if inside {
			return "", errors.New("repeat cache directory must be outside the scanned repository")
		}
		if filepath.Dir(ancestor) == ancestor {
			break
		}
	}
	return path, nil
}

func resolveCachePath(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	// Resolve existing ancestors before creating anything, so a cache requested
	// inside a target cannot write files into that untrusted repository.
	ancestor, suffix := path, ""
	for {
		resolved, resolveErr := filepath.EvalSymlinks(ancestor)
		if resolveErr == nil {
			path = filepath.Join(resolved, suffix)
			break
		}
		if !os.IsNotExist(resolveErr) || filepath.Dir(ancestor) == ancestor {
			return "", resolveErr
		}
		if link, err := os.Readlink(ancestor); err == nil {
			if !filepath.IsAbs(link) {
				link = filepath.Join(filepath.Dir(ancestor), link)
			}
			return resolveCachePath(filepath.Join(link, suffix))
		}
		suffix = filepath.Join(filepath.Base(ancestor), suffix)
		ancestor = filepath.Dir(ancestor)
	}
	return path, nil
}

func (s *Scanner) openFileCache(root string) (*fileCache, error) {
	if s.opts.CacheDir == "" || s.opts.Registry != nil {
		return nil, nil
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	path, err := ResolveCacheDirectory(root, s.opts.CacheDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return nil, errors.New("repeat cache must be a private directory")
	}
	if err := checkCachePermissions(info); err != nil {
		return nil, err
	}
	confined, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	openedInfo, err := confined.Stat(".")
	if err != nil || !os.SameFile(info, openedInfo) {
		confined.Close()
		return nil, errors.New("repeat cache directory changed while opening")
	}
	detector, err := detectorDigest()
	if err != nil {
		confined.Close()
		return nil, err
	}
	compiled := make([]string, len(s.opts.Rules))
	for i, rule := range s.opts.Rules {
		if rule.re != nil {
			compiled[i] = rule.re.String()
		}
	}
	identity, err := json.Marshal(struct {
		Detector string
		Rules    []Rule
		Compiled []string
		Intel    string
		Profile  Profile
		Limits   Limits
		Deps     bool
	}{detector, s.opts.Rules, compiled, s.opts.Intelligence.Digest(), s.opts.Profile, s.opts.Limits, s.opts.IncludeDependencies})
	if err != nil {
		confined.Close()
		return nil, err
	}
	identityHash, rootHash := sha256.Sum256(identity), sha256.Sum256([]byte(root))
	cache := &fileCache{
		root:     confined,
		name:     hex.EncodeToString(rootHash[:]) + ".cache",
		index:    cacheIndex{Root: root, Identity: hex.EncodeToString(identityHash[:]), Files: map[string]cachedFile{}},
		previous: map[string]cachedFile{},
	}
	cache.load()
	return cache, nil
}

func (cache *fileCache) load() {
	file, err := openConfinedNonblocking(cache.root, cache.name)
	if err != nil {
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxCacheBytes || checkCachePermissions(info) != nil {
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, maxCacheBytes+1))
	if err != nil || len(data) > maxCacheBytes {
		return
	}
	header, payload, ok := bytes.Cut(data, []byte{'\n'})
	digest := sha256.Sum256(payload)
	if !ok || string(header) != "repyy-cache-v1 "+hex.EncodeToString(digest[:]) {
		return
	}
	var index cacheIndex
	if json.Unmarshal(payload, &index) != nil || index.Root != cache.index.Root || index.Identity != cache.index.Identity || index.Files == nil {
		return
	}
	cache.previous = index.Files
}

func cloneCachedFile(entry cachedFile) cachedFile {
	entry.Findings = slices.Clone(entry.Findings)
	for i := range entry.Findings {
		entry.Findings[i].Locations = slices.Clone(entry.Findings[i].Locations)
		entry.Findings[i].ContributingRuleIDs = slices.Clone(entry.Findings[i].ContributingRuleIDs)
	}
	entry.Coverage.Skipped = slices.Clone(entry.Coverage.Skipped)
	entry.Coverage.Warnings = slices.Clone(entry.Coverage.Warnings)
	return entry
}

func (cache *fileCache) reuse(rel string, data []byte, mode os.FileMode, step *walkStep) (string, bool) {
	if cache == nil {
		return "", false
	}
	digest := sha256.Sum256(data)
	key := hex.EncodeToString(digest[:])
	entry, ok := cache.previous[rel]
	if !ok || entry.Digest != key || entry.Mode != mode || !entry.Coverage.Complete {
		return key, false
	}
	cloned := cloneCachedFile(entry)
	step.findings, step.coverage = cloned.Findings, cloned.Coverage
	cache.mu.Lock()
	cache.index.Files[rel] = entry
	cache.mu.Unlock()
	return key, true
}

func (cache *fileCache) remember(rel, digest string, mode os.FileMode, step *walkStep) {
	if cache == nil || !step.coverage.Complete || !utf8.ValidString(rel) {
		return
	}
	// JSON replaces invalid UTF-8, which can merge distinct archive members
	// on the next scan. Leave this file out of the index instead.
	for i := range step.findings {
		if !utf8.ValidString(step.findings[i].Path) {
			return
		}
	}
	entry := cloneCachedFile(cachedFile{Digest: digest, Mode: mode, Coverage: step.coverage, Findings: step.findings})
	encoded, err := json.Marshal(entry)
	if err != nil || len(encoded) > maxCacheBytes/8 {
		return
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.bytes+len(encoded)+len(rel)+8 > maxCacheBytes/2 {
		return
	}
	cache.bytes += len(encoded) + len(rel) + 8
	cache.index.Files[rel] = entry
	cache.dirty = true
}

// Each writer publishes a complete independent index atomically. Concurrent
// scans need no lock: even an older winning writer must pass fresh content,
// mode, and detector-identity validation on the next scan.
func (cache *fileCache) finish(ctx context.Context, walkFinished bool) {
	if cache == nil {
		return
	}
	defer cache.root.Close()
	if !walkFinished || ctx.Err() != nil || (!cache.dirty && len(cache.index.Files) == len(cache.previous)) {
		return
	}
	payload, err := json.Marshal(cache.index)
	if err != nil || len(payload)+80 > maxCacheBytes {
		return
	}
	digest := sha256.Sum256(payload)
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return
	}
	name := ".tmp-" + hex.EncodeToString(nonce[:])
	file, err := cache.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer cache.root.Remove(name)
	_, err = fmt.Fprintf(file, "repyy-cache-v1 %x\n", digest)
	if err == nil {
		_, err = file.Write(payload)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err == nil && closeErr == nil && ctx.Err() == nil {
		_ = cache.root.Rename(name, cache.name)
	}
}
