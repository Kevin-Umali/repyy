package intel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func signedClient(t *testing.T, private ed25519.PrivateKey, snapshot func() Snapshot) (*http.Client, *int) {
	t.Helper()
	requests := 0
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		data, err := json.MarshalIndent(snapshot(), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, '\n')
		body := data
		contentType := "application/json"
		if filepath.Ext(request.URL.Path) == ".sig" {
			body = ed25519.Sign(private, data)
			contentType = "application/octet-stream"
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Header:     http.Header{"Content-Type": []string{contentType}},
			Body:       io.NopCloser(bytes.NewReader(body)),
			Request:    request,
		}, nil
	})}
	return client, &requests
}

func testSnapshot(version, date string) Snapshot {
	snapshot := BuiltinSnapshot()
	snapshot.SnapshotVersion = version
	snapshot.SnapshotDate = date
	for i := range snapshot.Packages {
		snapshot.Packages[i].SnapshotVersion = version
	}
	for i := range snapshot.FileHashes {
		snapshot.FileHashes[i].SnapshotVersion = version
	}
	return snapshot
}

func testNewerSnapshot(days, revision int) Snapshot {
	date := SnapshotTime().AddDate(0, 0, days).Format("2006-01-02")
	return testSnapshot(fmt.Sprintf("%s.%d", date, revision), date)
}

func TestOlderVerifiedCacheCannotHideNewEmbeddedIndicators(t *testing.T) {
	t.Parallel()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	store := &Store{Dir: t.TempDir(), PublicKey: public}
	legacy := testSnapshot("2026-09-12.1", "2026-09-12")
	legacy.Packages = legacy.Packages[:len(legacy.Packages)-3]
	data, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(data)
	digest := hex.EncodeToString(hash[:])
	if err := os.MkdirAll(filepath.Join(store.Dir, "objects"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.Dir, "objects", digest+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.Dir, "objects", digest+".sig"), ed25519.Sign(private, data), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.Dir, "active"), []byte(digest+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	selected, status := store.LoadActiveSnapshot(time.Now())
	if status.Source != "embedded" || selected.SnapshotVersion != SnapshotVersion || len(selected.Packages) != len(Packages) {
		t.Fatalf("legacy cache hid embedded data: %+v", status)
	}
	if status.Warning != "" {
		t.Fatalf("a newer embedded snapshot is the expected state after an upgrade, not a warning: %q", status.Warning)
	}
	if err := os.Rename(filepath.Join(store.Dir, "active"), filepath.Join(store.Dir, "previous")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Rollback(time.Now()); err == nil {
		t.Error("rollback reported activating a snapshot older than the embedded one")
	}
	if _, err := os.Stat(filepath.Join(store.Dir, "active")); !os.IsNotExist(err) {
		t.Error("unusable rollback changed the active pointer")
	}
}

func TestUpdateLoadsVerifiedSnapshotWithoutLaterNetwork(t *testing.T) {
	t.Parallel()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := testNewerSnapshot(1, 2)
	client, requests := signedClient(t, private, func() Snapshot { return snapshot })
	store := &Store{Dir: t.TempDir(), URL: "https://updates.invalid/snapshot.json", Client: client, PublicKey: public}
	status, err := store.Update(context.Background(), SnapshotTime().AddDate(0, 0, 1))
	if err != nil {
		t.Fatal(err)
	}
	if status.Source != "cache" || status.SnapshotVersion != snapshot.SnapshotVersion || *requests != 2 {
		t.Fatalf("unexpected update: status=%+v requests=%d", status, *requests)
	}
	store.Client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("cached load attempted network access")
		return nil, nil
	})}
	_, loaded := store.LoadActive(SnapshotTime().AddDate(0, 0, 1))
	if loaded.SnapshotVersion != snapshot.SnapshotVersion || *requests != 2 {
		t.Fatalf("cached load used network or wrong snapshot: status=%+v requests=%d", loaded, *requests)
	}
}

func TestInvalidSignatureDoesNotActivate(t *testing.T) {
	t.Parallel()
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, wrongPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := testNewerSnapshot(1, 9)
	client, _ := signedClient(t, wrongPrivate, func() Snapshot { return snapshot })
	store := &Store{Dir: t.TempDir(), URL: "https://updates.invalid/snapshot.json", Client: client, PublicKey: public}
	if _, err := store.Update(context.Background(), time.Now()); err == nil {
		t.Fatal("update accepted an invalid signature")
	}
	_, status := store.LoadActive(time.Now())
	if status.Source != "embedded" {
		t.Fatalf("untrusted snapshot became active: %+v", status)
	}
}

func TestFailedUpdatePreservesLastKnownGoodSnapshot(t *testing.T) {
	t.Parallel()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := testNewerSnapshot(1, 1)
	client, _ := signedClient(t, private, func() Snapshot { return snapshot })
	store := &Store{Dir: t.TempDir(), URL: "https://updates.invalid/snapshot.json", Client: client, PublicKey: public}
	now := SnapshotTime().AddDate(0, 0, 2)
	if _, err := store.Update(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	_, wrongPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	store.Client, _ = signedClient(t, wrongPrivate, func() Snapshot {
		return testNewerSnapshot(2, 9)
	})
	if _, err := store.Update(context.Background(), now); err == nil {
		t.Fatal("update accepted an invalid replacement signature")
	}
	_, status := store.LoadActive(now)
	if status.Source != "cache" || status.SnapshotVersion != snapshot.SnapshotVersion {
		t.Fatalf("failed update replaced the last-known-good snapshot: %+v", status)
	}
}

func TestRollbackSwapsVerifiedSnapshots(t *testing.T) {
	t.Parallel()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshots := []Snapshot{testNewerSnapshot(1, 1), testNewerSnapshot(2, 1)}
	index := 0
	client, _ := signedClient(t, private, func() Snapshot { return snapshots[index] })
	store := &Store{Dir: t.TempDir(), URL: "https://updates.invalid/snapshot.json", Client: client, PublicKey: public}
	now := SnapshotTime().AddDate(0, 0, 2)
	if _, err := store.Update(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	index = 1
	if _, err := store.Update(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	status, err := store.Rollback(now)
	if err != nil {
		t.Fatal(err)
	}
	if status.SnapshotVersion != snapshots[0].SnapshotVersion {
		t.Fatalf("rollback selected %s", status.SnapshotVersion)
	}
	if _, err := store.Rollback(now); err != nil {
		t.Fatal(err)
	}
	// Repairing a broken active pointer must preserve the last verified backup.
	if err := os.WriteFile(filepath.Join(store.Dir, "active"), []byte(strings.Repeat("0", 64)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Update(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	if status, err := store.Rollback(now); err != nil || status.SnapshotVersion != snapshots[0].SnapshotVersion {
		t.Errorf("repair lost the verified rollback snapshot: %v", err)
	}
}

func TestCorruptCacheFallsBackToEmbedded(t *testing.T) {
	t.Parallel()
	key, err := embeddedPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	store := &Store{Dir: t.TempDir(), PublicKey: key}
	if status := store.Inspect(time.Now()); status.Source != "embedded" || status.Warning != "" {
		t.Fatal("absent cache should silently use the embedded snapshot")
	}
	for _, pointer := range []string{"not-a-digest\n", strings.Repeat("a", 64) + "\n"} {
		if err := os.WriteFile(filepath.Join(store.Dir, "active"), []byte(pointer), 0o600); err != nil {
			t.Fatal(err)
		}
		_, status := store.LoadActive(time.Now())
		if status.Source != "embedded" || status.Warning == "" {
			t.Error("invalid pointer or missing object did not produce a fallback warning")
		}
	}
}

func TestCacheRejectsOversizedAndLinkedFiles(t *testing.T) {
	t.Parallel()
	key, err := embeddedPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	store := &Store{Dir: t.TempDir(), PublicKey: key}
	active := filepath.Join(store.Dir, "active")
	digest := strings.Repeat("b", 64)
	if err := os.WriteFile(active, []byte(digest+strings.Repeat(" ", 2048)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.readPointer("active"); err == nil {
		t.Error("oversized cache pointer was accepted")
	}
	objects := filepath.Join(store.Dir, "objects")
	if err := os.Mkdir(objects, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(objects, digest+".json")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, maxSnapshotBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := store.loadDigest(digest); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Error("oversized cache object reached digest validation")
	}
	t.Run("linked pointer", func(t *testing.T) {
		if err := os.WriteFile(active, []byte(digest+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(active, filepath.Join(store.Dir, "previous")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if _, err := store.readPointer("previous"); err == nil {
			t.Error("followed a cache pointer symlink")
		}
	})
}

func TestDecodeSnapshotRejectsPrivateOrHostlessProvenance(t *testing.T) {
	t.Parallel()
	for _, source := range []string{"https://inert-user:inert-value@example.invalid/ref", "https://:443/ref"} {
		snapshot := testNewerSnapshot(1, 1)
		snapshot.Packages[0].SourceURL = source
		data, err := json.Marshal(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeSnapshot(data); err == nil {
			t.Error("accepted provenance URL containing credentials or lacking a hostname")
		}
	}
}

func TestUpdateRejectsOlderSnapshot(t *testing.T) {
	t.Parallel()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := testSnapshot("2026-09-11.9", "2026-09-11")
	client, _ := signedClient(t, private, func() Snapshot { return snapshot })
	store := &Store{Dir: t.TempDir(), URL: "https://updates.invalid/snapshot.json", Client: client, PublicKey: public}
	if _, err := store.Update(context.Background(), time.Now()); err == nil || !strings.Contains(err.Error(), "refusing older snapshot") {
		t.Fatalf("expected downgrade rejection, got %v", err)
	}
	_, status := store.LoadActive(time.Now())
	if status.Source != "embedded" {
		t.Fatalf("older snapshot became active: %+v", status)
	}
}

func TestUpdateRejectsLowerRevisionFromSameDate(t *testing.T) {
	t.Parallel()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshots := []Snapshot{
		testNewerSnapshot(1, 2),
		testNewerSnapshot(1, 1),
	}
	index := 0
	client, _ := signedClient(t, private, func() Snapshot { return snapshots[index] })
	store := &Store{Dir: t.TempDir(), URL: "https://updates.invalid/snapshot.json", Client: client, PublicKey: public}
	now := SnapshotTime().AddDate(0, 0, 1)
	if _, err := store.Update(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	index = 1
	if _, err := store.Update(context.Background(), now); err == nil || !strings.Contains(err.Error(), "refusing older snapshot") {
		t.Fatalf("expected same-date revision downgrade rejection, got %v", err)
	}
}

func TestUpdateRejectsFutureDatedSnapshot(t *testing.T) {
	t.Parallel()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := testSnapshot("2026-09-29.1", "2026-09-29")
	client, _ := signedClient(t, private, func() Snapshot { return snapshot })
	store := &Store{Dir: t.TempDir(), URL: "https://updates.invalid/snapshot.json", Client: client, PublicKey: public}
	now := time.Date(2026, 9, 12, 0, 0, 0, 0, time.UTC)
	if _, err := store.Update(context.Background(), now); err == nil || !strings.Contains(err.Error(), "future-dated") {
		t.Fatalf("expected future-date rejection, got %v", err)
	}
}

func TestDecodeSnapshotRejectsUnknownAndTrailingContent(t *testing.T) {
	t.Parallel()
	valid, err := json.Marshal(testSnapshot("2026-09-27.1", "2026-09-27"))
	if err != nil {
		t.Fatal(err)
	}
	withUnknown := bytes.Replace(valid, []byte(`"snapshot_date"`), []byte(`"token=inert-field":true,"snapshot_date"`), 1)
	for name, data := range map[string][]byte{
		"unknown field": withUnknown,
		"trailing JSON": append(valid, []byte("\n{}")...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeSnapshot(data); err == nil || strings.Contains(err.Error(), "inert-field") {
				t.Fatal("malformed snapshot was accepted or exposed in diagnostics")
			}
		})
	}
}

func TestDecodeSnapshotRejectsDuplicateAdvisoryAliases(t *testing.T) {
	t.Parallel()
	snapshot := testSnapshot("2026-09-27.1", "2026-09-27")
	snapshot.Packages[0].Aliases = []string{"MAL-duplicate", "MAL-duplicate"}
	data, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeSnapshot(data); err == nil || !strings.Contains(err.Error(), "duplicate advisory alias") {
		t.Fatalf("expected duplicate alias rejection, got %v", err)
	}
}

func TestDefaultStoreUsesPrivateCacheSubdirectory(t *testing.T) {
	root := t.TempDir()
	t.Setenv("REPYY_CACHE_DIR", root)
	store, err := NewDefaultStore()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(root, "intelligence"); store.Dir != want {
		t.Fatalf("store directory = %q, want %q", store.Dir, want)
	}
}

func TestUpdateRedirectsKeepHTTPSAndPrivateQueryDetails(t *testing.T) {
	t.Setenv("REPYY_CACHE_DIR", t.TempDir())
	store, err := NewDefaultStore()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		location string
		follow   bool
	}{
		{"https://storage.invalid/asset?code=inert-query", true},
		{"https://storage.invalid/%zz?code=inert-query", false},
		{"http://storage.invalid/asset", false},
		{"https://inert-user:inert-pass@storage.invalid/asset", false},
	} {
		calls := 0
		store.Client.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return &http.Response{StatusCode: http.StatusFound, Status: "302 Found", Header: http.Header{"Location": {tc.location}}, Body: http.NoBody, Request: request}, nil
			}
			return nil, errors.New("fixture unavailable")
		})
		_, err := store.download(context.Background(), "https://updates.invalid/snapshot", maxSnapshotBytes)
		if err == nil || strings.Contains(err.Error(), "inert-") || (calls == 2) != tc.follow {
			t.Error("redirect policy or redaction failed")
		}
	}
	calls := 0
	store.Client.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"https://cdn.invalid/file"}}, Body: http.NoBody, Request: request}, nil
		}
		if strings.Contains(request.Referer(), "inert-query") {
			t.Error("forwarded a private download URL in the Referer header")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("fixture")), Request: request}, nil
	})
	data, err := store.download(context.Background(), "https://storage.invalid/asset?code=inert-query", maxSnapshotBytes)
	if err != nil || string(data) != "fixture" || calls != 2 {
		t.Error("valid HTTPS redirect did not deliver the fixture")
	}
}

func TestPublishedPublicKeyMatchesEmbeddedKey(t *testing.T) {
	t.Parallel()
	published, err := os.ReadFile(filepath.Join("..", "..", "keys", "intelligence-ed25519.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(published)
	if block == nil {
		t.Fatal("published public key is not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	publishedKey, ok := parsed.(ed25519.PublicKey)
	if !ok {
		t.Fatal("published public key is not Ed25519")
	}
	embedded, err := embeddedPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(publishedKey, embedded) {
		t.Fatal("published and embedded public keys differ")
	}
}
