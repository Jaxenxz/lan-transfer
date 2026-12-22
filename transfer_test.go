package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"lan-transfer/internal/discovery"
	"lan-transfer/internal/protocol"
	"lan-transfer/internal/receiver"
	"lan-transfer/internal/sender"
)

func TestSingleFileTransfer(t *testing.T) {
	srcDir := t.TempDir()
	dstDir := t.TempDir()

	// 12 MB random file (larger than the 4 MB streaming buffer to exercise multi-chunk I/O).
	srcFile := filepath.Join(srcDir, "single_12mb.bin")
	expectedHash := createRandomFile(t, srcFile, 12*1024*1024+1337)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr := startTestReceiver(t, ctx, receiver.Config{
		ListenAddr:       "127.0.0.1:0",
		OutDir:           dstDir,
		BufferSize:       protocol.DefaultBufferSize,
		Once:             true,
		Quiet:            true,
		DisableDiscovery: true,
	})

	res, err := sender.Send(ctx, sender.Config{
		Addr:       addr,
		SourcePath: srcFile,
		BufferSize: protocol.DefaultBufferSize,
		Quiet:      true,
	})
	if err != nil {
		t.Fatalf("sender.Send failed: %v", err)
	}
	if res.FilesSent != 1 || res.FilesSkipped != 0 || res.FilesResumed != 0 {
		t.Fatalf("unexpected sender stats: %+v", res)
	}
	if !res.Verified {
		t.Fatalf("expected Verified=true")
	}

	dstFile := filepath.Join(dstDir, "single_12mb.bin")
	if _, err := os.Stat(dstFile + ".part"); !os.IsNotExist(err) {
		t.Fatalf("expected .part file to be removed after rename")
	}
	gotHash := hashFile(t, dstFile)
	if gotHash != expectedHash {
		t.Fatalf("SHA-256 mismatch: expected %s, got %s", expectedHash, gotHash)
	}

	// Verify --no-verify flag also succeeds cleanly.
	dstDirNoVerify := t.TempDir()
	addr2 := startTestReceiver(t, ctx, receiver.Config{
		ListenAddr:       "127.0.0.1:0",
		OutDir:           dstDirNoVerify,
		Once:             true,
		Quiet:            true,
		DisableDiscovery: true,
	})
	res2, err := sender.Send(ctx, sender.Config{
		Addr:       addr2,
		SourcePath: srcFile,
		NoVerify:   true,
		Quiet:      true,
	})
	if err != nil {
		t.Fatalf("sender.Send (--no-verify) failed: %v", err)
	}
	if res2.Verified {
		t.Fatalf("expected Verified=false when --no-verify is set")
	}
	if hashFile(t, filepath.Join(dstDirNoVerify, "single_12mb.bin")) != expectedHash {
		t.Fatalf("file content mismatch in --no-verify transfer")
	}
}

func TestNestedDirectoryTransferAndAutoSkip(t *testing.T) {
	srcDir := t.TempDir()
	dstDir := t.TempDir()

	files := map[string]int64{
		"root.bin":                    3*1024*1024 + 512,
		"sub1/alpha.dat":              5*1024*1024 + 77,
		"sub1/deep/nested/bravo.bin":  6*1024*1024 + 999,
		"sub1/deep/zero_byte_file.txt": 0,
	}
	expectedHashes := make(map[string]string, len(files))
	for rel, size := range files {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		expectedHashes[rel] = createRandomFile(t, full, size)
	}
	// Also create an empty subdirectory to verify full folder structure preservation.
	emptySubdir := filepath.Join(srcDir, "sub2", "empty_folder")
	if err := os.MkdirAll(emptySubdir, 0755); err != nil {
		t.Fatalf("mkdir empty_folder: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr := startTestReceiver(t, ctx, receiver.Config{
		ListenAddr:       "127.0.0.1:0",
		OutDir:           dstDir,
		BufferSize:       protocol.DefaultBufferSize,
		Once:             false,
		Quiet:            true,
		DisableDiscovery: true,
	})

	// First transfer: all files should be transferred and SHA-256 verified.
	res1, err := sender.Send(ctx, sender.Config{
		Addr:       addr,
		SourcePath: srcDir,
		BufferSize: protocol.DefaultBufferSize,
		Quiet:      true,
	})
	if err != nil {
		t.Fatalf("first directory transfer failed: %v", err)
	}
	if res1.FilesSent != len(files) || res1.FilesSkipped != 0 {
		t.Fatalf("unexpected first transfer stats: %+v", res1)
	}

	for rel, expHash := range expectedHashes {
		dstFile := filepath.Join(dstDir, filepath.FromSlash(rel))
		if got := hashFile(t, dstFile); got != expHash {
			t.Fatalf("SHA-256 mismatch for %s: expected %s, got %s", rel, expHash, got)
		}
		if _, err := os.Stat(dstFile + ".part"); !os.IsNotExist(err) {
			t.Fatalf("leftover .part file for %s", rel)
		}
	}

	// Empty directory must exist at destination.
	dstEmpty := filepath.Join(dstDir, "sub2", "empty_folder")
	if info, err := os.Stat(dstEmpty); err != nil || !info.IsDir() {
		t.Fatalf("expected empty subfolder %q to be preserved: %v", dstEmpty, err)
	}

	// Second transfer of the same folder: all existing files with matching size should auto-skip.
	res2, err := sender.Send(ctx, sender.Config{
		Addr:       addr,
		SourcePath: srcDir,
		BufferSize: protocol.DefaultBufferSize,
		Quiet:      true,
	})
	if err != nil {
		t.Fatalf("second directory transfer (skip check) failed: %v", err)
	}
	if res2.FilesSkipped != len(files) || res2.FilesSent != 0 || res2.BytesSent != 0 {
		t.Fatalf("expected all %d files to be skipped on re-send, got: %+v", len(files), res2)
	}
}

func TestDisconnectAndResumeWithSHA256(t *testing.T) {
	srcDir := t.TempDir()
	dstDir := t.TempDir()

	const totalSize int64 = 16*1024*1024 + 4096 // ~16 MB
	srcFile := filepath.Join(srcDir, "huge_resume.bin")
	expectedHash := createRandomFile(t, srcFile, totalSize)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Use a 1 MB buffer here so partial writes flush cleanly before simulated disconnect at ~5.5 MB.
	const testBuf = 1 * 1024 * 1024
	addr := startTestReceiver(t, ctx, receiver.Config{
		ListenAddr:       "127.0.0.1:0",
		OutDir:           dstDir,
		BufferSize:       testBuf,
		Once:             false,
		Quiet:            true,
		DisableDiscovery: true,
	})

	// Attempt 1: simulate a hard network disconnect after ~5.5 MB written.
	const abortAfter int64 = 5*1024*1024 + 512*1024
	_, err := sender.Send(ctx, sender.Config{
		Addr:       addr,
		SourcePath: srcFile,
		BufferSize: testBuf,
		Quiet:      true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			rawConn, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return &abortAfterBytesConn{Conn: rawConn, limit: abortAfter}, nil
		},
	})
	if err == nil {
		t.Fatalf("expected first transfer attempt to fail due to simulated disconnect")
	}

	dstFile := filepath.Join(dstDir, "huge_resume.bin")
	partFile := dstFile + ".part"

	// Wait briefly for receiver goroutine to flush and close the .part file cleanly.
	var partSize int64
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if info, statErr := os.Stat(partFile); statErr == nil && info.Size() > 0 {
			partSize = info.Size()
			// Give receiver a tiny moment to finish closing file handle on Windows.
			time.Sleep(100 * time.Millisecond)
			if info2, err2 := os.Stat(partFile); err2 == nil {
				partSize = info2.Size()
			}
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	if _, statErr := os.Stat(dstFile); !os.IsNotExist(statErr) {
		t.Fatalf("final file %q should NOT exist after interrupted transfer", dstFile)
	}
	if partSize <= 0 || partSize >= totalSize {
		t.Fatalf("expected partial .part file size in (0, %d), got %d", totalSize, partSize)
	}
	t.Logf("Simulated disconnect left .part file with %d / %d bytes (%.1f%%)",
		partSize, totalSize, float64(partSize)*100.0/float64(totalSize))

	// Attempt 2: reconnect and resume to 100%, verifying FULL-FILE SHA-256!
	res, err := sender.Send(ctx, sender.Config{
		Addr:       addr,
		SourcePath: srcFile,
		BufferSize: testBuf,
		Quiet:      true,
	})
	if err != nil {
		t.Fatalf("resume transfer failed: %v", err)
	}
	if res.FilesResumed != 1 || res.FilesSent != 1 || !res.Verified {
		t.Fatalf("expected 1 resumed & verified file, got: %+v", res)
	}
	if res.BytesSent != totalSize-partSize {
		t.Fatalf("expected resume to send remaining %d bytes, actually sent %d bytes",
			totalSize-partSize, res.BytesSent)
	}

	// Verify .part file is gone and final file matches full SHA-256.
	if _, statErr := os.Stat(partFile); !os.IsNotExist(statErr) {
		t.Fatalf("expected .part file to be renamed away after resume completion")
	}
	gotHash := hashFile(t, dstFile)
	if gotHash != expectedHash {
		t.Fatalf("resumed file SHA-256 mismatch: expected %s, got %s", expectedHash, gotHash)
	}
}

func TestAutoDiscoveryAndTransfer(t *testing.T) {
	srcDir := t.TempDir()
	dstDir := t.TempDir()

	srcFile := filepath.Join(srcDir, "autodiscover_4mb.bin")
	expectedHash := createRandomFile(t, srcFile, 4*1024*1024+123)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tcpReady := make(chan string, 1)
	udpReady := make(chan int, 1)

	go func() {
		_, _ = receiver.Serve(ctx, receiver.Config{
			ListenAddr:       "0.0.0.0:0", // Ephemeral TCP port
			OutDir:           dstDir,
			Once:             true,
			Quiet:            true,
			DiscoverPort:     -1, // Ephemeral UDP discovery port
			DisableDiscovery: false,
			OnReady: func(addr string) {
				tcpReady <- addr
			},
			OnDiscoveryReady: func(udpPort int) {
				udpReady <- udpPort
			},
		})
	}()

	var boundTCP string
	var boundUDP int
	select {
	case boundTCP = <-tcpReady:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for TCP receiver")
	}
	select {
	case boundUDP = <-udpReady:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for UDP discovery responder")
	}

	_, expectedPortStr, err := net.SplitHostPort(boundTCP)
	if err != nil {
		t.Fatalf("split bound TCP addr %q: %v", boundTCP, err)
	}

	peers, err := discovery.Discover(ctx, boundUDP, 1200*time.Millisecond)
	if err != nil {
		t.Fatalf("discovery.Discover failed: %v", err)
	}
	if len(peers) == 0 {
		t.Fatalf("expected to auto-discover receiver on UDP port %d, found 0 peers", boundUDP)
	}

	found := peers[0]
	t.Logf("Auto-discovered receiver: %s -> %s (%s)", found.Hostname, found.Addr(), found.InterfaceName)
	_, gotPortStr, _ := net.SplitHostPort(found.Addr())
	if gotPortStr != expectedPortStr {
		t.Fatalf("discovered wrong TCP port: expected %s, got %s", expectedPortStr, gotPortStr)
	}

	// Send file using the auto-discovered IP:Port!
	res, err := sender.Send(ctx, sender.Config{
		Addr:       found.Addr(),
		SourcePath: srcFile,
		Quiet:      true,
	})
	if err != nil {
		t.Fatalf("sender.Send to auto-discovered %s failed: %v", found.Addr(), err)
	}
	if res.FilesSent != 1 || !res.Verified {
		t.Fatalf("unexpected transfer result: %+v", res)
	}
	if gotHash := hashFile(t, filepath.Join(dstDir, "autodiscover_4mb.bin")); gotHash != expectedHash {
		t.Fatalf("SHA-256 mismatch after auto-discovered transfer")
	}
}

func TestSanitizeRelPath(t *testing.T) {
	base := t.TempDir()
	valid := []string{"file.bin", "a/b/c.txt", "folder/sub/movie.mkv"}
	for _, p := range valid {
		if _, err := protocol.SanitizeRelPath(base, p); err != nil {
			t.Errorf("expected %q to be valid, got error: %v", p, err)
		}
	}
	invalid := []string{"", "../escape.txt", "a/../../escape.txt", "/etc/passwd", `C:\Windows\system.ini`, ".."}
	for _, p := range invalid {
		if got, err := protocol.SanitizeRelPath(base, p); err == nil {
			t.Errorf("expected %q to be rejected, got %q", p, got)
		}
	}
}

// abortAfterBytesConn wraps a net.Conn and abruptly closes it once limit bytes are written.
type abortAfterBytesConn struct {
	net.Conn
	mu      sync.Mutex
	written int64
	limit   int64
}

func (c *abortAfterBytesConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	remaining := c.limit - c.written
	if remaining <= 0 {
		c.mu.Unlock()
		_ = c.Conn.Close()
		return 0, errors.New("simulated network disconnect")
	}
	chunk := p
	shouldClose := false
	if int64(len(chunk)) >= remaining {
		chunk = p[:remaining]
		shouldClose = true
	}
	c.written += int64(len(chunk))
	c.mu.Unlock()

	n, err := c.Conn.Write(chunk)
	if err != nil {
		return n, err
	}
	if shouldClose {
		_ = c.Conn.Close()
		return n, errors.New("simulated network disconnect")
	}
	return n, nil
}

func startTestReceiver(t *testing.T, ctx context.Context, cfg receiver.Config) string {
	t.Helper()
	readyCh := make(chan string, 1)
	cfg.OnReady = func(addr string) {
		readyCh <- addr
	}
	go func() {
		_, _ = receiver.Serve(ctx, cfg)
	}()

	select {
	case addr := <-readyCh:
		return addr
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for receiver to start")
		return ""
	}
}

func createRandomFile(t *testing.T, path string, size int64) string {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create %s: %v", path, err)
	}
	defer f.Close()

	h := sha256.New()
	if size > 0 {
		w := io.MultiWriter(f, h)
		if _, err := io.CopyN(w, rand.Reader, size); err != nil {
			t.Fatalf("write random data to %s: %v", path, err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close %s: %v", path, err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func hashFile(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatalf("hash %s: %v", path, err)
	}
	return hex.EncodeToString(h.Sum(nil))
}
