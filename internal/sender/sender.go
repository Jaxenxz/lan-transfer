package sender

import (
	"context"
	"crypto/sha256"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"time"

	"lan-transfer/internal/netutil"
	"lan-transfer/internal/protocol"
	"lan-transfer/internal/ui"
)

// Config configures a file/directory transfer sender session.
type Config struct {
	Addr        string
	SourcePath  string
	NoVerify    bool
	BufferSize  int
	Quiet       bool
	DialTimeout time.Duration
	// DialContext optionally overrides TCP dialing (useful for testing).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Result summarizes a completed sender session.
type Result struct {
	TotalFiles   int
	FilesSent    int
	FilesSkipped int
	FilesResumed int
	TotalBytes   int64
	BytesSent    int64
	Verified     bool
	Elapsed      time.Duration
	AvgMBps      float64
}

type fileEntry struct {
	absPath string
	relPath string
	size    int64
	modTime int64
}

// Send scans SourcePath, connects to the receiver, and streams all directories and files.
func Send(ctx context.Context, cfg Config) (*Result, error) {
	if cfg.BufferSize <= 0 {
		cfg.BufferSize = protocol.DefaultBufferSize
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 15 * time.Second
	}

	dirs, files, totalBytes, err := scanSource(cfg.SourcePath)
	if err != nil {
		return nil, err
	}

	if !cfg.Quiet {
		fmt.Printf("Scanned source: %d file(s), %d subfolder(s), total %s\n",
			len(files), len(dirs), ui.FormatBytes(totalBytes))
		fmt.Printf("Connecting to %s ...\n", cfg.Addr)
	}

	dialFn := cfg.DialContext
	if dialFn == nil {
		d := &net.Dialer{Timeout: cfg.DialTimeout}
		dialFn = d.DialContext
	}
	conn, err := dialFn(ctx, "tcp", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", cfg.Addr, err)
	}
	defer conn.Close()

	// Cancel blocked socket I/O if ctx is cancelled.
	stopCancelWatch := watchContextClose(ctx, conn)
	defer stopCancelWatch()

	netutil.TuneTCPConn(conn, cfg.BufferSize)

	var flags uint16
	if cfg.NoVerify {
		flags |= protocol.FlagNoVerify
	}

	if err := protocol.WriteHandshakeRequest(conn, protocol.HandshakeRequest{
		Version:    protocol.Version,
		Flags:      flags,
		TotalFiles: uint64(len(files)),
		TotalBytes: uint64(totalBytes),
	}); err != nil {
		return nil, fmt.Errorf("send handshake: %w", err)
	}

	resp, err := protocol.ReadHandshakeResponse(conn)
	if err != nil {
		return nil, fmt.Errorf("read handshake response: %w", err)
	}
	if resp.Status != protocol.StatusOK {
		return nil, fmt.Errorf("receiver rejected handshake: %s", resp.ErrMsg)
	}

	verify := (resp.Flags & protocol.FlagNoVerify) == 0
	if !cfg.Quiet {
		verifyLabel := "ON (SHA-256)"
		if !verify {
			verifyLabel = "OFF (--no-verify)"
		}
		fmt.Printf("Connected! Buffer: %d MB | Integrity Check: %s\n", cfg.BufferSize/(1024*1024), verifyLabel)
	}

	// Single reusable 4 MB buffer keeps RAM constant regardless of file size (200 GB+).
	copyBuf := make([]byte, cfg.BufferSize)
	prog := ui.NewProgress(totalBytes, cfg.Quiet)
	defer prog.Stop()

	res := &Result{
		TotalFiles: len(files),
		TotalBytes: totalBytes,
		Verified:   verify,
	}

	// Create directory structure first so even empty subfolders are preserved.
	for _, relDir := range dirs {
		if err := protocol.WriteDirHeader(conn, relDir); err != nil {
			return res, fmt.Errorf("send dir header %q: %w", relDir, err)
		}
	}

	for _, entry := range files {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if err := sendOneFile(conn, entry, verify, copyBuf, prog, res); err != nil {
			return res, err
		}
	}

	if err := protocol.WriteMsgType(conn, protocol.MsgSessionEnd); err != nil {
		return res, fmt.Errorf("send session end: %w", err)
	}
	ackType, err := protocol.ReadMsgType(conn)
	if err != nil {
		return res, fmt.Errorf("read session ack: %w", err)
	}
	if ackType != protocol.MsgSessionAck {
		return res, fmt.Errorf("unexpected session ack frame: %d", ackType)
	}

	prog.Stop()
	_, _, elapsed, avgMBps := prog.Stats()
	res.Elapsed = elapsed
	res.AvgMBps = avgMBps
	return res, nil
}

func sendOneFile(
	conn net.Conn,
	entry fileEntry,
	verify bool,
	copyBuf []byte,
	prog *ui.Progress,
	res *Result,
) error {
	prog.SetCurrentFile(entry.relPath)

	if err := protocol.WriteFileHeader(conn, protocol.FileHeader{
		RelPath:     entry.relPath,
		Size:        uint64(entry.size),
		ModTimeUnix: entry.modTime,
	}); err != nil {
		return fmt.Errorf("send file header %q: %w", entry.relPath, err)
	}

	decision, err := protocol.ReadFileDecision(conn)
	if err != nil {
		return fmt.Errorf("read decision for %q: %w", entry.relPath, err)
	}

	switch decision.Action {
	case protocol.ActionSkip:
		prog.AddSkipped(entry.size)
		res.FilesSkipped++
		prog.Logf("[SKIP]   %s (%s already exists)", entry.relPath, ui.FormatBytes(entry.size))
		return nil

	case protocol.ActionError:
		return fmt.Errorf("receiver error for %q: %s", entry.relPath, decision.ErrMsg)

	case protocol.ActionTransfer:
		// proceed below

	default:
		return fmt.Errorf("unknown decision action %d for %q", decision.Action, entry.relPath)
	}

	if decision.Offset > uint64(entry.size) {
		return fmt.Errorf("invalid resume offset %d > file size %d for %q", decision.Offset, entry.size, entry.relPath)
	}

	f, err := os.Open(entry.absPath)
	if err != nil {
		return fmt.Errorf("open %q: %w", entry.absPath, err)
	}
	defer f.Close()

	offset := int64(decision.Offset)
	remaining := entry.size - offset

	var hasher hash.Hash
	if verify {
		hasher = sha256.New()
	}

	if offset > 0 {
		prog.AddSkipped(offset)
		res.FilesResumed++
		prog.Logf("[RESUME] %s from %s / %s", entry.relPath, ui.FormatBytes(offset), ui.FormatBytes(entry.size))

		if verify {
			// Stream [0..offset) into SHA-256 without loading into RAM so we produce the full-file digest.
			prog.SetPhase("Hashing resumed prefix...")
			hashed, err := io.CopyBuffer(hasher, io.LimitReader(f, offset), copyBuf)
			if err != nil {
				return fmt.Errorf("hash prefix of %q: %w", entry.relPath, err)
			}
			if hashed != offset {
				return fmt.Errorf("source file %q shrank while hashing prefix (%d != %d)", entry.relPath, hashed, offset)
			}
			prog.SetPhase("")
		} else {
			if _, err := f.Seek(offset, io.SeekStart); err != nil {
				return fmt.Errorf("seek %q to %d: %w", entry.relPath, offset, err)
			}
		}
	}

	if remaining > 0 {
		pw := &ui.ProgressWriter{W: conn, P: prog}
		var dst io.Writer = pw
		if verify {
			dst = io.MultiWriter(pw, hasher)
		}

		written, err := io.CopyBuffer(dst, io.LimitReader(f, remaining), copyBuf)
		if err != nil {
			return fmt.Errorf("stream %q: %w", entry.relPath, err)
		}
		if written != remaining {
			return fmt.Errorf("source file %q changed size during transfer (%d != %d)", entry.relPath, written, remaining)
		}
	}

	if verify {
		prog.SetPhase("Verifying SHA-256...")
		var sum [32]byte
		copy(sum[:], hasher.Sum(nil))
		if err := protocol.WriteFileChecksum(conn, sum); err != nil {
			return fmt.Errorf("send checksum for %q: %w", entry.relPath, err)
		}
	}

	ack, err := protocol.ReadFileAck(conn)
	if err != nil {
		return fmt.Errorf("read ack for %q: %w", entry.relPath, err)
	}
	if ack.Status != protocol.StatusOK {
		return fmt.Errorf("receiver failed on %q (status %d): %s", entry.relPath, ack.Status, ack.ErrMsg)
	}

	prog.SetPhase("")
	res.FilesSent++
	res.BytesSent += remaining
	return nil
}

func scanSource(srcPath string) (dirs []string, files []fileEntry, totalBytes int64, err error) {
	absSrc, err := filepath.Abs(srcPath)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("resolve path %q: %w", srcPath, err)
	}
	info, err := os.Stat(absSrc)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("stat source %q: %w", absSrc, err)
	}

	if !info.IsDir() {
		files = []fileEntry{{
			absPath: absSrc,
			relPath: filepath.ToSlash(filepath.Base(absSrc)),
			size:    info.Size(),
			modTime: info.ModTime().Unix(),
		}}
		return nil, files, info.Size(), nil
	}

	err = filepath.WalkDir(absSrc, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == absSrc {
			return nil
		}
		rel, err := filepath.Rel(absSrc, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)

		if d.IsDir() {
			dirs = append(dirs, relSlash)
			return nil
		}
		// Skip non-regular files (e.g. broken symlinks/pipes) safely.
		if !d.Type().IsRegular() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		files = append(files, fileEntry{
			absPath: p,
			relPath: relSlash,
			size:    fi.Size(),
			modTime: fi.ModTime().Unix(),
		})
		totalBytes += fi.Size()
		return nil
	})
	if err != nil {
		return nil, nil, 0, fmt.Errorf("scan directory %q: %w", absSrc, err)
	}
	return dirs, files, totalBytes, nil
}

func watchContextClose(ctx context.Context, conn net.Conn) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	return func() { close(done) }
}
