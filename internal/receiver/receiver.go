package receiver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"lan-transfer/internal/discovery"
	"lan-transfer/internal/netutil"
	"lan-transfer/internal/protocol"
	"lan-transfer/internal/ui"
)

// Config configures the LAN file transfer receiver server.
type Config struct {
	Port             int
	ListenAddr       string // Optional override (e.g. "127.0.0.1:0"); defaults to ":<Port>"
	OutDir           string
	NoVerify         bool
	BufferSize       int
	Once             bool
	Quiet            bool
	DiscoverPort     int  // UDP port for LAN auto-discovery (defaults to 9001 if 0 and enabled)
	DisableDiscovery bool // Set true to disable UDP auto-discovery responder
	// OnReady is called once the TCP listener is bound, receiving the resolved listen address.
	OnReady func(listenAddr string)
	// OnDiscoveryReady is called when the UDP discovery responder binds a port.
	OnDiscoveryReady func(udpPort int)
}

// SessionResult summarizes a single incoming transfer session.
type SessionResult struct {
	RemoteAddr    string
	FilesReceived int
	FilesSkipped  int
	FilesResumed  int
	BytesReceived int64
	Verified      bool
	Elapsed       time.Duration
	AvgMBps       float64
}

// Serve listens for incoming TCP transfer sessions and streams received files directly to disk.
func Serve(ctx context.Context, cfg Config) (*SessionResult, error) {
	if cfg.BufferSize <= 0 {
		cfg.BufferSize = protocol.DefaultBufferSize
	}
	if cfg.OutDir == "" {
		return nil, errors.New("output directory is required")
	}
	absOutDir, err := filepath.Abs(cfg.OutDir)
	if err != nil {
		return nil, fmt.Errorf("resolve output dir: %w", err)
	}
	if err := os.MkdirAll(absOutDir, 0755); err != nil {
		return nil, fmt.Errorf("create output dir %q: %w", absOutDir, err)
	}

	listenAddr := cfg.ListenAddr
	if listenAddr == "" {
		listenAddr = fmt.Sprintf(":%d", cfg.Port)
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", listenAddr, err)
	}
	defer ln.Close()

	// Start UDP LAN auto-discovery responder so senders can find this receiver without typing IP/port.
	discCtx, cancelDisc := context.WithCancel(ctx)
	defer cancelDisc()
	if !cfg.DisableDiscovery {
		actualTCPPort := ln.Addr().(*net.TCPAddr).Port
		discPort := cfg.DiscoverPort
		if discPort == 0 {
			discPort = discovery.DefaultDiscoveryPort
		}
		// Allow negative value (-1) to request an ephemeral UDP port (useful in tests).
		if discPort < 0 {
			discPort = 0
		}
		if boundUDP, discErr := discovery.StartResponder(discCtx, discPort, actualTCPPort); discErr == nil {
			if cfg.OnDiscoveryReady != nil {
				cfg.OnDiscoveryReady(boundUDP)
			}
		} else if !cfg.Quiet {
			fmt.Printf("[WARN] Auto-discovery UDP :%d unavailable (%v); manual IP:Port still works.\n", discPort, discErr)
		}
	}

	// Unblock Accept when context is cancelled.
	stopAcceptWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-stopAcceptWatch:
		}
	}()
	defer close(stopAcceptWatch)

	if cfg.OnReady != nil {
		cfg.OnReady(ln.Addr().String())
	}

	var lastResult *SessionResult
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return lastResult, nil
			}
			return lastResult, fmt.Errorf("accept connection: %w", err)
		}

		res, sessErr := handleSession(ctx, conn, absOutDir, cfg)
		lastResult = res
		if sessErr != nil {
			if cfg.Once {
				return res, sessErr
			}
			if !cfg.Quiet {
				fmt.Printf("\n[ERROR] Session from %s failed: %v\n", conn.RemoteAddr(), sessErr)
				fmt.Println("Waiting for next connection (ready to resume any .part files)...")
			}
			continue
		}

		if !cfg.Quiet {
			fmt.Printf("\nTransfer complete from %s: %d received, %d resumed, %d skipped | %s in %s (avg %.1f MB/s)\n",
				res.RemoteAddr, res.FilesReceived, res.FilesResumed, res.FilesSkipped,
				ui.FormatBytes(res.BytesReceived), ui.FormatDuration(res.Elapsed), res.AvgMBps)
		}

		if cfg.Once {
			return res, nil
		}
		if !cfg.Quiet {
			fmt.Println("\nWaiting for next connection... (Press Ctrl+C to stop)")
		}
	}
}

func handleSession(ctx context.Context, conn net.Conn, outDir string, cfg Config) (*SessionResult, error) {
	defer conn.Close()

	stopConnWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stopConnWatch:
		}
	}()
	defer close(stopConnWatch)

	netutil.TuneTCPConn(conn, cfg.BufferSize)

	// Reuse a single buffered reader, buffered writer, and copy buffer for the entire session
	// so RAM usage remains flat (~12-20 MB) even for 200GB+ files or tens of thousands of files.
	br := bufio.NewReaderSize(conn, cfg.BufferSize)
	bw := bufio.NewWriterSize(io.Discard, cfg.BufferSize)
	copyBuf := make([]byte, cfg.BufferSize)

	req, err := protocol.ReadHandshakeRequest(br)
	if err != nil {
		_ = protocol.WriteHandshakeResponse(conn, protocol.HandshakeResponse{
			Status: protocol.StatusError,
			ErrMsg: err.Error(),
		})
		return nil, err
	}

	effectiveFlags := req.Flags
	if cfg.NoVerify {
		effectiveFlags |= protocol.FlagNoVerify
	}
	verify := (effectiveFlags & protocol.FlagNoVerify) == 0

	if err := protocol.WriteHandshakeResponse(conn, protocol.HandshakeResponse{
		Status: protocol.StatusOK,
		Flags:  effectiveFlags,
	}); err != nil {
		return nil, fmt.Errorf("write handshake response: %w", err)
	}

	if !cfg.Quiet {
		verifyLabel := "ON (SHA-256)"
		if !verify {
			verifyLabel = "OFF (--no-verify)"
		}
		fmt.Printf("\nIncoming transfer from %s: %d file(s), total %s | Integrity Check: %s\n",
			conn.RemoteAddr(), req.TotalFiles, ui.FormatBytes(int64(req.TotalBytes)), verifyLabel)
	}

	prog := ui.NewProgress(int64(req.TotalBytes), cfg.Quiet)
	defer prog.Stop()

	res := &SessionResult{
		RemoteAddr: conn.RemoteAddr().String(),
		Verified:   verify,
	}

	for {
		msgType, err := protocol.ReadMsgType(br)
		if err != nil {
			return res, fmt.Errorf("read frame type: %w", err)
		}

		switch msgType {
		case protocol.MsgSessionEnd:
			if err := protocol.WriteMsgType(conn, protocol.MsgSessionAck); err != nil {
				return res, fmt.Errorf("write session ack: %w", err)
			}
			prog.Stop()
			_, _, elapsed, avgMBps := prog.Stats()
			res.Elapsed = elapsed
			res.AvgMBps = avgMBps
			return res, nil

		case protocol.MsgDirHeader:
			relDir, err := protocol.ReadDirHeaderPayload(br)
			if err != nil {
				return res, err
			}
			targetDir, err := protocol.SanitizeRelPath(outDir, relDir)
			if err != nil {
				return res, fmt.Errorf("unsafe directory path %q: %w", relDir, err)
			}
			if err := os.MkdirAll(targetDir, 0755); err != nil {
				return res, fmt.Errorf("create dir %q: %w", targetDir, err)
			}

		case protocol.MsgFileHeader:
			hdr, err := protocol.ReadFileHeaderPayload(br)
			if err != nil {
				return res, err
			}
			if err := receiveOneFile(conn, br, bw, copyBuf, outDir, hdr, verify, prog, res); err != nil {
				return res, err
			}

		default:
			return res, fmt.Errorf("unexpected protocol message type: %d", msgType)
		}
	}
}

func receiveOneFile(
	conn net.Conn,
	br *bufio.Reader,
	bw *bufio.Writer,
	copyBuf []byte,
	outDir string,
	hdr protocol.FileHeader,
	verify bool,
	prog *ui.Progress,
	res *SessionResult,
) error {
	finalPath, err := protocol.SanitizeRelPath(outDir, hdr.RelPath)
	if err != nil {
		_ = protocol.WriteFileDecision(conn, protocol.FileDecision{
			Action: protocol.ActionError,
			ErrMsg: err.Error(),
		})
		return fmt.Errorf("unsafe file path %q: %w", hdr.RelPath, err)
	}

	if err := os.MkdirAll(filepath.Dir(finalPath), 0755); err != nil {
		_ = protocol.WriteFileDecision(conn, protocol.FileDecision{
			Action: protocol.ActionError,
			ErrMsg: err.Error(),
		})
		return fmt.Errorf("create parent dir for %q: %w", hdr.RelPath, err)
	}

	prog.SetCurrentFile(hdr.RelPath)

	// If destination file already exists with exact matching size, skip automatically.
	if info, err := os.Stat(finalPath); err == nil && !info.IsDir() && uint64(info.Size()) == hdr.Size {
		if err := protocol.WriteFileDecision(conn, protocol.FileDecision{
			Action: protocol.ActionSkip,
			Offset: hdr.Size,
		}); err != nil {
			return fmt.Errorf("send skip decision for %q: %w", hdr.RelPath, err)
		}
		prog.AddSkipped(int64(hdr.Size))
		res.FilesSkipped++
		prog.Logf("[SKIP]   %s (%s already exists)", hdr.RelPath, ui.FormatBytes(int64(hdr.Size)))
		return nil
	}

	partPath := finalPath + ".part"
	var offset int64
	if pInfo, err := os.Stat(partPath); err == nil && !pInfo.IsDir() {
		if uint64(pInfo.Size()) <= hdr.Size {
			offset = pInfo.Size()
		}
	}

	var partFile *os.File
	if offset > 0 {
		partFile, err = os.OpenFile(partPath, os.O_RDWR, 0644)
	} else {
		partFile, err = os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	}
	if err != nil {
		_ = protocol.WriteFileDecision(conn, protocol.FileDecision{
			Action: protocol.ActionError,
			ErrMsg: err.Error(),
		})
		return fmt.Errorf("open part file %q: %w", partPath, err)
	}

	// Ensure partFile is closed on error paths.
	closed := false
	closePart := func() error {
		if closed {
			return nil
		}
		closed = true
		return partFile.Close()
	}
	defer func() { _ = closePart() }()

	if err := protocol.WriteFileDecision(conn, protocol.FileDecision{
		Action: protocol.ActionTransfer,
		Offset: uint64(offset),
	}); err != nil {
		return fmt.Errorf("send transfer decision for %q: %w", hdr.RelPath, err)
	}

	var hasher hash.Hash
	if verify {
		hasher = sha256.New()
	}

	if offset > 0 {
		prog.AddSkipped(offset)
		res.FilesResumed++
		prog.Logf("[RESUME] %s from %s / %s", hdr.RelPath, ui.FormatBytes(offset), ui.FormatBytes(int64(hdr.Size)))

		if verify {
			// Stream existing .part prefix into SHA-256 so final digest covers the entire file.
			prog.SetPhase("Hashing .part prefix...")
			hashed, err := io.CopyBuffer(hasher, io.LimitReader(partFile, offset), copyBuf)
			if err != nil {
				return fmt.Errorf("hash existing part file %q: %w", partPath, err)
			}
			if hashed != offset {
				return fmt.Errorf("part file %q truncated while hashing (%d != %d)", partPath, hashed, offset)
			}
			prog.SetPhase("")
		}

		if _, err := partFile.Seek(offset, io.SeekStart); err != nil {
			return fmt.Errorf("seek part file %q to %d: %w", partPath, offset, err)
		}
	}

	remaining := int64(hdr.Size) - offset
	if remaining > 0 {
		bw.Reset(partFile)
		pw := &ui.ProgressWriter{W: bw, P: prog}
		var dst io.Writer = pw
		if verify {
			dst = io.MultiWriter(pw, hasher)
		}

		written, copyErr := io.CopyBuffer(dst, io.LimitReader(br, remaining), copyBuf)
		// Always flush buffered bytes to .part even on disconnect so future resume keeps progress.
		flushErr := bw.Flush()
		bw.Reset(io.Discard)

		if copyErr != nil {
			return fmt.Errorf("receive %q (saved %s to .part): %w", hdr.RelPath, ui.FormatBytes(offset+written), copyErr)
		}
		if flushErr != nil {
			return fmt.Errorf("flush %q: %w", partPath, flushErr)
		}
		if written != remaining {
			return fmt.Errorf("incomplete transfer for %q (%d != %d)", hdr.RelPath, written, remaining)
		}
	}

	if verify {
		prog.SetPhase("Verifying SHA-256...")
		expectedSum, err := protocol.ReadFileChecksum(br)
		if err != nil {
			return fmt.Errorf("read checksum for %q: %w", hdr.RelPath, err)
		}
		actualSum := hasher.Sum(nil)
		if !bytes.Equal(expectedSum[:], actualSum) {
			_ = closePart()
			// Remove corrupted .part file so the next attempt starts clean.
			_ = os.Remove(partPath)
			errMsg := fmt.Sprintf("SHA-256 mismatch (expected %s, got %s)",
				hex.EncodeToString(expectedSum[:]), hex.EncodeToString(actualSum))
			_ = protocol.WriteFileAck(conn, protocol.FileAck{
				Status: protocol.StatusHashMismatch,
				ErrMsg: errMsg,
			})
			return fmt.Errorf("integrity check failed for %q: %s", hdr.RelPath, errMsg)
		}
	}

	if err := closePart(); err != nil {
		_ = protocol.WriteFileAck(conn, protocol.FileAck{
			Status: protocol.StatusError,
			ErrMsg: err.Error(),
		})
		return fmt.Errorf("close %q: %w", partPath, err)
	}

	if hdr.ModTimeUnix > 0 {
		mt := time.Unix(hdr.ModTimeUnix, 0)
		_ = os.Chtimes(partPath, mt, mt)
	}

	if err := renameReplace(partPath, finalPath); err != nil {
		_ = protocol.WriteFileAck(conn, protocol.FileAck{
			Status: protocol.StatusError,
			ErrMsg: err.Error(),
		})
		return fmt.Errorf("rename %q -> %q: %w", partPath, finalPath, err)
	}

	if err := protocol.WriteFileAck(conn, protocol.FileAck{
		Status: protocol.StatusOK,
	}); err != nil {
		return fmt.Errorf("send ack for %q: %w", hdr.RelPath, err)
	}

	prog.SetPhase("")
	res.FilesReceived++
	res.BytesReceived += remaining
	return nil
}

// renameReplace renames src to dst, handling pre-existing read-only files on Windows.
func renameReplace(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	if _, statErr := os.Stat(dst); statErr == nil {
		_ = os.Chmod(dst, 0666)
		_ = os.Remove(dst)
		return os.Rename(src, dst)
	}
	return os.Rename(src, dst)
}
