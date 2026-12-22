package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"strings"
)

const (
	// Magic identifies the lan-transfer binary framing protocol.
	Magic = "LANT"

	// Version is the protocol version.
	Version uint16 = 1

	// DefaultBufferSize is 4 MB for high-throughput LAN transfers (1 Gbps / 2.5 Gbps+).
	DefaultBufferSize = 4 * 1024 * 1024

	// MaxPathLength guards against malformed or malicious frame headers.
	MaxPathLength = 4096

	// MaxErrorLength guards against oversized error messages.
	MaxErrorLength = 2048

	// Handshake flags.
	FlagNoVerify uint16 = 1 << 0
)

// Message types.
const (
	MsgFileHeader   uint8 = 1
	MsgSessionEnd   uint8 = 2
	MsgFileDecision uint8 = 3
	MsgFileChecksum uint8 = 4
	MsgFileAck      uint8 = 5
	MsgDirHeader    uint8 = 6
	MsgSessionAck   uint8 = 10
)

// Status / decision codes.
const (
	StatusOK           uint8 = 0
	StatusError        uint8 = 1
	StatusHashMismatch uint8 = 2
)

// File decision actions sent from receiver to sender.
const (
	ActionTransfer uint8 = 0
	ActionSkip     uint8 = 1
	ActionError    uint8 = 2
)

// HandshakeRequest is sent by the sender at the start of a TCP session.
type HandshakeRequest struct {
	Version    uint16
	Flags      uint16
	TotalFiles uint64
	TotalBytes uint64
}

// HandshakeResponse is sent by the receiver after validating the handshake.
type HandshakeResponse struct {
	Status uint8
	Flags  uint16 // Effective negotiated flags (e.g., FlagNoVerify if either side requested it)
	ErrMsg string
}

// FileHeader describes a file about to be sent.
type FileHeader struct {
	RelPath     string // Always normalized with forward slashes ('/')
	Size        uint64
	ModTimeUnix int64
}

// FileDecision is the receiver's response to a FileHeader.
type FileDecision struct {
	Action uint8
	Offset uint64 // Resume byte offset when Action == ActionTransfer
	ErrMsg string
}

// FileAck is sent by the receiver after a file transfer completes (and optional SHA-256 check).
type FileAck struct {
	Status uint8
	ErrMsg string
}

// WriteHandshakeRequest writes the fixed 24-byte handshake header.
func WriteHandshakeRequest(w io.Writer, req HandshakeRequest) error {
	var buf [24]byte
	copy(buf[0:4], Magic)
	binary.BigEndian.PutUint16(buf[4:6], req.Version)
	binary.BigEndian.PutUint16(buf[6:8], req.Flags)
	binary.BigEndian.PutUint64(buf[8:16], req.TotalFiles)
	binary.BigEndian.PutUint64(buf[16:24], req.TotalBytes)
	_, err := w.Write(buf[:])
	return err
}

// ReadHandshakeRequest reads and validates the 24-byte handshake header.
func ReadHandshakeRequest(r io.Reader) (HandshakeRequest, error) {
	var buf [24]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return HandshakeRequest{}, fmt.Errorf("read handshake: %w", err)
	}
	if string(buf[0:4]) != Magic {
		return HandshakeRequest{}, fmt.Errorf("invalid protocol magic %q", string(buf[0:4]))
	}
	req := HandshakeRequest{
		Version:    binary.BigEndian.Uint16(buf[4:6]),
		Flags:      binary.BigEndian.Uint16(buf[6:8]),
		TotalFiles: binary.BigEndian.Uint64(buf[8:16]),
		TotalBytes: binary.BigEndian.Uint64(buf[16:24]),
	}
	if req.Version != Version {
		return HandshakeRequest{}, fmt.Errorf("unsupported protocol version %d (expected %d)", req.Version, Version)
	}
	return req, nil
}

// WriteHandshakeResponse writes the receiver handshake response.
func WriteHandshakeResponse(w io.Writer, resp HandshakeResponse) error {
	msgBytes := truncateBytes([]byte(resp.ErrMsg), MaxErrorLength)
	buf := make([]byte, 5+len(msgBytes))
	buf[0] = resp.Status
	binary.BigEndian.PutUint16(buf[1:3], resp.Flags)
	binary.BigEndian.PutUint16(buf[3:5], uint16(len(msgBytes)))
	copy(buf[5:], msgBytes)
	_, err := w.Write(buf)
	return err
}

// ReadHandshakeResponse reads the receiver handshake response.
func ReadHandshakeResponse(r io.Reader) (HandshakeResponse, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return HandshakeResponse{}, fmt.Errorf("read handshake response: %w", err)
	}
	resp := HandshakeResponse{
		Status: hdr[0],
		Flags:  binary.BigEndian.Uint16(hdr[1:3]),
	}
	msgLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if msgLen > MaxErrorLength {
		return HandshakeResponse{}, fmt.Errorf("handshake error message too long: %d", msgLen)
	}
	if msgLen > 0 {
		msg := make([]byte, msgLen)
		if _, err := io.ReadFull(r, msg); err != nil {
			return HandshakeResponse{}, fmt.Errorf("read handshake error message: %w", err)
		}
		resp.ErrMsg = string(msg)
	}
	return resp, nil
}

// WriteMsgType writes a 1-byte frame type.
func WriteMsgType(w io.Writer, msgType uint8) error {
	var b [1]byte
	b[0] = msgType
	_, err := w.Write(b[:])
	return err
}

// ReadMsgType reads a 1-byte frame type.
func ReadMsgType(r io.Reader) (uint8, error) {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}

// WriteDirHeader writes a MsgDirHeader frame for preserving empty directories.
func WriteDirHeader(w io.Writer, relPath string) error {
	pathBytes := []byte(relPath)
	if len(pathBytes) == 0 || len(pathBytes) > MaxPathLength {
		return fmt.Errorf("invalid dir path length: %d", len(pathBytes))
	}
	buf := make([]byte, 1+2+len(pathBytes))
	buf[0] = MsgDirHeader
	binary.BigEndian.PutUint16(buf[1:3], uint16(len(pathBytes)))
	copy(buf[3:], pathBytes)
	_, err := w.Write(buf)
	return err
}

// ReadDirHeaderPayload reads the payload after MsgDirHeader has been read.
func ReadDirHeaderPayload(r io.Reader) (string, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return "", fmt.Errorf("read dir header len: %w", err)
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n == 0 || n > MaxPathLength {
		return "", fmt.Errorf("invalid dir path length: %d", n)
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return "", fmt.Errorf("read dir header path: %w", err)
	}
	return string(p), nil
}

// WriteFileHeader writes a MsgFileHeader frame.
func WriteFileHeader(w io.Writer, h FileHeader) error {
	pathBytes := []byte(h.RelPath)
	if len(pathBytes) == 0 || len(pathBytes) > MaxPathLength {
		return fmt.Errorf("invalid file path length: %d", len(pathBytes))
	}
	buf := make([]byte, 1+2+8+8+len(pathBytes))
	buf[0] = MsgFileHeader
	binary.BigEndian.PutUint16(buf[1:3], uint16(len(pathBytes)))
	binary.BigEndian.PutUint64(buf[3:11], h.Size)
	binary.BigEndian.PutUint64(buf[11:19], uint64(h.ModTimeUnix))
	copy(buf[19:], pathBytes)
	_, err := w.Write(buf)
	return err
}

// ReadFileHeaderPayload reads the payload after MsgFileHeader has been read.
func ReadFileHeaderPayload(r io.Reader) (FileHeader, error) {
	var hdr [18]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return FileHeader{}, fmt.Errorf("read file header: %w", err)
	}
	pathLen := int(binary.BigEndian.Uint16(hdr[0:2]))
	if pathLen == 0 || pathLen > MaxPathLength {
		return FileHeader{}, fmt.Errorf("invalid file path length: %d", pathLen)
	}
	p := make([]byte, pathLen)
	if _, err := io.ReadFull(r, p); err != nil {
		return FileHeader{}, fmt.Errorf("read file path: %w", err)
	}
	return FileHeader{
		RelPath:     string(p),
		Size:        binary.BigEndian.Uint64(hdr[2:10]),
		ModTimeUnix: int64(binary.BigEndian.Uint64(hdr[10:18])),
	}, nil
}

// WriteFileDecision writes a MsgFileDecision frame.
func WriteFileDecision(w io.Writer, d FileDecision) error {
	msgBytes := truncateBytes([]byte(d.ErrMsg), MaxErrorLength)
	buf := make([]byte, 1+1+8+2+len(msgBytes))
	buf[0] = MsgFileDecision
	buf[1] = d.Action
	binary.BigEndian.PutUint64(buf[2:10], d.Offset)
	binary.BigEndian.PutUint16(buf[10:12], uint16(len(msgBytes)))
	copy(buf[12:], msgBytes)
	_, err := w.Write(buf)
	return err
}

// ReadFileDecision reads a MsgFileDecision frame.
func ReadFileDecision(r io.Reader) (FileDecision, error) {
	var hdr [12]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return FileDecision{}, fmt.Errorf("read file decision: %w", err)
	}
	if hdr[0] != MsgFileDecision {
		return FileDecision{}, fmt.Errorf("unexpected frame type %d (expected MsgFileDecision)", hdr[0])
	}
	d := FileDecision{
		Action: hdr[1],
		Offset: binary.BigEndian.Uint64(hdr[2:10]),
	}
	msgLen := int(binary.BigEndian.Uint16(hdr[10:12]))
	if msgLen > MaxErrorLength {
		return FileDecision{}, fmt.Errorf("decision error message too long: %d", msgLen)
	}
	if msgLen > 0 {
		msg := make([]byte, msgLen)
		if _, err := io.ReadFull(r, msg); err != nil {
			return FileDecision{}, fmt.Errorf("read decision error message: %w", err)
		}
		d.ErrMsg = string(msg)
	}
	return d, nil
}

// WriteFileChecksum writes a MsgFileChecksum frame carrying a 32-byte SHA-256 digest.
func WriteFileChecksum(w io.Writer, sum [32]byte) error {
	var buf [33]byte
	buf[0] = MsgFileChecksum
	copy(buf[1:], sum[:])
	_, err := w.Write(buf[:])
	return err
}

// ReadFileChecksum reads a MsgFileChecksum frame carrying a 32-byte SHA-256 digest.
func ReadFileChecksum(r io.Reader) ([32]byte, error) {
	var buf [33]byte
	var zero [32]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return zero, fmt.Errorf("read file checksum: %w", err)
	}
	if buf[0] != MsgFileChecksum {
		return zero, fmt.Errorf("unexpected frame type %d (expected MsgFileChecksum)", buf[0])
	}
	var sum [32]byte
	copy(sum[:], buf[1:])
	return sum, nil
}

// WriteFileAck writes a MsgFileAck frame.
func WriteFileAck(w io.Writer, ack FileAck) error {
	msgBytes := truncateBytes([]byte(ack.ErrMsg), MaxErrorLength)
	buf := make([]byte, 1+1+2+len(msgBytes))
	buf[0] = MsgFileAck
	buf[1] = ack.Status
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(msgBytes)))
	copy(buf[4:], msgBytes)
	_, err := w.Write(buf)
	return err
}

// ReadFileAck reads a MsgFileAck frame.
func ReadFileAck(r io.Reader) (FileAck, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return FileAck{}, fmt.Errorf("read file ack: %w", err)
	}
	if hdr[0] != MsgFileAck {
		return FileAck{}, fmt.Errorf("unexpected frame type %d (expected MsgFileAck)", hdr[0])
	}
	ack := FileAck{
		Status: hdr[1],
	}
	msgLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if msgLen > MaxErrorLength {
		return FileAck{}, fmt.Errorf("ack error message too long: %d", msgLen)
	}
	if msgLen > 0 {
		msg := make([]byte, msgLen)
		if _, err := io.ReadFull(r, msg); err != nil {
			return FileAck{}, fmt.Errorf("read ack error message: %w", err)
		}
		ack.ErrMsg = string(msg)
	}
	return ack, nil
}

// SanitizeRelPath validates a slash-separated relative path from the wire
// and resolves it safely inside baseDir, preventing path traversal attacks.
func SanitizeRelPath(baseDir, relPath string) (string, error) {
	if relPath == "" {
		return "", errors.New("empty relative path")
	}
	if strings.ContainsRune(relPath, 0) {
		return "", errors.New("path contains null byte")
	}
	// Normalize backslashes to forward slashes before cleaning.
	normalized := strings.ReplaceAll(relPath, "\\", "/")
	if strings.HasPrefix(normalized, "/") {
		return "", fmt.Errorf("absolute path not allowed: %q", relPath)
	}
	cleaned := path.Clean(normalized)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("invalid relative path: %q", relPath)
	}
	// Reject Windows drive letters like "C:" in any first segment.
	parts := strings.Split(cleaned, "/")
	if len(parts) > 0 && strings.Contains(parts[0], ":") {
		return "", fmt.Errorf("drive-qualified path not allowed: %q", relPath)
	}

	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", fmt.Errorf("resolve base dir: %w", err)
	}
	target := filepath.Join(absBase, filepath.FromSlash(cleaned))
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", fmt.Errorf("resolve target path: %w", err)
	}
	relCheck, err := filepath.Rel(absBase, absTarget)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes output directory: %q", relPath)
	}
	return absTarget, nil
}

func truncateBytes(b []byte, maxLen int) []byte {
	if len(b) > maxLen {
		return b[:maxLen]
	}
	return b
}
