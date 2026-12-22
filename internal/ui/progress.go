package ui

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	bytesPerMB = 1024.0 * 1024.0
	bytesPerGB = 1024.0 * 1024.0 * 1024.0
)

// Progress renders a smooth, flicker-free real-time progress bar on the terminal.
// Hot-path byte accounting uses atomic counters so transfer throughput is never slowed down.
type Progress struct {
	out        io.Writer
	quiet      bool
	vtEnabled  bool
	totalBytes int64

	// doneBytes includes both resumed/skipped bytes and bytes transferred in this session.
	doneBytes atomic.Int64
	// netBytes includes ONLY bytes actually sent/received over the socket in this session,
	// so current/average speed and ETA are never skewed by resumed/skipped files.
	netBytes atomic.Int64

	mu          sync.Mutex
	currentFile string
	phase       string
	lastLineLen int
	startedAt   time.Time
	lastSample  time.Time
	lastNet     int64
	emaSpeedBps float64
	stopped     bool

	stopCh chan struct{}
	doneCh chan struct{}
}

// NewProgress creates and starts a background terminal progress renderer.
func NewProgress(totalBytes int64, quiet bool) *Progress {
	now := time.Now()
	p := &Progress{
		out:        os.Stdout,
		quiet:      quiet,
		vtEnabled:  !quiet && enableVT(),
		totalBytes: totalBytes,
		startedAt:  now,
		lastSample: now,
		stopCh:     make(chan struct{}),
		doneCh:     make(chan struct{}),
	}
	if !quiet {
		go p.loop()
	} else {
		close(p.doneCh)
	}
	return p
}

// AddTransferred records bytes actively transferred over the network.
func (p *Progress) AddTransferred(n int64) {
	if n <= 0 {
		return
	}
	p.doneBytes.Add(n)
	p.netBytes.Add(n)
}

// AddSkipped records bytes already present on disk (resumed offset or skipped file).
func (p *Progress) AddSkipped(n int64) {
	if n <= 0 {
		return
	}
	p.doneBytes.Add(n)
}

// SetCurrentFile updates the filename displayed in the progress bar.
func (p *Progress) SetCurrentFile(name string) {
	p.mu.Lock()
	p.currentFile = name
	p.phase = ""
	p.mu.Unlock()
}

// SetPhase sets a short status annotation (e.g., "Verifying SHA-256...").
func (p *Progress) SetPhase(phase string) {
	p.mu.Lock()
	p.phase = phase
	p.mu.Unlock()
}

// Logf clears the active progress line, prints a message cleanly, and redraws.
func (p *Progress) Logf(format string, args ...any) {
	if p.quiet {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clearLineLocked()
	fmt.Fprintf(p.out, format+"\n", args...)
	if !p.stopped {
		p.renderLocked(time.Now())
	}
}

// Stop flushes the final progress line and stops the background ticker.
func (p *Progress) Stop() {
	p.mu.Lock()
	if p.stopped {
		p.mu.Unlock()
		return
	}
	p.stopped = true
	p.mu.Unlock()

	if !p.quiet {
		close(p.stopCh)
		<-p.doneCh
		p.mu.Lock()
		p.renderLocked(time.Now())
		fmt.Fprintln(p.out)
		p.mu.Unlock()
	}
}

// Stats returns a final summary snapshot.
func (p *Progress) Stats() (doneBytes, netBytes int64, elapsed time.Duration, avgMBps float64) {
	elapsed = time.Since(p.startedAt)
	doneBytes = p.doneBytes.Load()
	netBytes = p.netBytes.Load()
	if elapsed.Seconds() > 0 {
		avgMBps = (float64(netBytes) / bytesPerMB) / elapsed.Seconds()
	}
	return doneBytes, netBytes, elapsed, avgMBps
}

func (p *Progress) loop() {
	defer close(p.doneCh)
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-p.stopCh:
			return
		case now := <-ticker.C:
			p.mu.Lock()
			if !p.stopped {
				p.renderLocked(now)
			}
			p.mu.Unlock()
		}
	}
}

func (p *Progress) clearLineLocked() {
	if p.vtEnabled {
		fmt.Fprint(p.out, "\r\x1b[K")
	} else if p.lastLineLen > 0 {
		fmt.Fprintf(p.out, "\r%s\r", strings.Repeat(" ", p.lastLineLen))
	}
	p.lastLineLen = 0
}

func (p *Progress) renderLocked(now time.Time) {
	done := p.doneBytes.Load()
	net := p.netBytes.Load()
	total := p.totalBytes

	dt := now.Sub(p.lastSample).Seconds()
	if dt >= 0.15 {
		instBps := float64(net-p.lastNet) / dt
		if p.emaSpeedBps == 0 {
			p.emaSpeedBps = instBps
		} else {
			// Smooth exponential moving average (alpha = 0.35) for steady speed display.
			p.emaSpeedBps = 0.35*instBps + 0.65*p.emaSpeedBps
		}
		p.lastSample = now
		p.lastNet = net
	}

	elapsed := now.Sub(p.startedAt).Seconds()
	var avgBps float64
	if elapsed > 0 {
		avgBps = float64(net) / elapsed
	}

	var pct float64
	if total > 0 {
		pct = float64(done) * 100.0 / float64(total)
		if pct > 100.0 {
			pct = 100.0
		}
	} else {
		pct = 100.0
	}

	// Calculate ETA from remaining bytes using current EMA speed (fallback to avg speed).
	etaStr := "--:--"
	remaining := total - done
	if remaining <= 0 {
		etaStr = "0s"
	} else {
		speedForETA := p.emaSpeedBps
		if speedForETA < 1024 {
			speedForETA = avgBps
		}
		if speedForETA >= 1024 {
			etaSec := float64(remaining) / speedForETA
			etaStr = FormatDuration(time.Duration(etaSec * float64(time.Second)))
		}
	}

	curMBps := p.emaSpeedBps / bytesPerMB
	avgMBps := avgBps / bytesPerMB
	doneGB := float64(done) / bytesPerGB
	totalGB := float64(total) / bytesPerGB

	const barWidth = 18
	filled := int(pct / 100.0 * float64(barWidth))
	if filled > barWidth {
		filled = barWidth
	}
	if filled < 0 {
		filled = 0
	}
	bar := strings.Repeat("#", filled) + strings.Repeat("-", barWidth-filled)

	label := p.currentFile
	if p.phase != "" {
		if label != "" {
			label = fmt.Sprintf("%s (%s)", label, p.phase)
		} else {
			label = p.phase
		}
	}

	prefix := fmt.Sprintf("[%s] %5.1f%% | %.2f/%.2f GB | %6.1f MB/s (avg %5.1f) | ETA %s",
		bar, pct, doneGB, totalGB, curMBps, avgMBps, etaStr)

	width := terminalWidth()
	maxLine := width - 1
	if maxLine < 60 {
		maxLine = 60
	}

	line := prefix
	if label != "" {
		avail := maxLine - len(prefix) - 3
		if avail >= 8 {
			line = prefix + " | " + truncateMiddle(label, avail)
		}
	}
	lineRunes := []rune(line)
	if len(lineRunes) > maxLine {
		line = string(lineRunes[:maxLine])
		lineRunes = lineRunes[:maxLine]
	}

	if p.vtEnabled {
		fmt.Fprintf(p.out, "\r%s\x1b[K", line)
	} else {
		pad := ""
		if p.lastLineLen > len(lineRunes) {
			pad = strings.Repeat(" ", p.lastLineLen-len(lineRunes))
		}
		fmt.Fprintf(p.out, "\r%s%s", line, pad)
	}
	p.lastLineLen = len(lineRunes)
}

// ProgressWriter wraps an io.Writer and reports written bytes to Progress.
type ProgressWriter struct {
	W io.Writer
	P *Progress
}

func (pw *ProgressWriter) Write(b []byte) (int, error) {
	n, err := pw.W.Write(b)
	if n > 0 && pw.P != nil {
		pw.P.AddTransferred(int64(n))
	}
	return n, err
}

// FormatBytes formats a byte count into a human-readable string.
func FormatBytes(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.2f GB", float64(b)/bytesPerGB)
	case b >= 1<<20:
		return fmt.Sprintf("%.2f MB", float64(b)/bytesPerMB)
	case b >= 1<<10:
		return fmt.Sprintf("%.2f KB", float64(b)/1024.0)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

// FormatDuration formats a duration concisely (e.g. "1h 12m 05s", "4m 32s", "18s", "0.25s").
func FormatDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d > 0 && d < time.Second {
		return fmt.Sprintf("%.2fs", d.Seconds())
	}
	sec := int64(d.Seconds())
	h := sec / 3600
	m := (sec % 3600) / 60
	s := sec % 60
	switch {
	case h > 0:
		return fmt.Sprintf("%dh %02dm %02ds", h, m, s)
	case m > 0:
		return fmt.Sprintf("%dm %02ds", m, s)
	default:
		return fmt.Sprintf("%ds", s)
	}
}

func truncateMiddle(s string, maxLen int) string {
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	if maxLen <= 5 {
		return string(runes[:maxLen])
	}
	left := (maxLen - 3) / 2
	right := maxLen - 3 - left
	return string(runes[:left]) + "..." + string(runes[len(runes)-right:])
}
