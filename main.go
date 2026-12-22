package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"lan-transfer/internal/discovery"
	"lan-transfer/internal/netutil"
	"lan-transfer/internal/receiver"
	"lan-transfer/internal/sender"
	"lan-transfer/internal/ui"
)

const appVersion = "1.1.0"

func main() {
	ui.InitConsole()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// If launched without CLI arguments (e.g., double-clicked .exe), start Interactive Mode.
	if len(os.Args) == 1 {
		runInteractive(ctx)
		return
	}

	if err := runCLI(ctx, os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "\n[ERROR] %v\n", err)
		os.Exit(1)
	}
}

func runCLI(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("lan-transfer", flag.ContinueOnError)
	mode := fs.String("mode", "", "Mode: 'receive' or 'send'")
	port := fs.Int("port", 9000, "TCP port to listen on (receive mode)")
	outDir := fs.String("out", ".", "Output directory to save received files (receive mode)")
	toAddr := fs.String("to", "", "Receiver address host:port, or 'auto'/empty to auto-discover on LAN (send mode)")
	srcPath := fs.String("path", "", "File or folder path to send (send mode)")
	noVerify := fs.Bool("no-verify", false, "Skip SHA-256 integrity verification")
	bufMB := fs.Int("buf-mb", 4, "TCP socket and I/O copy buffer size in MB (default: 4)")
	once := fs.Bool("once", false, "Exit receiver automatically after 1 completed transfer")
	discoverPort := fs.Int("discover-port", discovery.DefaultDiscoveryPort, "UDP port for automatic LAN discovery")
	noDiscover := fs.Bool("no-discover", false, "Disable UDP LAN auto-discovery responder (receive mode)")
	showVer := fs.Bool("version", false, "Show version")

	fs.Usage = func() {
		fmt.Printf("lan-transfer v%s - High-Speed Local LAN File Transfer\n\n", appVersion)
		fmt.Println("Usage:")
		fmt.Println("  Interactive mode:       lan-transfer.exe")
		fmt.Println("  Receive mode:           lan-transfer.exe --mode receive --port 9000 --out \"D:\\Received\"")
		fmt.Println("  Send (Auto-Discover):   lan-transfer.exe --mode send --path \"D:\\Source\"")
		fmt.Println("  Send (Manual IP:Port):  lan-transfer.exe --mode send --to 192.168.10.1:9000 --path \"D:\\Source\"")
		fmt.Println("\nFlags:")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVer {
		fmt.Printf("lan-transfer v%s\n", appVersion)
		return nil
	}
	if *bufMB < 1 || *bufMB > 64 {
		return fmt.Errorf("--buf-mb must be between 1 and 64 (got %d)", *bufMB)
	}
	bufSize := *bufMB * 1024 * 1024

	switch strings.ToLower(strings.TrimSpace(*mode)) {
	case "receive", "recv", "r":
		if *port < 1 || *port > 65535 {
			return fmt.Errorf("invalid port %d", *port)
		}
		return startReceiver(ctx, *port, *outDir, *noVerify, bufSize, *once, *discoverPort, *noDiscover)

	case "send", "s":
		if strings.TrimSpace(*srcPath) == "" {
			return fmt.Errorf("--path is required in send mode")
		}
		target := strings.TrimSpace(*toAddr)
		if target == "" || strings.EqualFold(target, "auto") {
			resolved, err := autoDiscoverCLI(ctx, *discoverPort)
			if err != nil {
				return err
			}
			target = resolved
		} else {
			target = normalizeAddr(target, 9000)
		}
		return startSender(ctx, target, cleanUserPath(*srcPath), *noVerify, bufSize)

	default:
		fs.Usage()
		return fmt.Errorf("invalid or missing --mode (use 'receive' or 'send')")
	}
}

func runInteractive(ctx context.Context) {
	reader := bufio.NewReader(os.Stdin)

	printBanner()
	fmt.Println("Select mode / เลือกโหมดการทำงาน:")
	fmt.Println("  [1] Receive files (รับไฟล์)")
	fmt.Println("  [2] Send files    (ส่งไฟล์ - ค้นหาเครื่องรับอัตโนมัติ)")
	fmt.Println()

	choice := prompt(reader, "Enter choice [1/2]", "1")
	var runErr error

	switch strings.ToLower(choice) {
	case "1", "r", "receive", "recv":
		portStr := prompt(reader, "Listen Port (พอร์ตสำหรับรับไฟล์)", "9000")
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			runErr = fmt.Errorf("invalid port: %q", portStr)
			break
		}
		defaultOut, _ := filepath.Abs("Received")
		outDir := cleanUserPath(prompt(reader, "Output Folder (โฟลเดอร์เก็บไฟล์)", defaultOut))
		verifyAns := strings.ToLower(prompt(reader, "Enable SHA-256 verification? (ตรวจสอบ SHA-256) [Y/n]", "y"))
		noVerify := verifyAns == "n" || verifyAns == "no"

		fmt.Println()
		runErr = startReceiver(ctx, port, outDir, noVerify, 4*1024*1024, false, discovery.DefaultDiscoveryPort, false)

	case "2", "s", "send":
		toAddr, err := selectReceiverInteractive(ctx, reader, discovery.DefaultDiscoveryPort)
		if err != nil {
			runErr = err
			break
		}
		srcPath := cleanUserPath(prompt(reader, "File or Folder path to send (ลากไฟล์/โฟลเดอร์มาวางได้เลย)", ""))
		if srcPath == "" {
			runErr = fmt.Errorf("source path is required")
			break
		}
		verifyAns := strings.ToLower(prompt(reader, "Enable SHA-256 verification? (ตรวจสอบ SHA-256) [Y/n]", "y"))
		noVerify := verifyAns == "n" || verifyAns == "no"

		fmt.Println()
		runErr = startSender(ctx, toAddr, srcPath, noVerify, 4*1024*1024)

	default:
		runErr = fmt.Errorf("unknown choice %q (please enter 1 or 2)", choice)
	}

	if runErr != nil {
		fmt.Fprintf(os.Stderr, "\n[ERROR] %v\n", runErr)
	}

	fmt.Print("\nPress Enter to exit...")
	_, _ = reader.ReadString('\n')
}

func selectReceiverInteractive(ctx context.Context, reader *bufio.Reader, discoverPort int) (string, error) {
	for {
		fmt.Printf("\nScanning Local LAN for receivers (UDP %d)...\n", discoverPort)
		peers, _ := discovery.Discover(ctx, discoverPort, 1800*time.Millisecond)

		if len(peers) > 0 {
			fmt.Printf("Found %d receiver(s) on LAN:\n", len(peers))
			for i, p := range peers {
				extra := ""
				if p.InterfaceName != "" {
					extra = fmt.Sprintf(" (%s)", p.InterfaceName)
				}
				fmt.Printf("  [%d] %s -> %s%s\n", i+1, p.Hostname, p.Addr(), extra)
			}
			fmt.Println()
			input := prompt(reader, "Select number, 'r' to rescan, or enter IP:Port manually", "1")
			if strings.EqualFold(input, "r") || strings.EqualFold(input, "rescan") {
				continue
			}
			if idx, err := strconv.Atoi(input); err == nil && idx >= 1 && idx <= len(peers) {
				chosen := peers[idx-1]
				fmt.Printf("Selected: %s (%s)\n\n", chosen.Hostname, chosen.Addr())
				return chosen.Addr(), nil
			}
			return normalizeAddr(input, 9000), nil
		}

		fmt.Println("No receiver found automatically on LAN.")
		fmt.Println("  Tip: เปิดโหมด Receive ที่เครื่องรับก่อน และตรวจสอบ Windows Firewall (TCP 9000 / UDP 9001)")
		input := prompt(reader, "Type 'r' to rescan, or enter Receiver IP:Port manually (เช่น 192.168.10.1:9000)", "r")
		if strings.EqualFold(input, "r") || strings.EqualFold(input, "rescan") {
			continue
		}
		if input == "" {
			return "", fmt.Errorf("receiver IP address is required")
		}
		return normalizeAddr(input, 9000), nil
	}
}

func autoDiscoverCLI(ctx context.Context, discoverPort int) (string, error) {
	fmt.Printf("Auto-discovering receivers on Local LAN (UDP %d)...\n", discoverPort)
	peers, err := discovery.Discover(ctx, discoverPort, 1800*time.Millisecond)
	if err != nil {
		return "", fmt.Errorf("auto-discovery failed: %w", err)
	}
	if len(peers) == 0 {
		return "", fmt.Errorf("no receiver found on LAN (ensure receiver is running and Windows Firewall allows UDP %d / TCP 9000, or pass --to <ip:port>)", discoverPort)
	}
	if len(peers) == 1 {
		fmt.Printf("Found receiver: %s (%s)\n\n", peers[0].Hostname, peers[0].Addr())
		return peers[0].Addr(), nil
	}

	fmt.Println("Multiple receivers found on LAN:")
	for i, p := range peers {
		fmt.Printf("  [%d] %s -> %s (%s)\n", i+1, p.Hostname, p.Addr(), p.InterfaceName)
	}
	return "", fmt.Errorf("multiple receivers found; please specify target with --to <ip:port>")
}

func startReceiver(ctx context.Context, port int, outDir string, noVerify bool, bufSize int, once bool, discoverPort int, noDiscover bool) error {
	absOut, err := filepath.Abs(outDir)
	if err != nil {
		return err
	}

	printBanner()
	fmt.Printf("Mode           : RECEIVE\n")
	fmt.Printf("Output         : %s\n", absOut)
	fmt.Printf("Port           : TCP %d\n", port)
	fmt.Printf("Buffer         : %d MB\n", bufSize/(1024*1024))
	if noDiscover {
		fmt.Printf("Auto-Discovery : OFF (--no-discover)\n")
	} else {
		fmt.Printf("Auto-Discovery : ON (UDP %d - เครื่องส่งค้นหาอัตโนมัติได้ทันที)\n", discoverPort)
	}
	if noVerify {
		fmt.Printf("Integrity      : OFF (--no-verify)\n")
	} else {
		fmt.Printf("Integrity      : ON (SHA-256 Streaming)\n")
	}

	fmt.Println("\nLocal LAN IPv4 addresses (สำหรับกรอกเองกรณีไม่ใช้ Auto-Discovery):")
	ips, ipErr := netutil.GetLocalIPv4s()
	if ipErr != nil || len(ips) == 0 {
		fmt.Printf("  - 127.0.0.1:%d  (No active LAN IPv4 found)\n", port)
	} else {
		for i, entry := range ips {
			tags := ""
			if entry.IsLinkLocal {
				tags += " [Direct/APIPA]"
			}
			if entry.IsVirtual {
				tags += " [Virtual]"
			}
			marker := " "
			if i == 0 {
				marker = "*"
			}
			fmt.Printf(" %s %s:%d   (%s)%s\n", marker, entry.IP, port, entry.InterfaceName, tags)
		}
		fmt.Printf("\nExample sender commands:\n")
		fmt.Printf("  Auto-discover : lan-transfer.exe --mode send --path \"D:\\Source\"\n")
		fmt.Printf("  Manual target : lan-transfer.exe --mode send --to %s:%d --path \"D:\\Source\"\n", ips[0].IP, port)
	}

	fmt.Println("\nListening for incoming connections... (Press Ctrl+C to stop)")

	_, err = receiver.Serve(ctx, receiver.Config{
		Port:             port,
		OutDir:           absOut,
		NoVerify:         noVerify,
		BufferSize:       bufSize,
		Once:             once,
		DiscoverPort:     discoverPort,
		DisableDiscovery: noDiscover,
	})
	return err
}

func startSender(ctx context.Context, toAddr, srcPath string, noVerify bool, bufSize int) error {
	printBanner()
	fmt.Printf("Mode      : SEND\n")
	fmt.Printf("Target    : %s\n", toAddr)
	fmt.Printf("Source    : %s\n", srcPath)
	fmt.Printf("Buffer    : %d MB\n", bufSize/(1024*1024))
	if noVerify {
		fmt.Printf("Integrity : OFF (--no-verify)\n\n")
	} else {
		fmt.Printf("Integrity : ON (SHA-256 Streaming)\n\n")
	}

	res, err := sender.Send(ctx, sender.Config{
		Addr:       toAddr,
		SourcePath: srcPath,
		NoVerify:   noVerify,
		BufferSize: bufSize,
	})
	if err != nil {
		return err
	}

	fmt.Printf("\nTransfer complete!\n")
	fmt.Printf("  Files   : %d sent, %d resumed, %d skipped (total %d)\n",
		res.FilesSent, res.FilesResumed, res.FilesSkipped, res.TotalFiles)
	fmt.Printf("  Data    : %s transferred over LAN (dataset %s)\n",
		ui.FormatBytes(res.BytesSent), ui.FormatBytes(res.TotalBytes))
	fmt.Printf("  Time    : %s (avg %.1f MB/s)\n", ui.FormatDuration(res.Elapsed), res.AvgMBps)
	if res.Verified {
		fmt.Printf("  SHA-256 : Verified OK\n")
	} else {
		fmt.Printf("  SHA-256 : Skipped (--no-verify)\n")
	}
	return nil
}

func printBanner() {
	fmt.Println("============================================================")
	fmt.Printf("  lan-transfer v%s - High-Speed Local LAN File Transfer\n", appVersion)
	fmt.Println("============================================================")
}

func prompt(r *bufio.Reader, label, defaultVal string) string {
	if defaultVal != "" {
		fmt.Printf("%s [%s]: ", label, defaultVal)
	} else {
		fmt.Printf("%s: ", label)
	}
	line, _ := r.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		return defaultVal
	}
	return line
}

// cleanUserPath strips accidental quotes or trailing whitespace when users paste or drag-and-drop paths.
func cleanUserPath(p string) string {
	p = strings.TrimSpace(p)
	if len(p) >= 2 && ((p[0] == '"' && p[len(p)-1] == '"') || (p[0] == '\'' && p[len(p)-1] == '\'')) {
		p = p[1 : len(p)-1]
	}
	return strings.TrimSpace(p)
}

// normalizeAddr appends the default port if the user only entered an IP/hostname.
func normalizeAddr(addr string, defaultPort int) string {
	addr = strings.TrimSpace(addr)
	if strings.Contains(addr, ":") {
		return addr
	}
	return fmt.Sprintf("%s:%d", addr, defaultPort)
}
