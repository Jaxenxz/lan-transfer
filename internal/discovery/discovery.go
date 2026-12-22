package discovery

import (
	"context"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultDiscoveryPort is the UDP port used for automatic LAN receiver discovery.
	DefaultDiscoveryPort = 9001

	probeMagic = "LANT_DISCOVER_V1"
	replyMagic = "LANT_HERE_V1"
)

// Peer represents a discovered lan-transfer receiver on the local network.
type Peer struct {
	IP            string
	Port          int
	Hostname      string
	InterfaceName string
	IsVirtual     bool
	IsLinkLocal   bool
}

// Addr returns the "ip:port" string ready for TCP dialing.
func (p Peer) Addr() string {
	return fmt.Sprintf("%s:%d", p.IP, p.Port)
}

// StartResponder listens on UDP discoveryPort and responds to LAN discovery probes
// with the receiver's actual TCP port and machine hostname.
// It stops automatically when ctx is cancelled.
func StartResponder(ctx context.Context, discoveryPort int, tcpPort int) (int, error) {
	if discoveryPort < 0 {
		discoveryPort = DefaultDiscoveryPort
	}
	addr := &net.UDPAddr{IP: net.IPv4zero, Port: discoveryPort}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return 0, fmt.Errorf("listen UDP discovery on :%d: %w", discoveryPort, err)
	}

	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = "Receiver"
	}
	// Sanitize delimiter character just in case.
	hostname = strings.ReplaceAll(hostname, "|", "_")
	replyPayload := []byte(fmt.Sprintf("%s|%d|%s", replyMagic, tcpPort, hostname))

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	go func() {
		buf := make([]byte, 256)
		for {
			n, remoteAddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			msg := strings.TrimSpace(string(buf[:n]))
			if msg == probeMagic {
				_, _ = conn.WriteToUDP(replyPayload, remoteAddr)
			}
		}
	}()

	actualPort := conn.LocalAddr().(*net.UDPAddr).Port
	return actualPort, nil
}

// Discover broadcasts UDP probes across all active IPv4 LAN interfaces (plus loopback fallback)
// and collects responding lan-transfer receivers within timeout.
func Discover(ctx context.Context, discoveryPort int, timeout time.Duration) ([]Peer, error) {
	if discoveryPort <= 0 {
		discoveryPort = DefaultDiscoveryPort
	}
	if timeout <= 0 {
		timeout = 1800 * time.Millisecond
	}

	type targetIface struct {
		name        string
		localIP     net.IP
		broadcastIP net.IP
		isVirtual   bool
		isLinkLocal bool
	}

	var targets []targetIface
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		lowerName := strings.ToLower(iface.Name)
		isVirt := isLikelyVirtual(lowerName)

		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() {
				continue
			}
			bcast := subnetBroadcast(ip4, ipNet.Mask)
			targets = append(targets, targetIface{
				name:        iface.Name,
				localIP:     ip4,
				broadcastIP: bcast,
				isVirtual:   isVirt,
				isLinkLocal: ip4.IsLinkLocalUnicast(),
			})
		}
	}

	var (
		mu      sync.Mutex
		seen    = make(map[string]Peer)
		wg      sync.WaitGroup
		probe   = []byte(probeMagic)
		deadline = time.Now().Add(timeout)
	)

	addPeer := func(p Peer) {
		key := p.Addr()
		mu.Lock()
		if existing, ok := seen[key]; !ok || (existing.InterfaceName == "" && p.InterfaceName != "") {
			seen[key] = p
		}
		mu.Unlock()
	}

	// Probe each active IPv4 interface directly so multi-NIC Windows PCs
	// (e.g. Wi-Fi + direct Ethernet cable) reliably reach peers on every LAN segment.
	for _, t := range targets {
		t := t
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: t.localIP, Port: 0})
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetReadDeadline(deadline)

			// Send probes to both directed subnet broadcast and limited broadcast 255.255.255.255.
			sendProbes := func() {
				if t.broadcastIP != nil {
					_, _ = conn.WriteToUDP(probe, &net.UDPAddr{IP: t.broadcastIP, Port: discoveryPort})
				}
				_, _ = conn.WriteToUDP(probe, &net.UDPAddr{IP: net.IPv4bcast, Port: discoveryPort})
			}

			probeDone := make(chan struct{})
			defer close(probeDone)

			go func() {
				sendProbes()
				ticker := time.NewTicker(400 * time.Millisecond)
				defer ticker.Stop()
				for {
					select {
					case <-probeDone:
						return
					case <-ctx.Done():
						_ = conn.Close()
						return
					case <-ticker.C:
						if time.Now().After(deadline) {
							return
						}
						sendProbes()
					}
				}
			}()

			buf := make([]byte, 512)
			for {
				n, remote, err := conn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				if peer, ok := parseReply(buf[:n], remote.IP.String()); ok {
					peer.InterfaceName = t.name
					peer.IsVirtual = t.isVirtual
					peer.IsLinkLocal = t.isLinkLocal
					addPeer(peer)
				}
			}
		}()
	}

	// Also probe 127.0.0.1 so localhost testing and single-PC verification work out of the box.
	wg.Add(1)
	go func() {
		defer wg.Done()
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(deadline)

		_, _ = conn.WriteToUDP(probe, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: discoveryPort})
		buf := make([]byte, 512)
		for {
			n, remote, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if peer, ok := parseReply(buf[:n], remote.IP.String()); ok {
				peer.InterfaceName = "Loopback"
				addPeer(peer)
			}
		}
	}()

	wg.Wait()

	peers := make([]Peer, 0, len(seen))
	hasNonLoopback := false
	for _, p := range seen {
		if p.IP != "127.0.0.1" {
			hasNonLoopback = true
		}
		peers = append(peers, p)
	}

	// If real LAN peers were found, hide loopback duplicate unless no LAN peers exist.
	if hasNonLoopback {
		filtered := peers[:0]
		for _, p := range peers {
			if p.IP != "127.0.0.1" {
				filtered = append(filtered, p)
			}
		}
		peers = filtered
	}

	sort.SliceStable(peers, func(i, j int) bool {
		si, sj := peerScore(peers[i]), peerScore(peers[j])
		if si != sj {
			return si < sj
		}
		return peers[i].Addr() < peers[j].Addr()
	})

	return DeduplicateByHost(peers), nil
}

// DeduplicateByHost collapses multiple network-interface replies from the same
// receiver (Hostname + TCP Port), keeping the highest-priority interface (e.g. Ethernet over Wi-Fi/Virtual).
func DeduplicateByHost(peers []Peer) []Peer {
	seenHost := make(map[string]struct{}, len(peers))
	out := make([]Peer, 0, len(peers))
	for _, p := range peers {
		key := strings.ToLower(p.Hostname) + "|" + strconv.Itoa(p.Port)
		if _, exists := seenHost[key]; exists {
			continue
		}
		seenHost[key] = struct{}{}
		out = append(out, p)
	}
	return out
}

func parseReply(data []byte, remoteIP string) (Peer, bool) {
	parts := strings.SplitN(strings.TrimSpace(string(data)), "|", 3)
	if len(parts) < 3 || parts[0] != replyMagic {
		return Peer{}, false
	}
	port, err := strconv.Atoi(parts[1])
	if err != nil || port < 1 || port > 65535 {
		return Peer{}, false
	}
	return Peer{
		IP:       remoteIP,
		Port:     port,
		Hostname: parts[2],
	}, true
}

func subnetBroadcast(ip net.IP, mask net.IPMask) net.IP {
	ip4 := ip.To4()
	if ip4 == nil || len(mask) != 4 {
		return nil
	}
	bcast := make(net.IP, 4)
	for i := 0; i < 4; i++ {
		bcast[i] = ip4[i] | ^mask[i]
	}
	return bcast
}

func isLikelyVirtual(lowerName string) bool {
	hints := []string{
		"vethernet", "virtual", "vmware", "virtualbox", "vbox",
		"docker", "wsl", "hyper-v", "tailscale", "zerotier",
		"wireguard", "tap-", "tun", "nordlynx", "hamachi",
	}
	for _, h := range hints {
		if strings.Contains(lowerName, h) {
			return true
		}
	}
	return false
}

func peerScore(p Peer) int {
	score := 50
	lower := strings.ToLower(p.InterfaceName)
	if p.IsVirtual {
		score += 40
	}
	if p.IsLinkLocal {
		score += 20
	}
	if strings.Contains(lower, "ethernet") || strings.Contains(lower, "lan") || strings.HasPrefix(lower, "eth") {
		score -= 30
	} else if strings.Contains(lower, "wi-fi") || strings.Contains(lower, "wifi") || strings.Contains(lower, "wlan") {
		score -= 10
	}
	return score
}
