package netutil

import (
	"net"
	"sort"
	"strings"
	"time"
)

// LocalIP represents an active non-loopback IPv4 interface on the machine.
type LocalIP struct {
	InterfaceName string
	IP            string
	IsLinkLocal   bool
	IsVirtual     bool
}

// GetLocalIPv4s returns active non-loopback IPv4 addresses sorted so that
// physical Ethernet/LAN adapters appear first, followed by Wi-Fi and others.
func GetLocalIPv4s() ([]LocalIP, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	var results []LocalIP
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		lowerName := strings.ToLower(iface.Name)
		isVirtual := isLikelyVirtualInterface(lowerName)

		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() {
				continue
			}
			ipv4 := ip.To4()
			if ipv4 == nil {
				continue
			}
			results = append(results, LocalIP{
				InterfaceName: iface.Name,
				IP:            ipv4.String(),
				IsLinkLocal:   ipv4.IsLinkLocalUnicast(),
				IsVirtual:     isVirtual,
			})
		}
	}

	sort.SliceStable(results, func(i, j int) bool {
		return ipScore(results[i]) < ipScore(results[j])
	})

	return results, nil
}

func isLikelyVirtualInterface(lowerName string) bool {
	virtualHints := []string{
		"vethernet", "virtual", "vmware", "virtualbox", "vbox",
		"docker", "wsl", "hyper-v", "tailscale", "zerotier",
		"wireguard", "tap-", "tun", "nordlynx", "hamachi",
	}
	for _, hint := range virtualHints {
		if strings.Contains(lowerName, hint) {
			return true
		}
	}
	return false
}

func ipScore(entry LocalIP) int {
	score := 50
	lower := strings.ToLower(entry.InterfaceName)

	if entry.IsVirtual {
		score += 40
	}
	if entry.IsLinkLocal {
		score += 20
	}
	// Prefer physical Ethernet / LAN adapters at the top.
	if strings.Contains(lower, "ethernet") || strings.Contains(lower, "lan") || strings.HasPrefix(lower, "eth") || strings.HasPrefix(lower, "en") {
		score -= 30
	} else if strings.Contains(lower, "wi-fi") || strings.Contains(lower, "wifi") || strings.Contains(lower, "wlan") {
		score -= 10
	}
	return score
}

// TuneTCPConn configures large socket buffers, disables Nagle's algorithm,
// and enables TCP keepalive for maximum throughput and reliability over LAN.
func TuneTCPConn(conn net.Conn, bufSize int) {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	if bufSize > 0 {
		_ = tcpConn.SetReadBuffer(bufSize)
		_ = tcpConn.SetWriteBuffer(bufSize)
	}
	_ = tcpConn.SetNoDelay(true)
	_ = tcpConn.SetKeepAlive(true)
	_ = tcpConn.SetKeepAlivePeriod(30 * time.Second)
}
