//go:build with_gvisor

package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	C "github.com/metacubex/mihomo/constant"
	ovpn "github.com/metacubex/mihomo/transport/openvpn"
	wireguard "github.com/metacubex/sing-wireguard"
	M "github.com/metacubex/sing/common/metadata"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "ovpncli: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var configPath string
	var target string
	var timeout time.Duration
	var handshakeOnly bool
	var debug bool
	var mtu uint
	flag.StringVar(&configPath, "config", os.Getenv("OVPN_CONFIG"), "OpenVPN .ovpn profile path")
	flag.StringVar(&target, "target", "", "TCP target (host:port) to test through OpenVPN")
	flag.DurationVar(&timeout, "timeout", 30*time.Second, "overall timeout")
	flag.BoolVar(&handshakeOnly, "handshake-only", false, "only run OpenVPN handshake and print PUSH data")
	flag.BoolVar(&debug, "debug", false, "print packet loop debug information")
	flag.UintVar(&mtu, "mtu", 1500, "gVisor stack MTU")
	flag.Parse()

	if configPath == "" {
		return errors.New("missing -config or OVPN_CONFIG")
	}
	if !handshakeOnly && target == "" {
		return errors.New("specify -target host:port or use -handshake-only")
	}
	cfg, err := parseProfile(configPath)
	if err != nil {
		return err
	}
	if err := cfg.Prepare(); err != nil {
		return err
	}
	fmt.Printf("config: remote=%s proto=%s cipher=%s auth=%s dev=%s\n", cfg.RemoteAddress(), cfg.Proto, cfg.Cipher, cfg.Auth, cfg.Dev)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, cfg.Proto, cfg.RemoteAddress())
	if err != nil {
		return fmt.Errorf("dial OpenVPN server: %w", err)
	}
	packetIO := ovpn.NewDatagramPacketIO(conn)
	if cfg.Proto == ovpn.ProtoTCP {
		packetIO = ovpn.NewTCPPacketIO(conn)
	}
	client, err := ovpn.NewClient(cfg, packetIO)
	if err != nil {
		_ = packetIO.Close()
		return err
	}
	defer client.Close()

	push, err := client.Handshake(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("push: prefixes=%v routes=%v peer-id=%d ping=%s ping-restart=%s dns=%v redirect=%t block-ipv6=%t\n", push.Prefixes, push.Routes, push.PeerID, push.Ping, push.PingRestart, push.DNS, push.Redirect, push.BlockIPv6)
	if handshakeOnly {
		return nil
	}

	device, err := wireguard.NewStackDevice(push.Prefixes, uint32(mtu))
	if err != nil {
		return fmt.Errorf("create stack device: %w", err)
	}
	defer device.Close()
	if err := device.Start(); err != nil {
		return err
	}

	loopCtx, stopLoops := context.WithCancel(ctx)
	defer stopLoops()
	startPacketLoops(loopCtx, client, device, debug)

	addr, err := resolveTarget(ctx, target)
	if err != nil {
		return err
	}
	fmt.Printf("tcp: dialing %s via OpenVPN\n", addr)
	tcpConn, err := device.DialContext(ctx, C.TCP.String(), M.SocksaddrFrom(addr.Addr(), addr.Port()))
	if err != nil {
		return fmt.Errorf("dial target via stack: %w", err)
	}
	defer tcpConn.Close()
	_ = tcpConn.SetDeadline(time.Now().Add(timeout))

	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	request := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
	if _, err := io.WriteString(tcpConn, request); err != nil {
		return fmt.Errorf("write HTTP probe: %w", err)
	}
	reader := bufio.NewReader(tcpConn)
	line, err := reader.ReadString('\n')
	if err != nil {
		return fmt.Errorf("read HTTP probe: %w", err)
	}
	fmt.Printf("http: %s", line)
	return nil
}

func startPacketLoops(ctx context.Context, client *ovpn.Client, device wireguard.Device, debug bool) {
	go func() {
		buf := make([]byte, 64*1024)
		bufs := [][]byte{buf}
		sizes := []int{0}
		for ctx.Err() == nil {
			_, err := device.Read(bufs, sizes, 0)
			if err != nil {
				if debug {
					fmt.Fprintf(os.Stderr, "ovpncli debug: stack read error: %v\n", err)
				}
				return
			}
			if debug {
				fmt.Fprintf(os.Stderr, "ovpncli debug: stack -> openvpn ip len=%d\n", sizes[0])
			}
			if err := client.WriteIPPacket(ctx, buf[:sizes[0]]); err != nil {
				if debug {
					fmt.Fprintf(os.Stderr, "ovpncli debug: openvpn write error: %v\n", err)
				}
				return
			}
		}
	}()
	go func() {
		for ctx.Err() == nil {
			packet, err := client.ReadIPPacket(ctx)
			if err != nil {
				if debug {
					fmt.Fprintf(os.Stderr, "ovpncli debug: openvpn read error: %v\n", err)
				}
				return
			}
			if debug {
				fmt.Fprintf(os.Stderr, "ovpncli debug: openvpn -> stack ip len=%d\n", len(packet))
			}
			_, _ = device.Write([][]byte{packet}, 0)
		}
	}()
}

func resolveTarget(ctx context.Context, target string) (netip.AddrPort, error) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("target must be host:port: %w", err)
	}
	port64, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("invalid target port %q: %w", portText, err)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(addr, uint16(port64)), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("resolve target %q: %w", host, err)
	}
	if len(ips) == 0 {
		return netip.AddrPort{}, fmt.Errorf("resolve target %q: no A records", host)
	}
	return netip.AddrPortFrom(ips[0], uint16(port64)), nil
}

func parseProfile(path string) (*ovpn.ClientConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &ovpn.ClientConfig{RemotePort: 1194}
	var current string
	var block strings.Builder
	flushBlock := func() {
		value := []byte(strings.TrimSpace(block.String()))
		switch current {
		case "ca":
			cfg.CA = value
		case "cert":
			cfg.Cert = value
		case "key":
			cfg.Key = value
		case "tls-crypt":
			cfg.TLSCrypt = value
		}
		current = ""
		block.Reset()
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if current != "" {
			if strings.EqualFold(line, "</"+current+">") {
				flushBlock()
				continue
			}
			block.WriteString(raw)
			block.WriteByte('\n')
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		lower := strings.ToLower(line)
		switch {
		case lower == "<ca>" || lower == "<cert>" || lower == "<key>" || lower == "<tls-crypt>":
			current = strings.TrimSuffix(strings.TrimPrefix(lower, "<"), ">")
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "remote":
			if len(fields) >= 2 {
				cfg.RemoteHost = fields[1]
			}
			if len(fields) >= 3 {
				if port, err := strconv.ParseUint(fields[2], 10, 16); err == nil {
					cfg.RemotePort = uint16(port)
				}
			}
			if len(fields) >= 4 {
				cfg.Proto = fields[3]
			}
		case "proto":
			if len(fields) >= 2 {
				cfg.Proto = fields[1]
			}
		case "dev":
			if len(fields) >= 2 {
				cfg.Dev = fields[1]
			}
		case "cipher":
			if len(fields) >= 2 {
				cfg.Cipher = fields[1]
			}
		case "auth":
			if len(fields) >= 2 {
				cfg.Auth = fields[1]
			}
		case "data-ciphers":
			if cfg.Cipher == "" && len(fields) >= 2 {
				cfg.Cipher = strings.Split(fields[1], ":")[0]
			}
		case "comp-lzo":
			if len(fields) >= 2 {
				cfg.CompLZO = fields[1]
			} else {
				cfg.CompLZO = ovpn.CompLzoYes
			}
		case "auth-user-pass":
			if len(fields) >= 2 {
				user, pass, err := readAuthUserPass(fields[1])
				if err != nil {
					return nil, err
				}
				cfg.Username = user
				cfg.Password = pass
			}
		}
	}
	if current != "" {
		return nil, fmt.Errorf("unterminated inline <%s> block", current)
	}
	return cfg, nil
}

func readAuthUserPass(path string) (string, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	if len(lines) < 2 {
		return "", "", errors.New("auth-user-pass file must contain username and password")
	}
	return strings.TrimSpace(lines[0]), strings.TrimSpace(lines[1]), nil
}
