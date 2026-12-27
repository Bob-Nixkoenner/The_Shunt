package splitstack

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/netstack"
	"golang.org/x/sys/unix"
)

// With OVPN_FAKE_PEER=<port> this test binary plays openvpn and the network
// behind it: it "connects" with one address, then with another one, and each
// time a peer in the tunnel sends "hallo" to that TCP port and prints what
// comes back. Then it ends (openvpn's crash).
func init() {
	if port := os.Getenv("OVPN_FAKE_PEER"); port != "" {
		if err := fakeOVPNPeer(port); err != nil {
			fmt.Println("fake openvpn:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
}

func fakeOVPNPeer(port string) error {
	i := slices.Index(os.Args, "--management")
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: os.Args[i+1], Net: "unix"})
	if err != nil {
		return err
	}
	buf, oob := make([]byte, 4096), make([]byte, unix.CmsgSpace(4))
	// ask sends a line and waits for the answer to it; fd is what came along
	ask := func(line, answer string) (fd int, err error) {
		fd = -1
		fmt.Fprintf(c, "%s\n", line)
		for got := ""; !strings.Contains(got, answer); {
			n, on, _, _, err := c.ReadMsgUnix(buf, oob)
			if err != nil {
				return -1, err
			}
			got += string(buf[:n])
			if strings.Contains(got, "signal SIGTERM") {
				os.Exit(0)
			}
			if ms, err := unix.ParseSocketControlMessage(oob[:on]); err == nil && len(ms) > 0 {
				if fds, err := unix.ParseUnixRights(&ms[0]); err == nil {
					fd = fds[0]
				}
			}
		}
		return fd, nil
	}
	if _, err := ask(">HOLD:Waiting for hold release:0", "hold release"); err != nil {
		return err
	}
	for _, addr := range []string{"10.9.0.1", "10.9.0.2"} {
		if _, err := ask(">NEED-OK:Need 'IFCONFIG' confirmation MSG:"+addr+" 255.255.255.0 1280 subnet", "'IFCONFIG' ok"); err != nil {
			return err
		}
		fd, err := ask(">NEED-OK:Need 'OPENTUN' confirmation MSG:tun", "'OPENTUN' ok")
		if err != nil {
			return err
		}
		dev, peer, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.9")}, nil, 1280)
		if err != nil {
			return err
		}
		go func() {
			b := make([]byte, 2048)
			for {
				n, err := unix.Read(fd, b)
				if err != nil || n == 0 {
					return
				}
				dev.Write([][]byte{b[:n]}, 0)
			}
		}()
		go func() {
			b, sizes := [][]byte{make([]byte, 2048)}, []int{0}
			for {
				if _, err := dev.Read(b, sizes, 0); err != nil {
					return
				}
				unix.Write(fd, b[0][:sizes[0]])
			}
		}()
		// connected twice: a reconnect that keeps the tun keeps the ports open
		fmt.Fprint(c, ">STATE:1,CONNECTED,SUCCESS,,\n>STATE:1,RECONNECTING,,,\n>STATE:1,CONNECTED,SUCCESS,,\n")
		answer := func() string {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			t, err := peer.DialContext(ctx, "tcp", addr+":"+port)
			if err != nil {
				return err.Error()
			}
			defer t.Close()
			t.SetDeadline(time.Now().Add(time.Second))
			io.WriteString(t, "hallo")
			b := make([]byte, 5)
			io.ReadFull(t, b)
			return string(b)
		}
		got := answer()
		for end := time.Now().Add(3 * time.Second); got != "hallo" && time.Now().Before(end); got = answer() {
			time.Sleep(20 * time.Millisecond) // refused: not open yet
		}
		fmt.Printf("%s answered %q\n", addr, got)
	}
	return nil
}

// Inbound ports of an OpenVPN tunnel: openvpn's network comes after the
// start, changes with the address and is made again when openvpn restarts.
// The ports must be open in each of them.
func TestInboundOpenVPN(t *testing.T) {
	setFor(t, &ovpnRestartGap, 100*time.Millisecond)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	t.Setenv("OVPN_FAKE_PEER", fmt.Sprint(port))
	exe, _ := os.Executable()
	answers := make(chan string, 100)
	startWith(t, Options{HealthEvery: 50 * time.Millisecond, Log: func(s string) {
		if strings.Contains(s, "answered") {
			select {
			case answers <- s:
			default:
			}
		}
	}}, map[string]any{
		"tunnels":  []map[string]any{{"name": "o", "type": "openvpn", "conf": testOVPN, "inbound": []string{fmt.Sprintf("tcp/%d", port)}}},
		"default":  "tunnel:o",
		"openvpn":  exe,
		"work_dir": t.TempDir(),
	})
	for i := range 4 { // two addresses, and both again after a restart
		select {
		case s := <-answers:
			if want := fmt.Sprintf(`10.9.0.%d answered "hallo"`, i%2+1); !strings.Contains(s, want) {
				t.Errorf("%d: %s, want %s", i, s, want)
			}
		case <-time.After(15 * time.Second):
			t.Fatalf("%d: no answer", i)
		}
	}
}
