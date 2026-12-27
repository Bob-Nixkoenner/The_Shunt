package tunnel

import (
	"io"
	"log/slog"
	"testing"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/Bob-Nixkoenner/the_shunt/internal/wgconf"
)

// markBind notes the mark each packet leaves with.
type markBind struct {
	conn.Bind
	mark  uint32
	marks []uint32
}

func (b *markBind) SetMark(m uint32) error { b.mark = m; return nil }
func (b *markBind) Send(bufs [][]byte, _ conn.Endpoint) error {
	for range bufs {
		b.marks = append(b.marks, b.mark)
	}
	return nil
}

// The firewall mark decides which route a tunnel's own packets take (kill
// switch, second hop): the filler needs the one of the handshake.
func TestDisguiseKeepsMark(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ini := make([]byte, 148)
	ini[0] = 1
	for _, on := range []bool{false, true} {
		in := &markBind{}
		b := Spec{Name: "t", Conf: &wgconf.Config{}, Disguise: on}.bind(in, 1420, log)
		b.SetMark(0x5301)
		b.Send([][]byte{ini}, nil)
		if want := map[bool]int{false: 1, true: 8}[on]; len(in.marks) != want {
			t.Errorf("disguise %v: %d packets", on, len(in.marks))
		}
		for i, m := range in.marks {
			if m != 0x5301 {
				t.Errorf("disguise %v: packet %d leaves with mark %#x", on, i, m)
			}
		}
	}
}

func TestDisguiseNeedsUserspace(t *testing.T) {
	for _, c := range []struct {
		s    Spec
		want bool
	}{{Spec{Driver: "auto"}, false}, {Spec{Driver: "kernel"}, false}, {Spec{Driver: "userspace"}, true}, {Spec{Driver: "auto", Disguise: true}, true}} {
		if c.s.userspaceOnly() != c.want {
			t.Errorf("%+v", c.s)
		}
	}
}
