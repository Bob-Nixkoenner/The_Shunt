package wgconf

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// awgFile is sample with extra [Interface] and [Peer] lines.
func awgFile(iface, peer string) string {
	return strings.Replace(sample, "[Peer]\n", iface+"\n[Peer]\n"+peer+"\n", 1)
}

func TestAmneziaCompatible(t *testing.T) {
	c, err := Parse(strings.NewReader(awgFile(`
Jc = 6
Jmin = 10
Jmax = 50
S1 = 0
S2 = 0
S3 = 0
S4 = off
H1 = 1
H2 = 2-2
H3 = 3
H4 = 4
I1 = <b 0x000100002112a442><r 12>
I2 =
I3 = <rd 3><rc 4><t><dz 2><d>
RandomTrailers = off
HeaderProtectionKey =
RekeyTimeout = 4-6
ContentPaddingAddition = 10-60
DisableCookies = on
J1 = <r 5>
Itime = 60`, "AdvancedSecurity = on")))
	if err != nil {
		t.Fatal(err)
	}
	a := c.Amnezia
	if a == nil || a.Jc != 6 || a.Jmin != 10 || a.Jmax != 50 || len(a.I) != 2 {
		t.Fatalf("amnezia: %+v", a)
	}
	if b := a.I[0].Bytes(); len(b) != 20 || a.I[0].Len() != 20 || !bytes.HasPrefix(b, []byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42}) {
		t.Errorf("I1 = %x", b)
	}
	b := a.I[1].Bytes()
	if len(b) != 13 || strings.Trim(string(b[:3]), decoyDigits) != "" || strings.Trim(string(b[3:7]), decoyChars) != "" || b[11] != 0 || b[12] != 0 {
		t.Errorf("I3 = %x", b)
	}
	if bytes.Equal(a.I[0].Bytes(), a.I[0].Bytes()) {
		t.Error("random bytes repeat")
	}
	for _, k := range []string{"rekeytimeout", "contentpaddingaddition", "disablecookies", "j1", "itime"} {
		if !strings.Contains(strings.Join(c.Ignored, " "), k) {
			t.Errorf("%s not listed as ignored: %v", k, c.Ignored)
		}
	}
	if c, _ := Parse(strings.NewReader(sample)); c.Amnezia != nil {
		t.Error("plain file has Amnezia settings")
	}
	// all off: a normal file, nothing to keep
	if c, err := Parse(strings.NewReader(awgFile("S1 = 0\nH1 = 1\nH2 = 0", ""))); err != nil || c.Amnezia != nil {
		t.Errorf("%+v %v", c, err)
	}
}

func TestAmneziaKeepaliveRange(t *testing.T) {
	c, err := Parse(strings.NewReader(strings.Replace(sample, "PersistentKeepalive = 25", "PersistentKeepalive = 22-30", 1)))
	if err != nil || c.Peers[0].PersistentKeepalive != 22 {
		t.Fatalf("%v %+v", err, c)
	}
}

func TestAmneziaNeedsServer(t *testing.T) {
	const key = "CMb/441By9P/9iN1L3SbzMYhMPbiNbkHhWB5geBO1Vk="
	for in, want := range map[string]string{
		"S1 = 15":                      "S1",
		"S4 = 3":                       "S4",
		"H1 = 1234567":                 "H1",
		"H2 = 1":                       "H2",
		"H1 = 1-5":                     "H1",
		"S1 = 20\nS2 = 0\nH4 = 99-100": "S1, H4",
		"HeaderProtectionKey = " + key: "HeaderProtectionKey",
		"RandomTrailers = on":          "RandomTrailers",
	} {
		_, err := Parse(strings.NewReader(awgFile("Jc = 4\nJmin = 40\nJmax = 70\n"+in, "")))
		var ne *NeedsAmneziaError
		if !errors.As(err, &ne) || err.Error() != "This file needs an AmneziaWG server ("+want+"). The Shunt cannot do that yet." {
			t.Errorf("%q: %v", in, err)
		}
		if err != nil && strings.Contains(err.Error(), key) {
			t.Errorf("key in the error: %v", err)
		}
	}
}

func TestAmneziaBadValues(t *testing.T) {
	for _, in := range []string{
		"Jc = -1", "Jc = 129", "Jc = many", "Jmax = 65536", "Jc = 3\nJmin = 80\nJmax = 40",
		"S1 = x", "H1 = 5-2", "H1 = 4294967296", "HeaderProtectionKey = secret",
		"I1 = hello", "I1 = <b 0x123>", "I1 = <b>", "I1 = <r>", "I1 = <r -1>", "I1 = <r 5", "I1 = <foo 5>", "I1 = <r 60000><r 60000>", "I6 = <r 5>",
	} {
		_, err := Parse(strings.NewReader(awgFile(in, "")))
		if err == nil {
			t.Errorf("%q accepted", in)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("value in the error: %v", err)
		}
	}
}

func FuzzParseDecoy(f *testing.F) {
	f.Add("<b 0x000100002112a442><r 12>")
	f.Add("<rd 3> <rc 4><t><dz 2><d><ds>")
	f.Fuzz(func(t *testing.T, s string) {
		if d, err := ParseDecoy(s); err == nil && len(d.Bytes()) != d.Len() {
			t.Fatalf("%q: Len %d, Bytes %d", s, d.Len(), len(d.Bytes()))
		}
	})
}
