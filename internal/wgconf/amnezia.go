package wgconf

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// AmneziaWG files (https://docs.amnezia.org/documentation/amnezia-wg/) are
// wg-quick files with extra keys. Three kinds:
//
//   - Jc/Jmin/Jmax and I1-I5: filler packets the client sends before a
//     handshake. A normal WireGuard server ignores them, so they are kept
//     (Config.Amnezia) and used when the tunnel's disguise is switched on.
//   - S1-S4, H1-H4, HeaderProtectionKey, RandomTrailers: these change the
//     WireGuard packets themselves. Both ends must speak AmneziaWG; such a
//     file is refused (NeedsAmneziaError) unless the values mean "off".
//   - timings, padding inside the encryption and the like: only the client's
//     own business. Not applied, listed in Config.Ignored.

// Amnezia holds the filler settings of an AmneziaWG file.
type Amnezia struct {
	Jc, Jmin, Jmax int     // Jc packets of Jmin to Jmax random bytes
	I              []Decoy // I1 to I5 in this order, empty ones left out
}

// NeedsAmneziaError: the file only works with an AmneziaWG server.
type NeedsAmneziaError struct{ Keys []string }

func (e *NeedsAmneziaError) Error() string {
	return "This file needs an AmneziaWG server (" + strings.Join(e.Keys, ", ") + "). The Shunt cannot do that yet."
}

// maxJc is AmneziaWG's own limit; maxUDP the largest UDP payload over IPv4.
const (
	maxJc  = 128
	maxUDP = 65507
)

// amneziaState collects the keys while a file is read.
type amneziaState struct {
	a     Amnezia
	i     [5]Decoy
	seen  bool     // any filler key
	needs []string // keys that need an AmneziaWG server, as written in its docs
}

// set handles one [Interface] key (lower case); ok is false if it is not an
// AmneziaWG key. Errors never quote a value: it may be a key.
func (s *amneziaState) set(k, v string) (ok, ignored bool, err error) {
	need := func(name string, on bool) {
		if on && !slices.Contains(s.needs, name) {
			s.needs = append(s.needs, name)
		}
	}
	switch k {
	case "jc", "jmin", "jmax":
		n, err := amneziaNumber(v)
		if err != nil {
			return true, false, err
		}
		s.seen = true
		switch k {
		case "jc":
			if n > maxJc {
				return true, false, fmt.Errorf("at most %d", maxJc)
			}
			s.a.Jc = n
		case "jmin":
			s.a.Jmin = n
		case "jmax":
			s.a.Jmax = n
		}
	case "i1", "i2", "i3", "i4", "i5":
		d, err := ParseDecoy(v)
		if err != nil {
			return true, false, err
		}
		s.i[k[1]-'1'] = d
		s.seen = s.seen || len(d) > 0
	case "s1", "s2", "s3", "s4":
		n, err := amneziaNumber(v)
		if err != nil {
			return true, false, err
		}
		need(strings.ToUpper(k), n != 0)
	case "h1", "h2", "h3", "h4":
		// "1" or "1-1" for H1 is plain WireGuard, 0 or "off" the default
		lo, hi, err := amneziaRange(v)
		if err != nil {
			return true, false, err
		}
		own := uint64(k[1] - '0')
		need(strings.ToUpper(k), (lo != 0 || hi != 0) && (lo != own || hi != own))
	case "headerprotectionkey":
		if !amneziaOff(v) {
			key, err := parseKey(v)
			if err != nil {
				return true, false, err
			}
			need("HeaderProtectionKey", !key.IsZero())
		}
	case "randomtrailers":
		switch strings.ToLower(v) {
		case "", "off", "false", "0", "no":
		default:
			need("RandomTrailers", true)
		}
	case "contentpaddingaddition", "rekeyaftertime", "rekeytimeout", "rejectaftertime",
		"keepalivetimeout", "maxhandshakeattempts", "disablecookies",
		"j1", "j2", "j3", "itime": // the last four: AmneziaWG 1.5 only, client side
		return true, true, nil
	default:
		return false, false, nil
	}
	return true, false, nil
}

func (s *amneziaState) finish(c *Config) error {
	if len(s.needs) > 0 {
		return &NeedsAmneziaError{Keys: s.needs}
	}
	if !s.seen {
		return nil
	}
	if s.a.Jmin > s.a.Jmax {
		return fmt.Errorf("Jmin (%d) is greater than Jmax (%d)", s.a.Jmin, s.a.Jmax)
	}
	a := s.a
	for _, d := range s.i {
		if len(d) > 0 {
			a.I = append(a.I, d)
		}
	}
	c.Amnezia = &a
	return nil
}

func amneziaOff(v string) bool {
	switch strings.ToLower(v) {
	case "", "0", "off", "(off)":
		return true
	}
	return false
}

func amneziaNumber(v string) (int, error) {
	if amneziaOff(v) {
		return 0, nil
	}
	n, err := strconv.ParseUint(v, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("not a number from 0 to 65535")
	}
	return int(n), nil
}

// amneziaRange reads "a" or "a-b" (AmneziaWG 2 and later pick a random value).
func amneziaRange(v string) (lo, hi uint64, err error) {
	if amneziaOff(v) {
		return 0, 0, nil
	}
	a, b, isRange := strings.Cut(v, "-")
	lo, err = strconv.ParseUint(strings.TrimSpace(a), 10, 32)
	hi = lo
	if err == nil && isRange {
		hi, err = strconv.ParseUint(strings.TrimSpace(b), 10, 32)
	}
	if err != nil || lo > hi {
		return 0, 0, fmt.Errorf("not a number or a range like 22-30")
	}
	return lo, hi, nil
}

// Decoy is one packet of AmneziaWG's I1-I5: a row of tags, filled in anew
// for each packet.
type Decoy []decoyPart

type decoyPart struct {
	kind byte // b(ytes) r(andom) d(igits) c(hars) t(ime) z(eros)
	data []byte
	n    int
}

// Len is the size of the packet.
func (d Decoy) Len() int {
	n := 0
	for _, p := range d {
		n += p.n
	}
	return n
}

const (
	decoyDigits = "0123456789"
	decoyChars  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

// Bytes makes the packet.
func (d Decoy) Bytes() []byte {
	out := make([]byte, 0, d.Len())
	for _, p := range d {
		switch p.kind {
		case 'b':
			out = append(out, p.data...)
			continue
		case 't':
			out = binary.BigEndian.AppendUint32(out, uint32(time.Now().Unix()))
			continue
		}
		b := make([]byte, p.n)
		if p.kind != 'z' {
			rand.Read(b)
		}
		set := map[byte]string{'d': decoyDigits, 'c': decoyChars}[p.kind]
		for i := range b {
			if set != "" {
				b[i] = set[int(b[i])%len(set)]
			}
		}
		out = append(out, b...)
	}
	return out
}

// ParseDecoy reads an I1-I5 value: <b 0xHEX> fixed bytes, <r N> random bytes,
// <rd N> random digits, <rc N> random letters, <t> the time (4 bytes).
// <d>, <ds> and <dz N> stand for the data and its size; a decoy has none.
func ParseDecoy(s string) (Decoy, error) {
	var d Decoy
	for s = strings.TrimSpace(s); s != ""; s = strings.TrimSpace(s) {
		end := strings.IndexByte(s, '>')
		if s[0] != '<' || end < 0 {
			return nil, fmt.Errorf("expected tags like <b 0x0001> or <r 16>")
		}
		f := strings.Fields(s[1:end])
		s = s[end+1:]
		if len(f) == 0 || len(f) > 2 {
			return nil, fmt.Errorf("expected tags like <b 0x0001> or <r 16>")
		}
		arg := ""
		if len(f) == 2 {
			arg = f[1]
		}
		p := decoyPart{}
		switch f[0] {
		case "b":
			b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(arg, "0x"), "0X"))
			if err != nil || len(b) == 0 {
				return nil, fmt.Errorf("tag <b>: expected hex bytes, two digits each")
			}
			p = decoyPart{kind: 'b', data: b, n: len(b)}
		case "t":
			p = decoyPart{kind: 't', n: 4}
		case "r", "rd", "rc", "dz":
			n, err := strconv.ParseUint(arg, 10, 16)
			if err != nil {
				return nil, fmt.Errorf("tag <%s>: expected a length", f[0])
			}
			p = decoyPart{kind: map[string]byte{"r": 'r', "rd": 'd', "rc": 'c', "dz": 'z'}[f[0]], n: int(n)}
		case "d", "ds":
			continue
		default:
			return nil, fmt.Errorf("unknown tag (known: b, r, rd, rc, t)")
		}
		if p.n > 0 {
			d = append(d, p)
		}
		if d.Len() > maxUDP {
			return nil, fmt.Errorf("larger than a packet can be")
		}
	}
	return d, nil
}
