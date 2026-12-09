package blocklist

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Bob-Nixkoenner/the_shunt/internal/config"
)

const sample = `# comment
! adblock comment
||ads.example.com^
||tracker.example^$important
||only-third-party.example^$third-party
0.0.0.0 exact.example.org
127.0.0.1 localhost
plain.example.net
@@||allowed.example^
example.com/path
||UPPER.Example.COM^
0.0.0.0 hosts-comment.example # note
cosmetic.example##.ad-banner
except.example#@#.ad
proc.example#?#div:has(.ad)
` + "||" + "x" + `^
`

func TestParseAndHas(t *testing.T) {
	l, err := Parse("t", strings.NewReader(sample+strings.Repeat("a", MaxLine*2)+"\n||after-long.example^\n"))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"ads.example.com": true, "a.b.ads.example.com": true, "xads.example.com": false, "example.com": false,
		"tracker.example": true, "only-third-party.example": false,
		"exact.example.org": true, "sub.exact.example.org": false,
		"plain.example.net": true, "allowed.example": false, "localhost": false,
		"upper.example.com": true, "after-long.example": true,
		"hosts-comment.example": true,
		"cosmetic.example":      false, "except.example": false, "proc.example": false,
	} {
		if got := l.Has(name); got != want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

func TestParseRejectsNonLists(t *testing.T) {
	if _, err := Parse("t", strings.NewReader("<html><body>404</body></html>\n")); err != ErrEmpty {
		t.Fatalf("got %v", err)
	}
}

func TestFilterLevelsAndAllow(t *testing.T) {
	ads, _ := Parse("ads", strings.NewReader("||ads.example^\n"))
	mal, _ := Parse("mal", strings.NewReader("||evil.example^\n"))
	f := NewFilter(map[string][]*List{"normal": {ads}, "paranoid": {ads, mal}}, []string{"ok.ads.example"})
	cases := []struct{ level, name, want string }{
		{"normal", "x.ads.example", "ads"},
		{"normal", "evil.example", ""},
		{"paranoid", "evil.example", "mal"},
		{"low", "x.ads.example", ""},
		{"off", "x.ads.example", ""},
		{"paranoid", "ok.ads.example", ""},
		{"paranoid", "a.ok.ads.example", ""},
	}
	for _, c := range cases {
		if got := f.Check(c.level, c.name); got != c.want {
			t.Errorf("%s %s: got %q", c.level, c.name, got)
		}
	}
	if (*Filter)(nil).Check("normal", "x.ads.example") != "" {
		t.Error("nil filter blocks")
	}
}

// Lists of unused levels are never fetched; a fresh cache is not fetched
// again; a not-modified answer keeps the list.
func TestManagerLazyAndCache(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/big" {
			t.Errorf("list of an unused level downloaded")
		}
		if r.Header.Get("If-Modified-Since") != "" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		io.WriteString(w, "||"+strings.TrimPrefix(r.URL.Path, "/")+".example^\n")
	}))
	defer srv.Close()
	cfg := config.DNSFilter{Default: "normal", Normal: []string{"ads"}, Paranoid: []string{"ads", "big"}, Source: srv.URL}
	dir := t.TempDir()
	var cur atomic.Pointer[Filter]
	newM := func() *Manager {
		return &Manager{Dir: dir, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Client: srv.Client, OnChange: func(f *Filter) { cur.Store(f) }}
	}
	m := newM()
	m.Configure(cfg, []string{"normal"})
	waitLoaded(t, m)
	m.refresh(context.Background())
	if cur.Load().Check("normal", "ads.example") != "ads" {
		t.Fatal("list not active after download")
	}
	if hits.Load() != 1 {
		t.Fatalf("%d downloads", hits.Load())
	}

	// restart: served from the cache, no download
	m2 := newM()
	m2.Configure(cfg, []string{"normal"})
	waitLoaded(t, m2)
	m2.refresh(context.Background())
	if hits.Load() != 1 || cur.Load().Check("normal", "ads.example") != "ads" {
		t.Fatalf("cache not used: %d downloads", hits.Load())
	}

	// a day later: asks with If-Modified-Since, keeps the list on 304
	m2.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	m2.refresh(context.Background())
	if hits.Load() != 2 || cur.Load().Check("normal", "ads.example") != "ads" {
		t.Fatalf("not-modified handling: %d downloads", hits.Load())
	}
	if st := m2.Status(); len(st) != 1 || st[0].Entries != 1 || st[0].Error != "" {
		t.Fatalf("status %+v", st)
	}
	for i := 0; ; i++ { // counted in the background
		lv := m2.Levels()
		if len(lv) == 1 && lv["normal"] == (LevelCount{Lists: 1, Entries: 1, Unique: 1}) {
			break
		}
		if i == 200 {
			t.Fatalf("levels %+v", lv)
		}
		time.Sleep(5 * time.Millisecond)
	}

	// level no longer used: list dropped
	m2.Configure(cfg, nil)
	if cur.Load().Check("normal", "ads.example") != "" || len(m2.Status()) != 0 {
		t.Fatal("unused list still active")
	}
}

// Unique counts a name once, however many lists have it and whether with or
// without subdomains.
func TestUnique(t *testing.T) {
	a, _ := Parse("a", strings.NewReader("||one.example^\n0.0.0.0 two.example\nthree.example\n"))
	b, _ := Parse("b", strings.NewReader("one.example\n||two.example^\nfour.example\n"))
	c, _ := Parse("c", strings.NewReader("||three.example^\none.example\n"))
	var many []string
	for i := range 5000 {
		many = append(many, fmt.Sprintf("n%d.example", i))
	}
	d, _ := Parse("d", strings.NewReader(strings.Join(many, "\n")+"\none.example\n"))
	for _, tc := range []struct {
		ls   []*List
		want int
	}{
		{nil, 0}, {[]*List{a}, 3}, {[]*List{a, b}, 4}, {[]*List{a, b, c}, 4},
		{[]*List{c, nil, a}, 3}, {[]*List{a, b, c, d}, 5004}, {[]*List{d, d}, 5001},
	} {
		if got := Unique(tc.ls); got != tc.want {
			t.Errorf("%d lists: got %d, want %d", len(tc.ls), got, tc.want)
		}
	}
}

func waitLoaded(t *testing.T, m *Manager) {
	t.Helper()
	for i := 0; i < 200; i++ {
		m.mu.Lock()
		busy := false
		for _, e := range m.entries {
			busy = busy || e.loading
		}
		m.mu.Unlock()
		if !busy {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("cache load did not finish")
}

func TestAllowListOverridesBlock(t *testing.T) {
	bl, _ := Parse("bl", strings.NewReader("||ads.example.com^\ntracker.example.org\n"))
	al, err := ParseAllow("al", strings.NewReader("@@||ads.example.com^\n"))
	if err != nil {
		t.Fatal(err)
	}
	f := NewFilter(map[string][]*List{"normal": {bl}}, nil)
	if f.Check("normal", "x.ads.example.com") == "" {
		t.Fatal("not blocked without allowlist")
	}
	f.allowLists = []*List{al}
	if got := f.Check("normal", "x.ads.example.com"); got != "" {
		t.Fatalf("allowlist ignored: %q", got)
	}
	if f.Check("normal", "tracker.example.org") == "" {
		t.Fatal("unrelated name must stay blocked")
	}
	if _, err := Parse("bl", strings.NewReader("@@||ads.example.com^\n")); err == nil {
		t.Fatal("exceptions are not entries of a blocklist")
	}
}

func TestLocalList(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "mine.txt")
	if err := os.WriteFile(file, []byte("# mine\n0.0.0.0 tracker.example\n||ads.example^\nnot a domain line!\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var cur atomic.Pointer[Filter]
	m := &Manager{Dir: filepath.Join(dir, "cache"), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		OnChange: func(f *Filter) { cur.Store(f) }}
	cfg := config.DNSFilter{Default: "normal", Normal: []string{"file:" + file}}
	m.Configure(cfg, []string{"normal"})
	waitLoaded(t, m)
	f := cur.Load()
	if f == nil || f.Check("normal", "tracker.example") == "" || f.Check("normal", "ads.example") == "" {
		t.Fatal("local list not active")
	}
	// the file changes: the next refresh reads it again
	if err := os.WriteFile(file, []byte("new.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	m.refresh(context.Background())
	if cur.Load().Check("normal", "new.example") == "" || cur.Load().Check("normal", "tracker.example") != "" {
		t.Fatal("local list not re-read")
	}
}

// A local list bigger than the limit is cut at a line end and said loudly
// (status "truncated"); one at the limit is read whole.
func TestLocalListTruncatedLoudly(t *testing.T) {
	old := localLimit
	t.Cleanup(func() { localLimit = old })
	dir := t.TempDir()
	file := filepath.Join(dir, "big.txt")
	var b strings.Builder
	for i := 0; b.Len() < 4000; i++ {
		fmt.Fprintf(&b, "name%04d.example\n", i) // 17 bytes a line
	}
	body := b.String()
	if err := os.WriteFile(file, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	lines := strings.Count(body, "\n")
	run := func(limit int64) (*Filter, Status) {
		localLimit = limit
		var cur atomic.Pointer[Filter]
		m := &Manager{Dir: filepath.Join(dir, "cache"), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			OnChange: func(f *Filter) { cur.Store(f) }}
		m.Configure(config.DNSFilter{Default: "normal", Normal: []string{"file:" + file}}, []string{"normal"})
		waitLoaded(t, m)
		return cur.Load(), m.Status()[0]
	}
	// at the limit: everything, no note
	f, st := run(int64(len(body)))
	if st.Truncated != "" || st.Entries != lines || f.Check("normal", fmt.Sprintf("name%04d.example", lines-1)) == "" {
		t.Fatalf("whole file: %+v", st)
	}
	// 1000 bytes: 58 full lines, the cut line is dropped, not half used
	f, st = run(1000)
	if st.Truncated == "" || !strings.Contains(st.Truncated, "truncated") {
		t.Fatalf("no truncation note: %+v", st)
	}
	if st.Entries != 1000/17 {
		t.Fatalf("entries %d, want %d full lines", st.Entries, 1000/17)
	}
	if f.Check("normal", "name0058.example") != "" || f.Check("normal", "name0058.exa") != "" || f.Check("normal", "name0057.example") == "" {
		t.Fatal("the cut must fall on a line end")
	}
}

// L-05 (external report): a list with more names than MaxEntries keeps the
// first MaxEntries and says it is truncated.
func TestListEntryCap(t *testing.T) {
	old := MaxEntries
	t.Cleanup(func() { MaxEntries = old })
	MaxEntries = 100
	var b strings.Builder
	for i := 0; i < 250; i++ {
		fmt.Fprintf(&b, "n%03d.example\n", i)
	}
	l, err := Parse("big", strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if !l.Truncated || l.Len() != 100 {
		t.Fatalf("truncated=%v len=%d", l.Truncated, l.Len())
	}
	small, _ := Parse("small", strings.NewReader("a.example\nb.example\n"))
	if small.Truncated {
		t.Fatal("a short list is not truncated")
	}
}

// DF5: an edited local list is read again by a reload (Configure with the
// same config) and by Refresh, which publishes it at once without waiting
// for downloads.
func TestLocalListReread(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "local.txt")
	if err := os.WriteFile(file, []byte("one.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var cur atomic.Pointer[Filter]
	m := &Manager{Dir: filepath.Join(dir, "cache"), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		OnChange: func(f *Filter) { cur.Store(f) }}
	cfg := config.DNSFilter{Default: "normal", Normal: []string{"file:" + file}}
	m.Configure(cfg, []string{"normal"})
	waitLoaded(t, m)
	if cur.Load().Check("normal", "one.example") == "" {
		t.Fatal("first read")
	}
	// reload
	if err := os.WriteFile(file, []byte("one.example\ntwo.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.Configure(cfg, []string{"normal"})
	waitLoaded(t, m)
	if cur.Load().Check("normal", "two.example") == "" || m.Status()[0].Entries != 2 {
		t.Fatalf("reload did not read the edited file: %+v", m.Status())
	}
	// refresh: synchronous for local lists
	if err := os.WriteFile(file, []byte("three.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m.Refresh()
	if f := cur.Load(); f.Check("normal", "three.example") == "" || f.Check("normal", "two.example") != "" {
		t.Fatalf("refresh did not publish the local list at once: %+v", m.Status())
	}
}
