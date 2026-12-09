package dnslists

import (
	"flag"
	"os"
	"testing"
)

var update = flag.Bool("update", false, "rewrite docs/DNS-LISTS.md")

const page = "../docs/DNS-LISTS.md"

func TestDefaultsParse(t *testing.T) {
	d, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(d.For(1, "linux")) == 0 || len(d.For(2, "linux")) == 0 || len(d.For(3, "linux")) == 0 {
		t.Error("a level has no lists")
	}
}

// defaults.toml stays sorted: by group (Groups), then level, then name - so
// people find a list where they expect it and the levels show grouped.
func TestDefaultsSorted(t *testing.T) {
	d, _ := Load()
	for i := 1; i < len(d.Lists); i++ {
		if less(d.Lists[i], d.Lists[i-1]) {
			t.Errorf("defaults.toml: %q (%s, level %d) belongs before %q (%s, level %d)",
				d.Lists[i].Name, d.Lists[i].Group, d.Lists[i].Level, d.Lists[i-1].Name, d.Lists[i-1].Group, d.Lists[i-1].Level)
		}
	}
}

func TestUnknownGroup(t *testing.T) {
	if _, err := parse([]byte("default_level = 2\n[[list]]\nname = \"x\"\nlevel = 1\ngroup = \"misc\"\n")); err == nil {
		t.Error("unknown group accepted")
	}
}

func TestPageUpToDate(t *testing.T) {
	d, _ := Load()
	want := Markdown(d)
	if *update {
		if err := os.WriteFile(page, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(page)
	if err != nil || string(got) != want {
		t.Fatal("docs/DNS-LISTS.md is out of date: run  go test ./dnslists -update")
	}
}
