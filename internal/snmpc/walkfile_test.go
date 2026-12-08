package snmpc

import (
	"strings"
	"testing"
)

const sample = `.1.3.6.1.2.1.1.1.0 = STRING: "Linux test 5.15
second line"
.1.3.6.1.2.1.1.2.0 = OID: .1.3.6.1.4.1.8072.3.2.10
.1.3.6.1.2.1.1.3.0 = Timeticks: (123456) 0:20:34.56
.1.3.6.1.2.1.2.2.1.7.1 = INTEGER: up(1)
.1.3.6.1.2.1.2.2.1.6.2 = Hex-STRING: 74 AC B9 01 02 03
.1.3.6.1.2.1.2.2.1.10.2 = Counter32: 4294967000
.1.3.6.1.2.1.31.1.1.1.6.2 = Counter64: 18446744073709551000
.1.3.6.1.4.1.2021.10.1.3.1 = STRING: "0.15"
.1.3.6.1.2.1.25.2.3.1.4.1 = INTEGER: 4096 Bytes
1.3.6.1.2.1.1.5.0|4|rec-name
1.3.6.1.2.1.2.2.1.10.3|65|42
`

func TestParseWalk(t *testing.T) {
	w, err := ParseWalk(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	g, _ := w.Get([]string{".1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.9.9.9"})
	if g[0].String() != "Linux test 5.15\nsecond line" {
		t.Errorf("multi-line string: %q", g[0].String())
	}
	if g[1].Str != "1.3.6.1.4.1.8072.3.2.10" {
		t.Errorf("oid: %q", g[1].Str)
	}
	if g[2].Num != 123456 {
		t.Errorf("ticks: %d", g[2].Num)
	}
	if g[3].String() != "rec-name" {
		t.Errorf("snmprec: %q", g[3].String())
	}
	if g[4].Kind != KindNoSuch {
		t.Errorf("missing should be NoSuch")
	}
	ifs, _ := w.Walk("1.3.6.1.2.1.2.2.1")
	if len(ifs) != 4 {
		t.Fatalf("walk got %d", len(ifs))
	}
	// Sorted numerically: .6.2, .7.1, .10.2, .10.3
	if ifs[1].Int != 1 {
		t.Errorf("enum int: %d", ifs[1].Int)
	}
	if ifs[0].MAC() != "74:ac:b9:01:02:03" {
		t.Errorf("mac: %s", ifs[0].MAC())
	}
	la, _ := w.Get([]string{"1.3.6.1.4.1.2021.10.1.3.1"})
	if f, ok := la[0].Float(); !ok || f != 0.15 {
		t.Errorf("float string: %v %v", f, ok)
	}
	// Walk must order 1.10 after 1.9 numerically.
	if CompareOID("1.3.6.1.2.1.2.2.1.10.2", "1.3.6.1.2.1.2.2.1.9.2") <= 0 {
		t.Error("numeric compare")
	}
}
