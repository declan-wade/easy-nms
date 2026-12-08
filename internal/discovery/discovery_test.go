package discovery

import "testing"

func TestExpand(t *testing.T) {
	h, err := Expand([]string{"192.168.1.0/30", "10.0.0.5", "10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, a := range h {
		got = append(got, a.String())
	}
	want := []string{"192.168.1.1", "192.168.1.2", "10.0.0.5"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v", got)
		}
	}
	if _, err := Expand([]string{"10.0.0.0/8"}); err == nil {
		t.Fatal("expected size error")
	}
	if h, _ := Expand([]string{"10.0.0.0/24"}); len(h) != 254 {
		t.Fatalf("/24 gave %d", len(h))
	}
}
