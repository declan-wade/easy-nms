package secret

import "testing"

func TestRoundTrip(t *testing.T) {
	b, err := New("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	s, err := b.Seal("public")
	if err != nil {
		t.Fatal(err)
	}
	if s == "public" {
		t.Fatal("not encrypted")
	}
	p, err := b.Open(s)
	if err != nil || p != "public" {
		t.Fatalf("got %q %v", p, err)
	}
	other, _ := New("another key")
	if _, err := other.Open(s); err == nil {
		t.Fatal("expected failure with wrong key")
	}
	if other.KeyID == b.KeyID {
		t.Fatal("key ids should differ")
	}
}
