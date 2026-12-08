package metrics

import (
	"bytes"
	"testing"
	"time"
)

func TestWriteLine(t *testing.T) {
	var b bytes.Buffer
	writeLine(&b, Point{Name: "if_in_bps", Labels: map[string]string{"ifName": `eth"0`, "device_id": "1"}, Value: 12.5, TS: time.UnixMilli(1000)})
	want := `easynms_if_in_bps{device_id="1",ifName="eth\"0"} 12.5 1000` + "\n"
	if b.String() != want {
		t.Fatalf("got %q want %q", b.String(), want)
	}
	if SanitizeName("a-b.c") != "a_b_c" {
		t.Fatal("sanitize")
	}
}
