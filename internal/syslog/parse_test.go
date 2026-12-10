package syslog

import (
	"testing"
)

func TestParse(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want Message
	}{
		{
			name: "rfc5424 full",
			in:   `<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"] BOMAn application event log entry...`,
			want: Message{Facility: 20, Severity: 5, Format: "rfc5424", DeviceTime: "2003-10-11T22:14:15.003Z", Hostname: "mymachine.example.com", AppName: "evntslog", MsgID: "ID47",
				Structured: `[exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"]`, Msg: "BOMAn application event log entry..."},
		},
		{
			name: "rfc5424 nil values and BOM",
			in:   "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - \xEF\xBB\xBF'su root' failed for lonvick on /dev/pts/8",
			want: Message{Facility: 4, Severity: 2, Format: "rfc5424", DeviceTime: "2003-10-11T22:14:15.003Z", Hostname: "mymachine.example.com", AppName: "su", MsgID: "ID47", Msg: "'su root' failed for lonvick on /dev/pts/8"},
		},
		{
			name: "rfc5424 escaped bracket in SD and no message",
			in:   `<14>1 2026-12-10T01:02:03+10:00 truenas middlewared 1234 - [meta a="x\]y" b="q\"r"][second k="v"]`,
			want: Message{Facility: 1, Severity: 6, Format: "rfc5424", DeviceTime: "2026-12-10T01:02:03+10:00", Hostname: "truenas", AppName: "middlewared", ProcID: "1234",
				Structured: `[meta a="x\]y" b="q\"r"][second k="v"]`},
		},
		{
			name: "rfc3164",
			in:   "<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8",
			want: Message{Facility: 4, Severity: 2, Format: "rfc3164", DeviceTime: "Oct 11 22:14:15", Hostname: "mymachine", AppName: "su", Msg: "'su root' failed for lonvick on /dev/pts/8"},
		},
		{
			name: "rfc3164 padded day and pid",
			in:   "<30>Dec  1 01:02:03 UCG-Max dnsmasq-dhcp[1234]: DHCPACK(br0) 192.168.1.20 aa:bb:cc:dd:ee:ff phone",
			want: Message{Facility: 3, Severity: 6, Format: "rfc3164", DeviceTime: "Dec  1 01:02:03", Hostname: "UCG-Max", AppName: "dnsmasq-dhcp", ProcID: "1234", Msg: "DHCPACK(br0) 192.168.1.20 aa:bb:cc:dd:ee:ff phone"},
		},
		{
			name: "unifi ap hostname with commas",
			in:   "<30>Dec 10 01:02:03 U6-Plus,f4e2c6000000,v6.6.77.15567 hostapd: ath0: STA aa:bb:cc:dd:ee:ff IEEE 802.11: associated",
			want: Message{Facility: 3, Severity: 6, Format: "rfc3164", DeviceTime: "Dec 10 01:02:03", Hostname: "U6-Plus,f4e2c6000000,v6.6.77.15567", AppName: "hostapd", Msg: "ath0: STA aa:bb:cc:dd:ee:ff IEEE 802.11: associated"},
		},
		{
			name: "unifi CEF",
			in:   "<14>Dec 10 01:02:03 UCG-Max CEF:0|Ubiquiti|UniFi Network|9.3.45|544|Admin Accessed UniFi Network|1|UNIFIcategory=System msg=admin logged in",
			want: Message{Facility: 1, Severity: 6, Format: "rfc3164", DeviceTime: "Dec 10 01:02:03", Hostname: "UCG-Max", Msg: "CEF:0|Ubiquiti|UniFi Network|9.3.45|544|Admin Accessed UniFi Network|1|UNIFIcategory=System msg=admin logged in"},
		},
		{
			name: "rfc3164 without hostname",
			in:   "<13>Dec 10 01:02:03 kernel: [12.345] eth0: link up",
			want: Message{Facility: 1, Severity: 5, Format: "rfc3164", DeviceTime: "Dec 10 01:02:03", AppName: "kernel", Msg: "[12.345] eth0: link up"},
		},
		{
			name: "rfc3164 with year and fraction",
			in:   "<187>Dec 10 2026 01:02:03.123 switch1 %LINK-3-UPDOWN: Interface down",
			want: Message{Facility: 23, Severity: 3, Format: "rfc3164", DeviceTime: "Dec 10 2026 01:02:03.123", Hostname: "switch1", Msg: "%LINK-3-UPDOWN: Interface down"},
		},
		{
			name: "rfc3339 timestamp in bsd format",
			in:   "<29>2026-12-10T01:02:03.456789+10:00 truenas.lan smartd[999]: Device: /dev/sda, SMART Usage Attribute changed",
			want: Message{Facility: 3, Severity: 5, Format: "rfc3164", DeviceTime: "2026-12-10T01:02:03.456789+10:00", Hostname: "truenas.lan", AppName: "smartd", ProcID: "999", Msg: "Device: /dev/sda, SMART Usage Attribute changed"},
		},
		{
			name: "pri only",
			in:   "<11>something broke",
			want: Message{Facility: 1, Severity: 3, Format: "rfc3164", Msg: "something broke"},
		},
		{
			name: "no pri",
			in:   "plain text line\r\n",
			want: Message{Facility: 1, Severity: 5, Format: "raw", Msg: "plain text line"},
		},
		{
			name: "invalid pri",
			in:   "<999>hello",
			want: Message{Facility: 1, Severity: 5, Format: "raw", Msg: "<999>hello"},
		},
		{
			name: "5424-looking but bad header falls back",
			in:   "<13>1 notatime host app - - - msg",
			want: Message{Facility: 1, Severity: 5, Format: "rfc3164", Msg: "1 notatime host app - - - msg"},
		},
		{
			name: "invalid utf8 is replaced",
			in:   "<13>bad \xff byte",
			want: Message{Facility: 1, Severity: 5, Format: "rfc3164", Msg: "bad � byte"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Parse([]byte(c.in))
			if got != c.want {
				t.Errorf("Parse(%q)\n got  %+v\n want %+v", c.in, got, c.want)
			}
		})
	}
}

func TestParseCEF(t *testing.T) {
	c, ok := ParseCEF(`CEF:0|Ubiquiti|UniFi Network|9.3.45|544|Admin a\|b Accessed|3|msg=x`)
	if !ok {
		t.Fatal("not parsed")
	}
	want := CEF{Vendor: "Ubiquiti", Product: "UniFi Network", Version: "9.3.45", SignatureID: "544", Name: "Admin a|b Accessed", Severity: "3"}
	if c != want {
		t.Fatalf("got %+v want %+v", c, want)
	}
	if _, ok := ParseCEF("no cef here"); ok {
		t.Fatal("false positive")
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"<13>1 - - - - - -", "<34>Oct 11 22:14:15 m su: x", "<1>", "<", "1 ", "<13>1 2003-10-11T22:14:15Z h a p m [x"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m := Parse(b)
		if m.Severity < 0 || m.Severity > 7 || m.Facility < 0 || m.Facility > 23 {
			t.Fatalf("bad pri %+v", m)
		}
	})
}
