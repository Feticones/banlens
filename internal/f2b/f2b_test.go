package f2b

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestParseLine(t *testing.T) {
	cases := []struct {
		line string
		kind EventKind
		jail string
		ip   string
		ok   bool
	}{
		{"2026-12-21 10:15:32,123 fail2ban.filter         [1234]: INFO    [sshd] Found 203.0.113.5 - 2026-12-21 10:15:32", EventFound, "sshd", "203.0.113.5", true},
		{"2026-12-21 10:15:40,456 fail2ban.actions        [1234]: NOTICE  [sshd] Ban 203.0.113.5", EventBan, "sshd", "203.0.113.5", true},
		{"2026-12-21 11:15:40,456 fail2ban.actions        [1234]: NOTICE  [sshd] Unban 203.0.113.5", EventUnban, "sshd", "203.0.113.5", true},
		{"2026-12-21 11:20:00,001 fail2ban.actions        [1234]: NOTICE  [sshd] Restore Ban 2001:db8::1", EventRestoreBan, "sshd", "2001:db8::1", true},
		{"2026-12-21 11:20:00,001 fail2ban.actions        [1234]: NOTICE  [recidive] Increase Ban 198.51.100.7 (2 # 2:00:00 -> 2026-12-21 13:20:00)", EventIncreaseBan, "recidive", "198.51.100.7", true},
		{"2026-12-21 11:20:00,001 fail2ban.filter         [1234]: INFO    [nginx-http-auth] Ignore 192.0.2.10 by ip", EventIgnore, "nginx-http-auth", "192.0.2.10", true},
		{"2026-12-21 11:20:00,001 fail2ban.actions        [1234]: NOTICE  [sshd] 203.0.113.5 already banned", "", "", "", false},
		{"2026-12-21 11:20:00,001 fail2ban.server         [1234]: INFO    Starting Fail2ban v1.1.0", "", "", "", false},
	}
	for _, c := range cases {
		ev, ok := ParseLine(c.line, time.UTC)
		if ok != c.ok {
			t.Fatalf("ParseLine(%q) ok=%v, want %v", c.line, ok, c.ok)
		}
		if !ok {
			continue
		}
		if ev.Kind != c.kind || ev.Jail != c.jail || ev.IP != c.ip {
			t.Errorf("ParseLine(%q) = %+v", c.line, ev)
		}
	}
	ev, _ := ParseLine(cases[0].line, time.UTC)
	if want := time.Date(2026, 12, 21, 10, 15, 32, 123e6, time.UTC); !ev.Time.Equal(want) {
		t.Errorf("time = %v, want %v", ev.Time, want)
	}
}

func TestParseJailStatus(t *testing.T) {
	list := "Status\n|- Number of jail:\t2\n`- Jail list:\tnginx-http-auth, sshd\n"
	if got := ParseJailList(list); strings.Join(got, ",") != "nginx-http-auth,sshd" {
		t.Errorf("ParseJailList = %v", got)
	}
	st := `Status for the jail: sshd
|- Filter
|  |- Currently failed:	1
|  |- Total failed:	42
|  ` + "`" + `- Journal matches:	_SYSTEMD_UNIT=sshd.service + _COMM=sshd
` + "`" + `- Actions
   |- Currently banned:	2
   |- Total banned:	7
   ` + "`" + `- Banned IP list:	203.0.113.5 2001:db8::1
`
	j := ParseJailStatus("sshd", st)
	if j.TotalFailed != 42 || j.TotalBanned != 7 || len(j.Banned) != 2 || j.Banned[1] != "2001:db8::1" {
		t.Errorf("ParseJailStatus = %+v", j)
	}
	if j.JournalMatches != "_SYSTEMD_UNIT=sshd.service + _COMM=sshd" {
		t.Errorf("journal matches = %q", j.JournalMatches)
	}
}

func TestScanEvidenceWholeToken(t *testing.T) {
	log := "a from 1.2.3.4 port 22\nb from 11.2.3.45 port 22\nc client: 1.2.3.4, server\nd [1.2.3.4]:443\n"
	ev, err := ScanEvidence(strings.NewReader(log), "x", "1.2.3.4", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(ev) != 3 {
		t.Fatalf("got %d lines, want 3: %+v", len(ev), ev)
	}
	ev, _ = ScanEvidence(strings.NewReader(log), "x", "1.2.3.4", 2)
	if len(ev) != 2 || !strings.HasPrefix(ev[1].Line, "d ") {
		t.Errorf("ring buffer kept wrong lines: %+v", ev)
	}
}

func TestDemoExplain(t *testing.T) {
	ctx := context.Background()
	src := NewDemoSource(time.Now())
	snap, err := Load(ctx, src, time.Local)
	if err != nil {
		t.Fatal(err)
	}
	ex := snap.Explain(ctx, src, "192.0.2.44", 20)
	if len(ex) != 1 {
		t.Fatalf("want 1 explanation, got %d", len(ex))
	}
	e := ex[0]
	if !e.Banned || len(e.Failures) != 5 || len(e.Evidence) != 5 {
		t.Errorf("unexpected explanation: banned=%v failures=%d evidence=%d", e.Banned, len(e.Failures), len(e.Evidence))
	}
	if !strings.Contains(e.Summary, "after 5 failures") {
		t.Errorf("summary = %q", e.Summary)
	}

	office := snap.Explain(ctx, src, "192.0.2.10", 20)
	if len(office) != 1 || !office[0].Ignored || office[0].Banned {
		t.Errorf("office IP should be ignored and not banned: %+v", office)
	}

	rec := snap.Explain(ctx, src, "198.51.100.7", 20)
	var recidive *Explanation
	for i := range rec {
		if rec[i].Jail.Name == "recidive" {
			recidive = &rec[i]
		}
	}
	if recidive == nil || !recidive.Banned || len(recidive.Failures) != 3 {
		t.Errorf("recidive not explained: %+v", rec)
	}

	if err := src.Unban(ctx, "nginx-http-auth", "192.0.2.44"); err != nil {
		t.Fatal(err)
	}
	jails, _ := src.Jails(ctx)
	for _, j := range jails {
		if j.Name == "nginx-http-auth" && len(j.Banned) != 0 {
			t.Errorf("unban did not work: %v", j.Banned)
		}
	}
}

func TestHumanDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{
		90 * time.Second:             "1m 30s",
		time.Hour:                    "1h",
		7 * 24 * time.Hour:           "7d",
		-1:                           "permanent",
		26*time.Hour + 5*time.Minute: "1d 2h 5m",
	} {
		if got := HumanDuration(d); got != want {
			t.Errorf("HumanDuration(%v) = %q, want %q", d, got, want)
		}
	}
}
