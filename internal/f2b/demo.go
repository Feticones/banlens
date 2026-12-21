package f2b

import (
	"context"
	"fmt"
	"io"
	"math/rand"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// DemoSource generates a realistic fail2ban setup in memory, with timestamps relative to now.
// It is used by --demo, for screenshots and for tests. All IPs are from documentation ranges.
type DemoSource struct {
	mu       sync.Mutex
	jails    []JailInfo
	f2b      []timed
	evidence map[string][]timed // log path -> lines
	rnd      *rand.Rand
}

type timed struct {
	t    time.Time
	line string
}

const demoF2BLog = "/var/log/fail2ban.log"

// NewDemoSource builds the demo data around now.
func NewDemoSource(now time.Time) *DemoSource {
	d := &DemoSource{
		evidence: map[string][]timed{},
		rnd:      rand.New(rand.NewSource(42)),
		jails: []JailInfo{
			{Name: "nginx-http-auth", MaxRetry: 5, FindTime: 10 * time.Minute, BanTime: time.Hour, LogPaths: []string{"/var/log/nginx/error.log"}},
			{Name: "recidive", MaxRetry: 3, FindTime: 24 * time.Hour, BanTime: 7 * 24 * time.Hour, LogPaths: []string{demoF2BLog}},
			{Name: "sshd", MaxRetry: 5, FindTime: 10 * time.Minute, BanTime: time.Hour, LogPaths: []string{"/var/log/auth.log"}},
		},
	}
	now = now.Truncate(time.Second)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }

	// 1. A real user who mistyped the password: the classic "why is the customer locked out?" case.
	for i, off := range []time.Duration{14 * time.Minute, 13*time.Minute + 31*time.Second, 13 * time.Minute, 12*time.Minute + 40*time.Second, 12*time.Minute + 11*time.Second} {
		t := ago(off)
		d.nginxFail(t, "192.0.2.44", "m.schmidt", i)
		d.found(t, "nginx-http-auth", "192.0.2.44")
	}
	d.ban(ago(12*time.Minute), "nginx-http-auth", "192.0.2.44")

	// 2. The office IP is on ignoreip: failures are seen but never banned.
	for i := 0; i < 6; i++ {
		t := ago(3*time.Hour - time.Duration(i)*40*time.Second)
		d.nginxFail(t, "192.0.2.10", "empfang", i)
		d.add(t, "fail2ban.filter", "INFO", "nginx-http-auth", "Ignore", "192.0.2.10", " by ip")
	}

	// 3. SSH scanners spread over the last day.
	scanners := []struct {
		ip  string
		off time.Duration
	}{
		{"203.0.113.5", 19 * time.Hour}, {"203.0.113.17", 16*time.Hour + 20*time.Minute},
		{"203.0.113.23", 11 * time.Hour}, {"203.0.113.131", 7*time.Hour + 5*time.Minute},
		{"203.0.113.200", 4 * time.Hour}, {"203.0.113.61", 2*time.Hour + 30*time.Minute},
		{"2001:db8:bad::7", 35 * time.Minute}, {"203.0.113.240", 9 * time.Minute},
	}
	for _, s := range scanners {
		d.sshAttack(ago(s.off), s.ip, 5+d.rnd.Intn(3))
	}

	// 4. A repeat offender: three sshd bans in one day lead to a one week recidive ban.
	for _, off := range []time.Duration{20 * time.Hour, 13 * time.Hour, 2 * time.Hour} {
		banAt := d.sshAttack(ago(off), "198.51.100.7", 5)
		d.found(banAt.Add(1*time.Second), "recidive", "198.51.100.7")
	}
	d.ban(ago(2*time.Hour).Add(5*time.Minute), "recidive", "198.51.100.7")

	// 5. A ban that survived a fail2ban restart.
	d.sshAttack(ago(50*time.Minute), "203.0.113.88", 6)
	d.add(ago(30*time.Minute), "fail2ban.actions", "NOTICE", "sshd", "Restore Ban", "203.0.113.88", "")

	// Expire bans whose ban time is over.
	d.expire(now)
	return d
}

func (d *DemoSource) add(t time.Time, module, level, jail, kind, ip, extra string) {
	ms := d.rnd.Intn(1000)
	line := fmt.Sprintf("%s,%03d %-24s[812]: %-8s[%s] %s %s%s", t.Format("2006-01-02 15:04:05"), ms, module, level, jail, kind, ip, extra)
	d.f2b = append(d.f2b, timed{t.Add(time.Duration(ms) * time.Millisecond), line})
}

func (d *DemoSource) found(t time.Time, jail, ip string) {
	d.add(t, "fail2ban.filter", "INFO", jail, "Found", ip, " - "+t.Format("2006-01-02 15:04:05"))
}

func (d *DemoSource) ban(t time.Time, jail, ip string) {
	d.add(t, "fail2ban.actions", "NOTICE", jail, "Ban", ip, "")
}

func (d *DemoSource) nginxFail(t time.Time, ip, user string, n int) {
	line := fmt.Sprintf(`%s [error] 1123#1123: *%d user "%s": password mismatch, client: %s, server: portal.example.com, request: "GET /admin/ HTTP/2.0", host: "portal.example.com"`,
		t.Format("2006/01/02 15:04:05"), 4100+n*7+d.rnd.Intn(5), user, ip)
	d.evidence["/var/log/nginx/error.log"] = append(d.evidence["/var/log/nginx/error.log"], timed{t, line})
}

var demoUsers = []string{"root", "admin", "ubuntu", "test", "oracle", "git", "postgres", "user"}

// sshAttack writes n failed logins starting at start and the resulting ban. It returns the ban time.
func (d *DemoSource) sshAttack(start time.Time, ip string, n int) time.Time {
	t := start
	for i := 0; i < n; i++ {
		user := demoUsers[d.rnd.Intn(len(demoUsers))]
		invalid := "invalid user "
		if user == "root" {
			invalid = ""
		}
		line := fmt.Sprintf("%s web01 sshd[%d]: Failed password for %s%s from %s port %d ssh2",
			t.Format("Jan _2 15:04:05"), 20000+d.rnd.Intn(9000), invalid, user, ip, 30000+d.rnd.Intn(30000))
		d.evidence["/var/log/auth.log"] = append(d.evidence["/var/log/auth.log"], timed{t, line})
		if i < 5 || n <= 5 {
			d.found(t, "sshd", ip)
		}
		t = t.Add(time.Duration(4+d.rnd.Intn(20)) * time.Second)
	}
	d.ban(t, "sshd", ip)
	return t
}

// expire adds Unban lines for bans that ran out before now.
func (d *DemoSource) expire(now time.Time) {
	evs := d.parsed()
	last := map[string]Event{}
	for _, e := range evs {
		k := e.Jail + "|" + e.IP
		if e.Kind.IsBan() || e.Kind == EventUnban {
			if e.Kind == EventRestoreBan {
				continue // keep original ban time
			}
			last[k] = e
		}
	}
	for _, e := range last {
		if e.Kind != EventBan {
			continue
		}
		j, _ := d.jail(e.Jail)
		if end := e.Time.Add(j.BanTime); j.BanTime > 0 && end.Before(now) {
			d.add(end, "fail2ban.actions", "NOTICE", e.Jail, "Unban", e.IP, "")
		}
	}
}

func (d *DemoSource) jail(name string) (JailInfo, bool) {
	for _, j := range d.jails {
		if j.Name == name {
			return j, true
		}
	}
	return JailInfo{}, false
}

func (d *DemoSource) f2bText() string {
	sort.SliceStable(d.f2b, func(i, j int) bool { return d.f2b[i].t.Before(d.f2b[j].t) })
	var b strings.Builder
	for _, l := range d.f2b {
		b.WriteString(l.line)
		b.WriteByte('\n')
	}
	return b.String()
}

func (d *DemoSource) parsed() []Event {
	evs, _ := ParseLog(strings.NewReader(d.f2bText()), time.Local)
	return evs
}

// Jails implements Source.
func (d *DemoSource) Jails(ctx context.Context) ([]JailInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	state := map[string]bool{}
	var order []string
	failed, banned := map[string]int{}, map[string]int{}
	for _, e := range d.parsed() {
		k := e.Jail + "|" + e.IP
		switch {
		case e.Kind.IsBan():
			if !state[k] {
				order = append(order, k)
			}
			state[k] = true
			if e.Kind == EventBan {
				banned[e.Jail]++
			}
		case e.Kind == EventUnban:
			state[k] = false
		case e.Kind == EventFound:
			failed[e.Jail]++
		}
	}
	out := make([]JailInfo, len(d.jails))
	for i, j := range d.jails {
		j.Banned = nil
		for _, k := range order {
			jail, ip, _ := strings.Cut(k, "|")
			if jail == j.Name && state[k] {
				j.Banned = append(j.Banned, ip)
			}
		}
		j.TotalFailed, j.TotalBanned = failed[j.Name], banned[j.Name]
		out[i] = j
	}
	return out, nil
}

// Fail2banLog implements Source.
func (d *DemoSource) Fail2banLog(ctx context.Context) ([]io.ReadCloser, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return []io.ReadCloser{io.NopCloser(strings.NewReader(d.f2bText()))}, nil
}

// Evidence implements Source.
func (d *DemoSource) Evidence(ctx context.Context, j JailInfo, ip string, max int) ([]EvidenceLine, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var all []EvidenceLine
	for _, p := range j.LogPaths {
		var text string
		if p == demoF2BLog {
			text = d.f2bText()
		} else {
			lines := d.evidence[p]
			sort.SliceStable(lines, func(a, b int) bool { return lines[a].t.Before(lines[b].t) })
			var b strings.Builder
			for _, l := range lines {
				b.WriteString(l.line + "\n")
			}
			text = b.String()
		}
		ev, err := ScanEvidence(strings.NewReader(text), p, ip, max)
		if err != nil {
			return nil, err
		}
		all = append(all, ev...)
	}
	return all, nil
}

// Unban implements Source.
func (d *DemoSource) Unban(ctx context.Context, jail, ip string) error {
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("invalid ip %q", ip)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.jail(jail); !ok {
		return fmt.Errorf("unknown jail %q", jail)
	}
	d.add(time.Now(), "fail2ban.actions", "NOTICE", jail, "Unban", ip, "")
	return nil
}
