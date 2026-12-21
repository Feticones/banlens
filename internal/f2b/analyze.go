package f2b

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Snapshot is everything banlens knows at one point in time.
type Snapshot struct {
	Generated time.Time
	Jails     []JailInfo
	Events    []Event // sorted, oldest first
}

// Load collects jails and log events from src.
func Load(ctx context.Context, src Source, loc *time.Location) (*Snapshot, error) {
	jails, err := src.Jails(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading jails: %w", err)
	}
	readers, err := src.Fail2banLog(ctx)
	if err != nil {
		return nil, fmt.Errorf("opening fail2ban log: %w", err)
	}
	var events []Event
	for _, r := range readers {
		evs, perr := ParseLog(r, loc)
		r.Close()
		if perr != nil {
			return nil, fmt.Errorf("parsing fail2ban log: %w", perr)
		}
		events = append(events, evs...)
	}
	SortEvents(events)
	sort.Slice(jails, func(i, j int) bool { return jails[i].Name < jails[j].Name })
	return &Snapshot{Generated: time.Now(), Jails: jails, Events: events}, nil
}

// Jail returns the jail with the given name.
func (s *Snapshot) Jail(name string) (JailInfo, bool) {
	for _, j := range s.Jails {
		if j.Name == name {
			return j, true
		}
	}
	return JailInfo{}, false
}

// ActiveBan is an IP that is banned right now.
type ActiveBan struct {
	Jail     string    `json:"jail"`
	IP       string    `json:"ip"`
	Since    time.Time `json:"since,omitempty"`
	Until    time.Time `json:"until,omitempty"` // zero if unknown or permanent
	Failures int       `json:"failures"`        // failures that led to the ban
}

// ActiveBans lists all currently banned IPs, newest ban first.
func (s *Snapshot) ActiveBans() []ActiveBan {
	var out []ActiveBan
	for _, j := range s.Jails {
		for _, ip := range j.Banned {
			ab := ActiveBan{Jail: j.Name, IP: ip}
			if ban, ok := s.lastBan(j.Name, ip); ok {
				ab.Since = ban.Time
				if j.BanTime > 0 {
					ab.Until = ban.Time.Add(j.BanTime)
				}
				ab.Failures = len(s.failuresBefore(j, ip, ban.Time))
			}
			out = append(out, ab)
		}
	}
	sort.SliceStable(out, func(i, k int) bool { return out[i].Since.After(out[k].Since) })
	return out
}

// RecentBans returns the newest ban events, at most n.
func (s *Snapshot) RecentBans(n int) []Event {
	var out []Event
	for i := len(s.Events) - 1; i >= 0 && len(out) < n; i-- {
		if s.Events[i].Kind.IsBan() {
			out = append(out, s.Events[i])
		}
	}
	return out
}

// Stats are numbers for the overview page.
type Stats struct {
	Jails      int
	ActiveBans int
	Bans24h    int
	Failures24 int
	UniqueIPs  int
	TopJail    string
}

// Stats summarizes the last 24 hours.
func (s *Snapshot) Stats(now time.Time) Stats {
	st := Stats{Jails: len(s.Jails)}
	for _, j := range s.Jails {
		st.ActiveBans += len(j.Banned)
	}
	cut := now.Add(-24 * time.Hour)
	perJail := map[string]int{}
	ips := map[string]bool{}
	for _, e := range s.Events {
		if e.Time.Before(cut) {
			continue
		}
		switch {
		case e.Kind == EventBan:
			st.Bans24h++
			perJail[e.Jail]++
			ips[e.IP] = true
		case e.Kind == EventFound:
			st.Failures24++
		}
	}
	st.UniqueIPs = len(ips)
	best := 0
	for j, n := range perJail {
		if n > best || (n == best && j < st.TopJail) {
			best, st.TopJail = n, j
		}
	}
	return st
}

// lastBan returns the event that started the current (or latest) ban. A "Restore Ban" after a
// fail2ban restart does not start a new ban, so the original Ban is preferred when it exists.
func (s *Snapshot) lastBan(jail, ip string) (Event, bool) {
	var restore *Event
	for i := len(s.Events) - 1; i >= 0; i-- {
		e := s.Events[i]
		if e.Jail != jail || e.IP != ip {
			continue
		}
		switch e.Kind {
		case EventBan, EventIncreaseBan:
			return e, true
		case EventUnban:
			if restore != nil {
				return *restore, true
			}
			return Event{}, false
		case EventRestoreBan:
			if restore == nil {
				ev := e
				restore = &ev
			}
		}
	}
	if restore != nil {
		return *restore, true
	}
	return Event{}, false
}

// restoredAfter reports whether a Restore Ban for ip in jail happened after t.
func (s *Snapshot) restoredAfter(jail, ip string, t time.Time) bool {
	for _, e := range s.Events {
		if e.Jail == jail && e.IP == ip && e.Kind == EventRestoreBan && e.Time.After(t) {
			return true
		}
	}
	return false
}

// failuresBefore returns the Found events of ip in jail inside the findtime window ending at t.
func (s *Snapshot) failuresBefore(j JailInfo, ip string, t time.Time) []Event {
	from := t.Add(-j.FindTime)
	if j.FindTime <= 0 {
		from = t.Add(-24 * time.Hour)
	}
	var out []Event
	for _, e := range s.Events {
		if e.Jail != j.Name || e.IP != ip || e.Kind != EventFound {
			continue
		}
		if e.Time.Before(from) || e.Time.After(t) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// Explanation answers "why is (or was) this IP banned in this jail?".
type Explanation struct {
	Jail      JailInfo       `json:"jail"`
	IP        string         `json:"ip"`
	Banned    bool           `json:"currently_banned"`
	LastBan   *Event         `json:"last_ban,omitempty"`
	Failures  []Event        `json:"failures"`
	Timeline  []Event        `json:"timeline"`
	Restored  bool           `json:"restored_after_restart"`
	Ignored   bool           `json:"ignored"`
	IgnoreHit int            `json:"ignored_hits"`
	Evidence  []EvidenceLine `json:"evidence"`
	Summary   string         `json:"summary"`
	BanEnds   time.Time      `json:"ban_ends,omitempty"`
	Permanent bool           `json:"permanent"`
}

// Explain builds an explanation for ip in every jail that knows it.
// Evidence is fetched from src when it is not nil.
func (s *Snapshot) Explain(ctx context.Context, src Source, ip string, evidenceMax int) []Explanation {
	byJail := map[string][]Event{}
	for _, e := range s.Events {
		if e.IP == ip {
			byJail[e.Jail] = append(byJail[e.Jail], e)
		}
	}
	for _, j := range s.Jails {
		for _, b := range j.Banned {
			if b == ip {
				if _, ok := byJail[j.Name]; !ok {
					byJail[j.Name] = nil
				}
			}
		}
	}
	names := make([]string, 0, len(byJail))
	for n := range byJail {
		names = append(names, n)
	}
	sort.Strings(names)

	var out []Explanation
	for _, name := range names {
		j, ok := s.Jail(name)
		if !ok {
			j = JailInfo{Name: name}
		}
		ex := Explanation{Jail: j, IP: ip, Timeline: tail(byJail[name], 60)}
		for _, b := range j.Banned {
			if b == ip {
				ex.Banned = true
			}
		}
		for _, e := range byJail[name] {
			if e.Kind == EventIgnore {
				ex.Ignored = true
				ex.IgnoreHit++
			}
		}
		if ban, ok := s.lastBan(name, ip); ok {
			b := ban
			ex.LastBan = &b
			ex.Failures = s.failuresBefore(j, ip, ban.Time)
			ex.Restored = s.restoredAfter(name, ip, ban.Time)
			if j.BanTime < 0 {
				ex.Permanent = true
			} else if j.BanTime > 0 {
				ex.BanEnds = ban.Time.Add(j.BanTime)
			}
		} else {
			for _, e := range byJail[name] {
				if e.Kind == EventFound {
					ex.Failures = append(ex.Failures, e)
				}
			}
		}
		if src != nil && evidenceMax > 0 {
			ev, err := src.Evidence(ctx, j, ip, evidenceMax)
			if err != nil {
				ex.Evidence = []EvidenceLine{{Source: "banlens", Line: "could not read logs: " + err.Error()}}
			} else {
				ex.Evidence = ev
			}
		}
		ex.Summary = summarize(ex)
		out = append(out, ex)
	}
	return out
}

func summarize(ex Explanation) string {
	j := ex.Jail
	var b strings.Builder
	switch {
	case ex.LastBan != nil:
		state := "Was banned"
		if ex.Banned {
			state = "Banned"
		}
		fmt.Fprintf(&b, "%s by jail %q at %s", state, j.Name, ex.LastBan.Time.Format("2006-01-02 15:04:05"))
		n := len(ex.Failures)
		if n > 0 {
			span := ex.LastBan.Time.Sub(ex.Failures[0].Time).Round(time.Second)
			fmt.Fprintf(&b, " after %d failure%s within %s", n, plural(n), HumanDuration(span))
		}
		if j.MaxRetry > 0 && j.FindTime > 0 {
			fmt.Fprintf(&b, " (rule: %d failures in %s)", j.MaxRetry, HumanDuration(j.FindTime))
		}
		if ex.Restored || ex.LastBan.Kind == EventRestoreBan {
			b.WriteString(". fail2ban was restarted since and restored the ban")
		}
		if ex.LastBan.Kind == EventIncreaseBan {
			b.WriteString(". The ban time was increased because the IP is a repeat offender")
		}
		if ex.Banned {
			switch {
			case ex.Permanent:
				b.WriteString(". The ban is permanent")
			case !ex.BanEnds.IsZero():
				layout := "15:04:05"
				if ex.BanEnds.YearDay() != ex.LastBan.Time.YearDay() || ex.BanEnds.Sub(ex.LastBan.Time) >= 24*time.Hour {
					layout = "2006-01-02 15:04:05"
				}
				fmt.Fprintf(&b, ". The ban ends at %s", ex.BanEnds.Format(layout))
			}
		}
		b.WriteString(".")
	case ex.Banned:
		fmt.Fprintf(&b, "Banned in jail %q, but the ban is older than the available fail2ban log.", j.Name)
	case ex.Ignored:
		fmt.Fprintf(&b, "Jail %q matched %d failure%s from this IP but ignored them, because the IP is on the ignore list (ignoreip). fail2ban will never ban it.", j.Name, ex.IgnoreHit, plural(ex.IgnoreHit))
		return b.String()
	default:
		n := len(ex.Failures)
		fmt.Fprintf(&b, "%d failure%s seen in jail %q, not banned", n, plural(n), j.Name)
		if j.MaxRetry > 0 {
			fmt.Fprintf(&b, " (rule: %d failures in %s)", j.MaxRetry, HumanDuration(j.FindTime))
		}
		b.WriteString(".")
	}
	if ex.Ignored {
		b.WriteString(" This IP is on the ignore list (ignoreip) for this jail, so fail2ban will not ban it.")
	}
	return b.String()
}

// HumanDuration renders durations like "2m 5s" or "1h".
func HumanDuration(d time.Duration) string {
	if d < 0 {
		return "permanent"
	}
	d = d.Round(time.Second)
	if d < time.Second {
		return "0s"
	}
	days := d / (24 * time.Hour)
	d -= days * 24 * time.Hour
	h := d / time.Hour
	d -= h * time.Hour
	m := d / time.Minute
	d -= m * time.Minute
	sec := d / time.Second
	var parts []string
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%dd", days))
	}
	if h > 0 {
		parts = append(parts, fmt.Sprintf("%dh", h))
	}
	if m > 0 {
		parts = append(parts, fmt.Sprintf("%dm", m))
	}
	if sec > 0 && days == 0 {
		parts = append(parts, fmt.Sprintf("%ds", sec))
	}
	return strings.Join(parts, " ")
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func tail(evs []Event, n int) []Event {
	if len(evs) <= n {
		return evs
	}
	return evs[len(evs)-n:]
}
