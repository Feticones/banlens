package f2b

import (
	"bufio"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Matches lines like:
//
//	2026-12-21 10:15:32,123 fail2ban.filter  [1234]: INFO    [sshd] Found 203.0.113.5 - 2026-12-21 10:15:32
//	2026-12-21 10:15:40,456 fail2ban.actions [1234]: NOTICE  [sshd] Ban 203.0.113.5
var lineRe = regexp.MustCompile(
	`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:,(\d{1,6}))?\s+fail2ban\.\S+\s+\[\d+\]:\s+\w+\s+\[([^\]]+)\]\s+` +
		`(Found|Restore Ban|Increase Ban|Ban|Unban|Ignore)\s+(\S+)(.*)$`)

// ParseLine parses one fail2ban log line. ok is false for lines that are not ban related.
func ParseLine(line string, loc *time.Location) (Event, bool) {
	m := lineRe.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
	if m == nil {
		return Event{}, false
	}
	t, err := time.ParseInLocation("2006-01-02 15:04:05", m[1], loc)
	if err != nil {
		return Event{}, false
	}
	if m[2] != "" {
		frac := (m[2] + "000000")[:6]
		if us, err := strconv.Atoi(frac); err == nil {
			t = t.Add(time.Duration(us) * time.Microsecond)
		}
	}
	return Event{
		Time:  t,
		Jail:  m[3],
		Kind:  EventKind(m[4]),
		IP:    m[5],
		Extra: strings.TrimSpace(m[6]),
		Raw:   line,
	}, true
}

// ParseLog reads all ban related events from r.
func ParseLog(r io.Reader, loc *time.Location) ([]Event, error) {
	var out []Event
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		if ev, ok := ParseLine(sc.Text(), loc); ok {
			out = append(out, ev)
		}
	}
	return out, sc.Err()
}

// SortEvents sorts events by time, keeping the file order for equal timestamps.
func SortEvents(evs []Event) {
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].Time.Before(evs[j].Time) })
}
