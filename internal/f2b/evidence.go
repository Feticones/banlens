package f2b

import (
	"bufio"
	"io"
	"regexp"
	"strings"
)

// ipMatcher returns a regexp that finds ip as a whole token (so 1.2.3.4 does not match 11.2.3.45).
func ipMatcher(ip string) *regexp.Regexp {
	q := regexp.QuoteMeta(ip)
	if strings.Contains(ip, ":") { // IPv6
		return regexp.MustCompile(`(?i)(?:^|[^0-9a-f:])` + q + `(?:$|[^0-9a-f:])`)
	}
	return regexp.MustCompile(`(?:^|[^0-9.])` + q + `(?:$|[^0-9.])`)
}

// ScanEvidence returns up to max of the last lines in r that mention ip.
func ScanEvidence(r io.Reader, source, ip string, max int) ([]EvidenceLine, error) {
	re := ipMatcher(ip)
	ring := make([]EvidenceLine, 0, max)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if !strings.Contains(line, ip) && !strings.Contains(strings.ToLower(line), strings.ToLower(ip)) {
			continue // cheap pre-filter
		}
		if !re.MatchString(line) {
			continue
		}
		if len(ring) == max {
			copy(ring, ring[1:])
			ring = ring[:max-1]
		}
		ring = append(ring, EvidenceLine{Source: source, Line: line})
	}
	return ring, sc.Err()
}
