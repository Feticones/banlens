package f2b

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ClientSource talks to a real fail2ban via fail2ban-client and reads log files from disk.
type ClientSource struct {
	ClientPath string // path to fail2ban-client
	LogPath    string // path to fail2ban.log
	Timeout    time.Duration
}

// NewClientSource returns a source with sensible defaults.
func NewClientSource(clientPath, logPath string) *ClientSource {
	if clientPath == "" {
		clientPath = "fail2ban-client"
	}
	if logPath == "" {
		logPath = "/var/log/fail2ban.log"
	}
	return &ClientSource{ClientPath: clientPath, LogPath: logPath, Timeout: 10 * time.Second}
}

func (c *ClientSource) run(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.ClientPath, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return "", fmt.Errorf("%s not found. Is fail2ban installed? Use --client to set the path, or try --demo", c.ClientPath)
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		return "", fmt.Errorf("%s %s: %w: %s", c.ClientPath, strings.Join(args, " "), err, msg)
	}
	return stdout.String(), nil
}

// Jails implements Source.
func (c *ClientSource) Jails(ctx context.Context) ([]JailInfo, error) {
	out, err := c.run(ctx, "status")
	if err != nil {
		return nil, err
	}
	names := ParseJailList(out)
	jails := make([]JailInfo, 0, len(names))
	for _, n := range names {
		st, err := c.run(ctx, "status", n)
		if err != nil {
			return nil, err
		}
		j := ParseJailStatus(n, st)
		j.MaxRetry = c.getInt(ctx, n, "maxretry")
		j.FindTime = time.Duration(c.getInt(ctx, n, "findtime")) * time.Second
		j.BanTime = time.Duration(c.getInt(ctx, n, "bantime")) * time.Second
		jails = append(jails, j)
	}
	return jails, nil
}

func (c *ClientSource) getInt(ctx context.Context, jail, key string) int {
	out, err := c.run(ctx, "get", jail, key)
	if err != nil {
		return 0
	}
	v, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		return 0
	}
	return v
}

// ParseJailList parses the output of "fail2ban-client status".
func ParseJailList(out string) []string {
	for _, line := range strings.Split(out, "\n") {
		if i := strings.Index(line, "Jail list:"); i >= 0 {
			var names []string
			for _, n := range strings.Split(line[i+len("Jail list:"):], ",") {
				if n = strings.TrimSpace(n); n != "" {
					names = append(names, n)
				}
			}
			return names
		}
	}
	return nil
}

// ParseJailStatus parses the output of "fail2ban-client status <jail>".
func ParseJailStatus(name, out string) JailInfo {
	j := JailInfo{Name: name}
	for _, line := range strings.Split(out, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimLeft(strings.TrimSpace(key), "|-` ")
		val = strings.TrimSpace(val)
		switch key {
		case "Total failed":
			j.TotalFailed, _ = strconv.Atoi(val)
		case "Total banned":
			j.TotalBanned, _ = strconv.Atoi(val)
		case "Banned IP list":
			j.Banned = strings.Fields(val)
		case "File list":
			j.LogPaths = strings.Fields(val)
		case "Journal matches":
			j.JournalMatches = val
		}
	}
	return j
}

// Fail2banLog implements Source. Rotated files (fail2ban.log.1, .2.gz ...) are included, oldest first.
func (c *ClientSource) Fail2banLog(ctx context.Context) ([]io.ReadCloser, error) {
	paths := rotatedFiles(c.LogPath, 5)
	if len(paths) == 0 {
		return nil, fmt.Errorf("%s not found (set --log)", c.LogPath)
	}
	var out []io.ReadCloser
	for _, p := range paths {
		r, err := openMaybeGzip(p)
		if err != nil {
			for _, o := range out {
				o.Close()
			}
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// Evidence implements Source.
func (c *ClientSource) Evidence(ctx context.Context, j JailInfo, ip string, max int) ([]EvidenceLine, error) {
	if net.ParseIP(ip) == nil {
		return nil, fmt.Errorf("invalid ip %q", ip)
	}
	var all []EvidenceLine
	for _, base := range j.LogPaths {
		for _, p := range rotatedFiles(base, 1) {
			r, err := openMaybeGzip(p)
			if err != nil {
				all = append(all, EvidenceLine{Source: p, Line: "cannot read: " + err.Error()})
				continue
			}
			ev, err := ScanEvidence(r, p, ip, max)
			r.Close()
			if err != nil {
				return nil, err
			}
			all = append(all, ev...)
		}
	}
	if j.JournalMatches != "" {
		ev, err := c.journalEvidence(ctx, j, ip, max)
		if err != nil {
			all = append(all, EvidenceLine{Source: "journal", Line: "cannot read journal: " + err.Error()})
		} else {
			all = append(all, ev...)
		}
	}
	if len(all) > max {
		all = all[len(all)-max:]
	}
	return all, nil
}

func (c *ClientSource) journalEvidence(ctx context.Context, j JailInfo, ip string, max int) ([]EvidenceLine, error) {
	since := "-1d"
	if j.FindTime > 0 && j.BanTime > 0 {
		since = fmt.Sprintf("-%ds", int((j.FindTime + j.BanTime + time.Hour).Seconds()))
	}
	args := []string{"--no-pager", "-o", "short-iso", "--since", since}
	args = append(args, strings.Fields(j.JournalMatches)...) // "+" between matches means OR for journalctl
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "journalctl", args...).Output()
	if err != nil {
		return nil, err
	}
	return ScanEvidence(bytes.NewReader(out), "journal", ip, max)
}

// Unban implements Source.
func (c *ClientSource) Unban(ctx context.Context, jail, ip string) error {
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("invalid ip %q", ip)
	}
	if strings.ContainsAny(jail, " \t\n/") || jail == "" {
		return errors.New("invalid jail name")
	}
	_, err := c.run(ctx, "set", jail, "unbanip", ip)
	return err
}

// rotatedFiles returns base and up to keep rotated siblings (base.1, base.2.gz ...), oldest first.
func rotatedFiles(base string, keep int) []string {
	type rf struct {
		path string
		n    int
	}
	var found []rf
	if _, err := os.Stat(base); err == nil {
		found = append(found, rf{base, 0})
	}
	matches, _ := filepath.Glob(base + ".*")
	for _, m := range matches {
		suffix := strings.TrimSuffix(strings.TrimPrefix(m, base+"."), ".gz")
		n, err := strconv.Atoi(suffix)
		if err != nil || n < 1 || n > keep {
			continue
		}
		found = append(found, rf{m, n})
	}
	sort.Slice(found, func(i, j int) bool { return found[i].n > found[j].n })
	out := make([]string, len(found))
	for i, f := range found {
		out[i] = f.path
	}
	return out
}

type gzipFile struct {
	*gzip.Reader
	f *os.File
}

func (g gzipFile) Close() error {
	g.Reader.Close()
	return g.f.Close()
}

func openMaybeGzip(path string) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(path, ".gz") {
		return f, nil
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return gzipFile{gz, f}, nil
}
