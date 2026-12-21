// Package f2b reads fail2ban state and logs and explains bans.
package f2b

import (
	"context"
	"io"
	"time"
)

// EventKind is the type of a fail2ban log event.
type EventKind string

const (
	EventFound       EventKind = "Found"
	EventBan         EventKind = "Ban"
	EventRestoreBan  EventKind = "Restore Ban"
	EventIncreaseBan EventKind = "Increase Ban"
	EventUnban       EventKind = "Unban"
	EventIgnore      EventKind = "Ignore"
)

// IsBan reports whether the event put an IP into a jail.
func (k EventKind) IsBan() bool {
	return k == EventBan || k == EventRestoreBan || k == EventIncreaseBan
}

// Event is one relevant line of the fail2ban log.
type Event struct {
	Time  time.Time `json:"time"`
	Jail  string    `json:"jail"`
	Kind  EventKind `json:"kind"`
	IP    string    `json:"ip"`
	Extra string    `json:"extra,omitempty"`
	Raw   string    `json:"-"`
}

// JailInfo is the configuration and live state of a jail.
type JailInfo struct {
	Name           string        `json:"name"`
	MaxRetry       int           `json:"maxretry"`
	FindTime       time.Duration `json:"findtime"`
	BanTime        time.Duration `json:"bantime"` // negative means permanent
	LogPaths       []string      `json:"logpaths,omitempty"`
	JournalMatches string        `json:"journal_matches,omitempty"`
	Banned         []string      `json:"banned"`
	TotalFailed    int           `json:"total_failed"`
	TotalBanned    int           `json:"total_banned"`
}

// EvidenceLine is a raw line from a monitored log that mentions an IP.
type EvidenceLine struct {
	Source string `json:"source"`
	Line   string `json:"line"`
}

// Source abstracts where banlens gets its data from (a real fail2ban or the demo).
type Source interface {
	// Jails returns all jails with their config and currently banned IPs.
	Jails(ctx context.Context) ([]JailInfo, error)
	// Fail2banLog returns readers for the fail2ban log, oldest first (rotated files included).
	Fail2banLog(ctx context.Context) ([]io.ReadCloser, error)
	// Evidence returns raw lines from the jail's monitored logs that mention ip, newest last.
	Evidence(ctx context.Context, jail JailInfo, ip string, max int) ([]EvidenceLine, error)
	// Unban removes ip from jail.
	Unban(ctx context.Context, jail, ip string) error
}
