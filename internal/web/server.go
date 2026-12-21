// Package web serves the banlens dashboard.
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/Feticones/banlens/internal/f2b"
)

//go:embed templates/*.html static/*
var assets embed.FS

// Config configures the dashboard.
type Config struct {
	Source     f2b.Source
	AllowUnban bool
	AuditLog   string // optional file for unban audit lines
	Demo       bool
	Version    string
	CacheTTL   time.Duration
	Evidence   int
}

// Server is the HTTP handler.
type Server struct {
	cfg   Config
	tmpl  map[string]*template.Template
	token string
	mux   *http.ServeMux

	mu      sync.Mutex
	snap    *f2b.Snapshot
	snapErr error
	snapAt  time.Time
}

// New creates the server.
func New(cfg Config) (*Server, error) {
	if cfg.CacheTTL == 0 {
		cfg.CacheTTL = 5 * time.Second
	}
	if cfg.Evidence == 0 {
		cfg.Evidence = 25
	}
	tok := make([]byte, 16)
	if _, err := rand.Read(tok); err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, token: hex.EncodeToString(tok), tmpl: map[string]*template.Template{}}
	funcs := template.FuncMap{
		"ago":       ago,
		"until":     until,
		"clock":     func(t time.Time) string { return t.Format("15:04:05") },
		"stamp":     func(t time.Time) string { return t.Format("2006-01-02 15:04:05") },
		"dur":       f2b.HumanDuration,
		"highlight": highlight,
		"pathesc":   url.PathEscape,
		"isban":     func(k f2b.EventKind) bool { return k.IsBan() },
		"lower":     func(k f2b.EventKind) string { return strings.ReplaceAll(strings.ToLower(string(k)), " ", "-") },
		"join":      strings.Join,
		"base":      path.Base,
	}
	for _, page := range []string{"index.html", "ip.html", "error.html"} {
		t, err := template.New("").Funcs(funcs).ParseFS(assets, "templates/layout.html", "templates/"+page)
		if err != nil {
			return nil, err
		}
		s.tmpl[page] = t
	}
	static, _ := fs.Sub(assets, "static")
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /ip", s.handleSearch)
	mux.HandleFunc("GET /ip/{ip}", s.handleIP)
	mux.HandleFunc("POST /unban", s.handleUnban)
	mux.HandleFunc("GET /api/bans", s.handleAPIBans)
	mux.HandleFunc("GET /api/why/{ip}", s.handleAPIWhy)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	s.mux = mux
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'none'; img-src 'self' data:")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) snapshot(ctx context.Context, fresh bool) (*f2b.Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !fresh && s.snap != nil && time.Since(s.snapAt) < s.cfg.CacheTTL {
		return s.snap, s.snapErr
	}
	s.snap, s.snapErr = f2b.Load(ctx, s.cfg.Source, time.Local)
	s.snapAt = time.Now()
	return s.snap, s.snapErr
}

type pageBase struct {
	Title      string
	Demo       bool
	Version    string
	AllowUnban bool
	Generated  time.Time
	Flash      string
}

func (s *Server) base(title string, snap *f2b.Snapshot) pageBase {
	b := pageBase{Title: title, Demo: s.cfg.Demo, Version: s.cfg.Version, AllowUnban: s.cfg.AllowUnban}
	if snap != nil {
		b.Generated = snap.Generated
	}
	return b
}

func (s *Server) render(w http.ResponseWriter, page string, status int, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.tmpl[page].ExecuteTemplate(w, "layout", data); err != nil {
		log.Printf("render %s: %v", page, err)
	}
}

func (s *Server) fail(w http.ResponseWriter, status int, msg string) {
	s.render(w, "error.html", status, struct {
		pageBase
		Message string
	}{s.base("Error", nil), msg})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	snap, err := s.snapshot(r.Context(), false)
	if err != nil {
		s.fail(w, http.StatusBadGateway, err.Error())
		return
	}
	s.render(w, "index.html", http.StatusOK, struct {
		pageBase
		Stats  f2b.Stats
		Active []f2b.ActiveBan
		Recent []f2b.Event
		Jails  []f2b.JailInfo
	}{s.base("Overview", snap), snap.Stats(time.Now()), snap.ActiveBans(), snap.RecentBans(15), snap.Jails})
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if net.ParseIP(q) == nil {
		s.fail(w, http.StatusBadRequest, fmt.Sprintf("%q is not a valid IP address.", q))
		return
	}
	http.Redirect(w, r, "/ip/"+url.PathEscape(q), http.StatusSeeOther)
}

func (s *Server) handleIP(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	if net.ParseIP(ip) == nil {
		s.fail(w, http.StatusBadRequest, fmt.Sprintf("%q is not a valid IP address.", ip))
		return
	}
	snap, err := s.snapshot(r.Context(), false)
	if err != nil {
		s.fail(w, http.StatusBadGateway, err.Error())
		return
	}
	b := s.base(ip, snap)
	switch r.URL.Query().Get("done") {
	case "unban":
		b.Flash = "Unbanned. fail2ban will ban the IP again if it keeps failing."
	}
	s.render(w, "ip.html", http.StatusOK, struct {
		pageBase
		IP    string
		Items []f2b.Explanation
		Token string
	}{b, ip, snap.Explain(r.Context(), s.cfg.Source, ip, s.cfg.Evidence), s.token})
}

func (s *Server) handleUnban(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.AllowUnban {
		s.fail(w, http.StatusForbidden, "Unbanning is disabled. Start banlens with --allow-unban to enable it.")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, http.StatusBadRequest, "bad form")
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.PostForm.Get("token")), []byte(s.token)) != 1 {
		s.fail(w, http.StatusForbidden, "Invalid or expired form token. Reload the page and try again.")
		return
	}
	jail, ip, note := r.PostForm.Get("jail"), r.PostForm.Get("ip"), strings.TrimSpace(r.PostForm.Get("note"))
	snap, err := s.snapshot(r.Context(), true)
	if err != nil {
		s.fail(w, http.StatusBadGateway, err.Error())
		return
	}
	if _, ok := snap.Jail(jail); !ok || net.ParseIP(ip) == nil {
		s.fail(w, http.StatusBadRequest, "unknown jail or invalid IP")
		return
	}
	if err := s.cfg.Source.Unban(r.Context(), jail, ip); err != nil {
		s.fail(w, http.StatusBadGateway, err.Error())
		return
	}
	s.audit(r, jail, ip, note)
	s.snapshot(r.Context(), true)
	http.Redirect(w, r, "/ip/"+url.PathEscape(ip)+"?done=unban", http.StatusSeeOther)
}

func (s *Server) audit(r *http.Request, jail, ip, note string) {
	note = strings.NewReplacer("\n", " ", "\r", " ").Replace(note)
	line := fmt.Sprintf("%s unban jail=%s ip=%s by=%s note=%q", time.Now().Format(time.RFC3339), jail, ip, r.RemoteAddr, note)
	log.Println(line)
	if s.cfg.AuditLog == "" {
		return
	}
	f, err := os.OpenFile(s.cfg.AuditLog, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		log.Printf("audit log: %v", err)
		return
	}
	defer f.Close()
	fmt.Fprintln(f, line)
}

func (s *Server) handleAPIBans(w http.ResponseWriter, r *http.Request) {
	snap, err := s.snapshot(r.Context(), false)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, snap.ActiveBans())
}

func (s *Server) handleAPIWhy(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	if net.ParseIP(ip) == nil {
		http.Error(w, "invalid ip", http.StatusBadRequest)
		return
	}
	snap, err := s.snapshot(r.Context(), false)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, snap.Explain(r.Context(), s.cfg.Source, ip, s.cfg.Evidence))
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

func highlight(line, ip string) template.HTML {
	esc := html.EscapeString(line)
	return template.HTML(strings.ReplaceAll(esc, ip, "<mark>"+ip+"</mark>"))
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	return f2b.HumanDuration(time.Since(t).Truncate(time.Minute)) + " ago"
}

func until(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	d := time.Until(t)
	if d <= 0 {
		return "now"
	}
	if d < time.Minute {
		return "in <1m"
	}
	return "in " + f2b.HumanDuration(d.Truncate(time.Minute))
}
