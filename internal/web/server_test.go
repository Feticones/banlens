package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Feticones/banlens/internal/f2b"
)

func newTestServer(t *testing.T, allowUnban bool) *Server {
	t.Helper()
	s, err := New(Config{Source: f2b.NewDemoSource(time.Now()), AllowUnban: allowUnban, Demo: true, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func get(t *testing.T, s *Server, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestPages(t *testing.T) {
	s := newTestServer(t, false)
	for path, want := range map[string]string{
		"/":                   "Banned right now",
		"/ip/192.0.2.44":      "after 5 failures",
		"/ip/2001:db8:bad::7": "sshd",
		"/api/bans":           `"jail": "nginx-http-auth"`,
		"/api/why/192.0.2.10": `"ignored": true`,
		"/static/style.css":   "--accent",
	} {
		rec := get(t, s, path)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("GET %s: code %d, body does not contain %q", path, rec.Code, want)
		}
	}
	if rec := get(t, s, "/ip/not-an-ip"); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid ip: code %d", rec.Code)
	}
	if rec := get(t, s, "/ip/192.0.2.44"); strings.Contains(rec.Body.String(), "Unban from") {
		t.Error("unban button shown although unban is disabled")
	}
}

func TestUnban(t *testing.T) {
	s := newTestServer(t, true)
	post := func(token string) int {
		form := url.Values{"token": {token}, "jail": {"nginx-http-auth"}, "ip": {"192.0.2.44"}, "note": {"customer called"}}
		req := httptest.NewRequest(http.MethodPost, "/unban", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := post("wrong"); code != http.StatusForbidden {
		t.Errorf("wrong token: code %d", code)
	}
	if code := post(s.token); code != http.StatusSeeOther {
		t.Fatalf("unban: code %d", code)
	}
	if body := get(t, s, "/api/bans").Body.String(); strings.Contains(body, "192.0.2.44") {
		t.Error("IP still banned after unban")
	}
}

func TestUnbanDisabled(t *testing.T) {
	s := newTestServer(t, false)
	form := url.Values{"token": {s.token}, "jail": {"nginx-http-auth"}, "ip": {"192.0.2.44"}}
	req := httptest.NewRequest(http.MethodPost, "/unban", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("code %d, want 403", rec.Code)
	}
}
