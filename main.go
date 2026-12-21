// banlens explains fail2ban bans: who is banned, by which jail, and exactly why.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Feticones/banlens/internal/f2b"
	"github.com/Feticones/banlens/internal/web"
)

var version = "dev"

const usage = `banlens explains fail2ban bans.

Usage:
  banlens bans            list currently banned IPs
  banlens why <ip>        explain why an IP is (or was) banned
  banlens serve           start the web dashboard
  banlens version         print the version

Common flags:
  --demo                  use built-in demo data instead of a real fail2ban
  --log PATH              fail2ban log file (default /var/log/fail2ban.log)
  --client PATH           fail2ban-client binary (default fail2ban-client)

Run "banlens <command> -h" for the flags of a command.
`

type common struct {
	demo   bool
	log    string
	client string
}

func (c *common) register(fs *flag.FlagSet) {
	fs.BoolVar(&c.demo, "demo", false, "use built-in demo data instead of a real fail2ban")
	fs.StringVar(&c.log, "log", "/var/log/fail2ban.log", "fail2ban log file")
	fs.StringVar(&c.client, "client", "fail2ban-client", "fail2ban-client binary")
}

func (c *common) source() f2b.Source {
	if c.demo {
		return f2b.NewDemoSource(time.Now())
	}
	return f2b.NewClientSource(c.client, c.log)
}

// parseInterspersed allows flags before and after one positional argument.
func parseInterspersed(fs *flag.FlagSet, args []string) (string, error) {
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() == 0 {
		return "", nil
	}
	pos := fs.Arg(0)
	if err := fs.Parse(fs.Args()[1:]); err != nil {
		return "", err
	}
	if fs.NArg() > 0 {
		return "", fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	return pos, nil
}

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "bans", "list", "ls":
		err = cmdBans(ctx, args)
	case "why", "explain":
		err = cmdWhy(ctx, args)
	case "serve", "web":
		err = cmdServe(ctx, args)
	case "version", "--version", "-v":
		fmt.Println("banlens", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "banlens:", err)
		}
		os.Exit(1)
	}
}

func cmdBans(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("bans", flag.ContinueOnError)
	var c common
	c.register(fs)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	snap, err := f2b.Load(ctx, c.source(), time.Local)
	if err != nil {
		return err
	}
	bans := snap.ActiveBans()
	if *asJSON {
		return printJSON(os.Stdout, bans)
	}
	if len(bans) == 0 {
		fmt.Println("Nobody is banned right now.")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "IP\tJAIL\tBANNED\tENDS\tFAILURES")
	for _, b := range bans {
		since, ends := "?", "?"
		if !b.Since.IsZero() {
			since = b.Since.Format("2006-01-02 15:04")
		}
		if !b.Until.IsZero() {
			ends = b.Until.Format("2006-01-02 15:04")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\n", b.IP, b.Jail, since, ends, b.Failures)
	}
	tw.Flush()
	fmt.Printf("\nRun \"banlens why <ip>\" to see why an IP was banned.\n")
	return nil
}

func cmdWhy(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("why", flag.ContinueOnError)
	var c common
	c.register(fs)
	asJSON := fs.Bool("json", false, "print JSON")
	jail := fs.String("jail", "", "only explain this jail")
	n := fs.Int("evidence", 10, "max evidence lines per jail (0 to skip reading logs)")
	ip, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("usage: banlens why <ip> (got %q)", ip)
	}
	src := c.source()
	snap, err := f2b.Load(ctx, src, time.Local)
	if err != nil {
		return err
	}
	items := snap.Explain(ctx, src, ip, *n)
	if *jail != "" {
		var keep []f2b.Explanation
		for _, it := range items {
			if it.Jail.Name == *jail {
				keep = append(keep, it)
			}
		}
		items = keep
	}
	if *asJSON {
		return printJSON(os.Stdout, items)
	}
	if len(items) == 0 {
		fmt.Printf("fail2ban has no record of %s in the available logs.\n", ip)
		return nil
	}
	col := newColors(os.Stdout)
	for i, it := range items {
		if i > 0 {
			fmt.Println()
		}
		state := col.green("not banned")
		switch {
		case it.Banned:
			state = col.red("BANNED")
		case it.Ignored:
			state = col.yellow("ignored")
		}
		fmt.Printf("%s  jail %s  %s\n", col.bold(ip), col.blue(it.Jail.Name), state)
		fmt.Printf("  %s\n", it.Summary)
		if len(it.Failures) > 0 {
			fmt.Println(col.dim("\n  Failures that counted:"))
			for _, f := range it.Failures {
				fmt.Printf("    %s  %s\n", f.Time.Format("2006-01-02 15:04:05"), f.Kind)
			}
		}
		if len(it.Evidence) > 0 {
			fmt.Println(col.dim("\n  Evidence from the watched logs:"))
			for _, e := range it.Evidence {
				fmt.Printf("    %s %s\n", col.dim(e.Source+":"), strings.ReplaceAll(e.Line, ip, col.yellow(ip)))
			}
		}
	}
	return nil
}

func cmdServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	var c common
	c.register(fs)
	listen := fs.String("listen", "127.0.0.1:9191", "address to listen on")
	allowUnban := fs.Bool("allow-unban", false, "enable the unban button (off by default: read only)")
	audit := fs.String("audit-log", "", "append unban actions to this file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	srv, err := web.New(web.Config{
		Source: c.source(), AllowUnban: *allowUnban, AuditLog: *audit, Demo: c.demo, Version: version,
	})
	if err != nil {
		return err
	}
	if host, _, _ := net.SplitHostPort(*listen); host != "127.0.0.1" && host != "localhost" && host != "::1" {
		log.Printf("warning: listening on %s. banlens has no login yet, put it behind a reverse proxy with authentication or use an SSH tunnel.", *listen)
	}
	hs := &http.Server{Addr: *listen, Handler: srv, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sh, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		hs.Shutdown(sh)
	}()
	mode := "read only"
	if *allowUnban {
		mode = "unban enabled"
	}
	log.Printf("banlens %s listening on http://%s (%s)", version, *listen, mode)
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

type colors struct{ on bool }

func newColors(f *os.File) colors {
	if os.Getenv("NO_COLOR") != "" {
		return colors{}
	}
	st, err := f.Stat()
	return colors{on: err == nil && st.Mode()&os.ModeCharDevice != 0}
}

func (c colors) wrap(code, s string) string {
	if !c.on {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}
func (c colors) bold(s string) string   { return c.wrap("1", s) }
func (c colors) dim(s string) string    { return c.wrap("2", s) }
func (c colors) red(s string) string    { return c.wrap("1;31", s) }
func (c colors) green(s string) string  { return c.wrap("32", s) }
func (c colors) yellow(s string) string { return c.wrap("33", s) }
func (c colors) blue(s string) string   { return c.wrap("34", s) }
