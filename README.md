# banlens

**See why fail2ban banned someone.**

A customer calls: "I can't log in anymore." You SSH into the server, run `fail2ban-client status`, find the IP in a jail and then start digging through `fail2ban.log`, `auth.log` and nginx logs to figure out what actually happened.

banlens does that digging for you. It shows who is banned, by which jail, which failures led to the ban and the exact log lines behind them. On the command line or in a small web dashboard.

![banlens explaining a ban](docs/why.png)

> Status: early prototype (v0.1). It works, but expect rough edges. Feedback and issues are very welcome.

## Features

- **"Why is this IP banned?"** in one sentence: jail, number of failures, time window, the rule that was hit and when the ban ends
- **Evidence:** the raw lines from the watched logs (files or systemd journal) that mention the IP, with the IP highlighted
- **Timeline** of every Found, Ban, Unban, Restore Ban and Ignore event per jail
- **Recognizes special cases:** IPs on `ignoreip`, bans restored after a fail2ban restart, repeat offenders in `recidive`, IPv6
- **Overview dashboard:** who is banned right now, bans and failures of the last 24 hours, jails with their rules
- **Read only by default.** Unbanning is opt in (`--allow-unban`), needs a note and is written to an audit log
- **Single binary**, no dependencies, no database. Reads `fail2ban-client` and the fail2ban log, including rotated and gzipped files
- **JSON output and API** for scripts and monitoring

## Try it in 30 seconds (no fail2ban needed)

banlens has a built-in demo mode with realistic data:

```bash
git clone https://github.com/Feticones/banlens && cd banlens
go build -o banlens .          # needs Go 1.22 or newer
./banlens serve --demo --allow-unban
# open http://127.0.0.1:9191
```

## Command line

```console
$ sudo banlens bans
IP               JAIL             BANNED            ENDS              FAILURES
192.0.2.44       nginx-http-auth  2026-12-21 11:31  2026-12-21 12:31  5
2001:db8:bad::7  sshd             2026-12-21 11:09  2026-12-21 12:09  5
198.51.100.7     recidive         2026-12-21 09:48  2026-12-28 09:48  3

$ sudo banlens why 192.0.2.44
192.0.2.44  jail nginx-http-auth  BANNED
  Banned by jail "nginx-http-auth" at 2026-12-21 11:31:45 after 5 failures within 2m
  (rule: 5 failures in 10m). The ban ends at 12:31:45.

  Failures that counted:
    2026-12-21 11:29:45  Found
    ...

  Evidence from the watched logs:
    /var/log/nginx/error.log: 2026/12/21 11:29:45 [error] ... user "m.schmidt": password mismatch, client: 192.0.2.44, ...
```

| Command | What it does |
|---|---|
| `banlens bans [--json]` | list currently banned IPs |
| `banlens why <ip> [--jail NAME] [--evidence N] [--json]` | explain why an IP is or was banned |
| `banlens serve [--listen ADDR] [--allow-unban] [--audit-log FILE]` | start the web dashboard |

Common flags: `--demo`, `--log /var/log/fail2ban.log`, `--client fail2ban-client`.

## Running it on a server

banlens talks to fail2ban through `fail2ban-client`, which needs access to the fail2ban socket. On most systems that means running as root.

```bash
go build -o banlens . && sudo install -m 0755 banlens /usr/local/bin/
sudo banlens serve                     # listens on 127.0.0.1:9191, read only
```

Then open it through an SSH tunnel from your machine:

```bash
ssh -L 9191:127.0.0.1:9191 you@server   # then browse to http://127.0.0.1:9191
```

A systemd unit is in [`contrib/banlens.service`](contrib/banlens.service).

### Security

- banlens has **no login yet**. It listens on localhost by default. If you expose it, put it behind a reverse proxy with authentication (or SSO).
- The dashboard is read only unless you start it with `--allow-unban`. Unban forms are protected with a per-process token, and every unban is logged (`--audit-log`).
- Strict security headers (CSP without scripts, no framing). The UI works without JavaScript.

## How it works

1. `fail2ban-client status` and `status <jail>` list the jails, banned IPs and the watched logs (files or journal matches). `get <jail> maxretry|findtime|bantime` gives the rules.
2. The fail2ban log (plus rotated `.1` / `.N.gz` files) is parsed for Found, Ban, Unban, Restore Ban, Increase Ban and Ignore events.
3. For an IP, banlens takes the latest ban, counts the failures inside the `findtime` window before it and searches the jail's logs (or `journalctl`) for lines that contain the IP as a whole token.

## Roadmap

- [ ] Prebuilt binaries and `.deb` packages, Docker image
- [ ] Built-in authentication (basic auth / OIDC)
- [ ] Filter tester: paste or tail log lines and see which `failregex` matches
- [ ] Charts: bans over time, top jails, top networks
- [ ] Hints for false positives (e.g. "this IP is your office, add it to ignoreip")
- [ ] Awareness of `bantime.increment`
- [ ] Multiple servers in one dashboard
- [ ] German translation

Ideas and pull requests are welcome. Please open an issue first for bigger changes.

## Development

```bash
go test ./...
go run . serve --demo --allow-unban
```

No external Go dependencies, only the standard library.

## License

MIT, see [LICENSE](LICENSE). banlens is not affiliated with the fail2ban project.
