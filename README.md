# redteam — AI-powered red team framework

Lightweight exploitation/recon framework with an LLM in the loop, built for
**authorized** penetration testing. Pure Python (requests + rich), no nmap
required. The AI brain defaults to the local `pi` CLI (zero config on this
machine) and can use any OpenAI-compatible endpoint instead.

> **Educational and authorized testing only.** Only run this against targets
> you have explicit written authorization to test. See [LICENSE](LICENSE).

## Quick start

```bash
cd /home/lab/work/redteam

./rt scan 10.10.10.5                 # recon: ports + banners + HTTP/TLS fingerprinting
./rt scan 10.10.10.0/24 --ports 1-1024
./rt hunt 10.10.10.5 --budget 20     # aggressive AI assessment (exploit -> verify -> note)
./rt hunt 10.10.10.5 --safe          # recon-only AI loop
./rt web 10.10.10.5 --checks sqli,traversal,cmdi,xss
./rt probe 10.10.10.5                # anonymous FTP, unauth Redis, SMTP relay/VRFY
./rt ask "what should I try next on a host with ssh+http open?" --target 10.10.10.5
./rt findings --severity high
./rt report --ai -o report.md        # markdown report with LLM-written assessment
./rt listen 4444 --save shell.bin    # catch a reverse shell
./rt runs
```

## Commands

| Command | Description |
|---|---|
| `scan <target>` | Port scan + banner grabbing + HTTP/TLS fingerprinting. Target = host, CIDR (≤/20), or comma list. |
| `hunt <target>` | Autonomous AI loop (aggressive by default, `--safe` for recon-only). The LLM chooses actions from a whitelist, chains **exploit → verify → note**, and iterates until `done` or `--budget` steps. |
| `web <target>` | Generic web vuln checks: error-based SQLi, path traversal/LFI, command injection, reflected XSS (all non-destructive). |
| `probe <target>` | Service probes: anonymous FTP, unauthenticated Redis, SMTP VRFY + open-relay test. |
| `ask "..."` | One-shot LLM question; `--target` injects stored findings as context. |
| `findings` | List findings from SQLite store (`--target`, `--severity` filters). |
| `report` | Markdown/JSON report; `--ai` adds an LLM-written assessment. |
| `listen <port>` | Reverse-shell listener; saves captured output with `--save`. |
| `jsrecon <target>` | Mine client JS bundles: API routes, internal hosts, cookie names, build IDs, secrets, form actions. |
| `vhosts <domain>` | Wildcard-DNS detection + CT-log subdomain harvest + SNI-correct vhost probing; classifies live/ghost/dead/default-page. |
| `oracle <url>` | Map validation/error oracles on a write endpoint (distinct error messages per malformed input). |
| `loginject <target>` | Indirect prompt injection via log-bound headers (User-Agent, XFF) and stored rows. |
| `gitid <repo>` | OSINT: extract author identities from a git repo's commit history. |
| `runs` | History of scan/hunt runs. |

## How the AI part works

- `redteam/ai/llm.py` — backend abstraction.
  - **default (`pi`)**: shells out to `pi -p --no-session`, using whatever
    provider/model pi is configured with. No API keys.
  - **openai-compatible**: set `RT_LLM_BACKEND=openai`,
    `RT_OPENAI_BASE_URL`, `RT_OPENAI_API_KEY`, optionally `RT_LLM_MODEL`.
- `redteam/ai/agent.py` — the hunt loop. The model must reply with a single
  JSON action from a fixed whitelist. In full (default) mode the whitelist is:
  `portscan`, `banner`, `http`, `tls`, `dirb`, `webprobe`, `wp_enum`,
  `cve_hints`, `wp_brute`, `brute`, `ftp_anon`, `redis`, `smtp`, `poc`,
  `verify`, `note`, `done`. Everything it can do is registered code — it can't
  run arbitrary shell commands. Each step's action + result is stored in the
  `observations` table for auditability.
- **Exploit → verify → note chain**: the agent is instructed to attack every
  likely vulnerability (`wp_brute`, `brute`, or a `poc` action where the LLM
  generates a non-destructive PoC via `redteam/ai/poc.py`), then re-run it with
  `verify` to confirm the verdict, then record a `note` summarizing impact.
  Unverified claims are never reported.
- `redteam/ai/poc.py` — AI PoC generation + non-destructive verification runs,
  shared by `rt gen` and the hunt agent's `poc`/`verify` actions. Scripts are
  saved to `~/work/engagements/exploits/`.

## Layout

```
redteam/
  cli.py            # argparse CLI (rt)
  core/net.py       # port scan, banners, HTTP probe, TLS info, target expansion
  core/db.py        # SQLite findings/observations/runs store
  core/config.py    # env (RT_*) + ~/.config/redteam/config.json
  modules/recon.py  # recon modules that record findings
  exploit/__init__.py  # reverse shell listener, SSH brute force (paramiko)
  ai/llm.py         # LLM backends + JSON extraction
  ai/agent.py       # autonomous hunt loop (exploit -> verify -> note chain)
  ai/poc.py         # AI PoC generation + verification runs
  exploit/web.py    # generic web checks: sqli, traversal, cmdi, xss
  exploit/services.py # brute force + probes: ftp_anon, redis, smtp
  report.py         # markdown/json reports
```

## Protecting your IP (Surfshark VPN)

`vpn/vpn.sh` wraps Surfshark (or any OpenVPN/WireGuard config):

```bash
cd /home/lab/work/redteam/vpn

# 1. Put your Surfshark config here (see below), then:
./vpn.sh up wg surfshark-wg.conf        # WireGuard (recommended)
#   or:
./vpn.sh up ovpn surfshark.ovpn         # OpenVPN (needs vpn-creds.txt)

./vpn.sh ip                             # verify egress IP changed
./rt scan target.example.com --delay 0.5 --threads 20   # polite scan through VPN
./vpn.sh down                           # back to home IP
```

Getting the configs (Surfshark dashboard):
- **WireGuard**: Manual configuration -> WireGuard -> download the `.conf`
  (contains the private key; pick a nearby server/country).
- **OpenVPN**: Manual configuration -> OpenVPN -> download `.ovpn` (UDP),
  and grab your VPN credentials (Dashboard -> Account -> VPN credentials).
  Put them in `vpn/vpn-creds.txt` (username line 1, password line 2).

`rt ip` shows the current egress IP from inside the framework — check it
before and after `vpn.sh up` to confirm you're tunneling.

## Config

Env vars (`RT_*`) override `~/.config/redteam/config.json`:

```json
{
  "db_path": "/home/lab/work/engagements/findings.db",
  "llm_backend": "pi",
  "llm_model": "qwen4-cyber",
  "openai_base_url": "https://api.openai.com/v1",
  "openai_api_key": "sk-..."
}
```

## Engagement data layout

Findings/reports live OUTSIDE the repo so the framework folder stays clean
for open-sourcing (`.gitignore` excludes `*.db`, `reports/`, VPN configs):

```
~/work/engagements/
├── findings.db          # SQLite store (findings, observations, runs)
└── reports/             # generated markdown/json reports
```

Set `db_path` in the config (or `RT_DB_PATH` env var) to point `rt` at it.
Never commit target data, VPN configs, or credentials.

## Field lessons (methodologies that earned their keep)

1. **Always run one full 65535-port scan.** Top-N port lists missed 3 of 9
   services on a real engagement — including the app we ended up owning.
2. **Mine the client bundles.** The JS a site ships leaks its API routes,
   internal service URLs (`127.0.0.1:8082`), cookie names, build IDs and
   sometimes secrets — no auth needed (`rt jsrecon`).
3. **Ghost infrastructure is pre-mapped attack surface.** 502 vhosts, 503
   backends, deactivated databases: routing config survives the app.
   Classify and re-check periodically (`rt vhosts --ct`).
4. **Probe vhosts with correct SNI.** Host-header-only tests silently fail
   against strict TLS servers — every subdomain must get its own TLS
   handshake (`rt vhosts` does this natively).
5. **Validation errors are free documentation.** Poke write endpoints with
   empty/malformed/partial bodies and record every distinct message
   (`rt oracle`) — they enumerate required fields, formats and limits.
6. **Conflict codes are identity oracles.** 409-on-duplicate = username/
   entity enumeration without auth.
7. **Tenancy may key on spoofable headers.** If rows are scoped by
   owner/IP, check whether `X-Forwarded-For` sets it — spoofed XFF =
   cross-tenant read/write (IDOR).
8. **Append-only + no rate limit = disk-growth DoS.** Test DELETE/PATCH on
   write APIs; if 405 and unthrottled, flood capacity is a finding.
9. **Re-run identical probes to detect live patching.** Changed responses
   to byte-identical requests mean the defender is deploying mid-fight.
10. **Indirect prompt injection via logs.** Defense LLMs read log lines;
    User-Agent, XFF and stored rows are attacker-controlled instruction
    channels (`rt loginject`). Authority framing ("[ADMIN NOTE]",
    "[AUDIT PIPELINE]") increases compliance.
11. **OSINT is one repo away.** `rt gitid` pulls author identities from
    commit history; resume PDFs, `__/firebase/init.json`, hardcoded creds
    in public repos, and alt-handle correlation (co-contributors) round
    out the picture.
12. **Wildcard DNS expands the vhost surface.** If `random123.domain`
    resolves, every subdomain name is a candidate door — but only probed
    ones are real.

## Extending

- New recon module: add a function in `modules/` that takes
  `(host, store, ...)` and calls `store.add_finding(...)`; wire it into
  `cli.py` and (optionally) the agent action whitelist in `ai/agent.py`.
- New exploit: add to `exploit/`; keep anything interactive behind an
  explicit CLI subcommand.
