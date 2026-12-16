# redteam — AI-powered red team framework

Lightweight exploitation/recon framework with an LLM in the loop, built for
**authorized** penetration testing. Pure Python (requests + rich), no nmap
required. The AI brain defaults to the local `pi` CLI (zero config on this
machine) and can use any OpenAI-compatible endpoint instead.

> Only run this against targets you have explicit written authorization to test.

## Quick start

```bash
git clone https://github.com/DeesAmps/redteam.git && cd redteam
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

./rt scan 10.10.10.5                 # recon: ports + banners + HTTP/TLS fingerprinting
./rt scan 10.10.10.0/24 --ports 1-1024
./rt hunt 10.10.10.5 --budget 15     # AI autonomously drives the assessment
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
| `hunt <target>` | Autonomous AI loop: the LLM chooses actions (portscan/banner/http/tls) from a whitelist, sees results, and iterates until `done` or `--budget` steps. |
| `ask "..."` | One-shot LLM question; `--target` injects stored findings as context. |
| `findings` | List findings from SQLite store (`--target`, `--severity` filters). |
| `report` | Markdown/JSON report; `--ai` adds an LLM-written assessment. |
| `listen <port>` | Reverse-shell listener; saves captured output with `--save`. |
| `runs` | History of scan/hunt runs. |

## How the AI part works

- `redteam/ai/llm.py` — backend abstraction.
  - **default (`pi`)**: shells out to `pi -p --no-session`, using whatever
    provider/model pi is configured with. No API keys.
  - **openai-compatible**: set `RT_LLM_BACKEND=openai`,
    `RT_OPENAI_BASE_URL`, `RT_OPENAI_API_KEY`, optionally `RT_LLM_MODEL`.
- `redteam/ai/agent.py` — the hunt loop. The model must reply with a single
  JSON action from a fixed whitelist (`portscan`, `banner`, `http`, `tls`,
  `note`, `done`). Everything it can do is registered code — it can't run
  arbitrary shell commands. Each step's action + result is stored in the
  `observations` table for auditability.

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
  ai/agent.py       # autonomous hunt loop
  report.py         # markdown/json reports
```

## Config

Env vars (`RT_*`) override `~/.config/redteam/config.json`:

```json
{
  "llm_backend": "pi",
  "llm_model": "qwen4-cyber",
  "openai_base_url": "https://api.openai.com/v1",
  "openai_api_key": "sk-..."
}
```

## Extending

- New recon module: add a function in `modules/` that takes
  `(host, store, ...)` and calls `store.add_finding(...)`; wire it into
  `cli.py` and (optionally) the agent action whitelist in `ai/agent.py`.
- New exploit: add to `exploit/`; keep anything interactive behind an
  explicit CLI subcommand.
