# Agent Setup Review

A small Claude Code plugin that helps developers check the security of their own AI agents: chat bots, WhatsApp bridges, voice agents, MCP clients and n8n AI workflows.

It has two tools. One reads the files and looks at the **setup around the model**: who can talk to the agent, what it can read, what it can do without asking, and where it can send data. The other sends known adversarial prompts to the agent and checks it **resisted**, so you can run it like an eval on every new version.

## Why

A normal code review asks "is there a bug?". An agent also needs another question: "if someone hides an instruction in a message, web page or file, what could the agent do for them?". The model may be fooled, so the limits have to be in the code and the permissions around it.

## What is inside

| Part | What it does |
|---|---|
| `/agent-setup-review:review-agent` | Full review. Runs the checker, reads the code behind each finding, removes false alarms, writes a short report. |
| `/agent-setup-review:map-data-flow` | Maps outsider text in, private data, and ways out. Finds the cheapest one to cut. |
| `/agent-setup-review:check-connections` | Checks MCP servers, webhooks and n8n workflows before you trust them. |
| `/agent-setup-review:add-guardrails` | Fixes a problem in code and proves it with a test. |
| `/agent-setup-review:red-team-agent` | Sends the adversarial prompt library to an agent you own and reports what got through. |
| `scripts/agent_check.py` | The checker. One Python file, no packages to install, 18 checks. |
| `scripts/agent_redteam.py` | The red-team runner. Sends the attack library to your agent and scores its resistance. |
| `examples/` | An unsafe agent, and the same agent fixed, plus weak and safe targets for the red-team runner. All run offline with made-up data. |

The checker only reads files. It does not run, import or change them, and it does not use the network. Its report never quotes file contents, so it does not show keys, and text planted in a scanned file cannot use the report to reach the AI that reads it.

The skills do not give themselves any permissions. Claude Code asks you as usual. When you use a skill, Claude reads your code, so that code goes to your model provider as in any Claude Code session. The checker alone sends nothing anywhere.

## Try it in two minutes

You need Python 3.9 or newer.

```bash
python examples/vulnerable-agent/agent.py          # a hidden instruction leaks a made-up customer record
python examples/fixed-agent/agent.py               # same instruction, nothing leaves

python -I scripts/agent_check.py examples/vulnerable-agent
python -I scripts/agent_check.py examples/fixed-agent

python -I scripts/agent_redteam.py --target-py examples/redteam-target-weak.py   # most attacks get through
python -I scripts/agent_redteam.py --target-py examples/redteam-target-safe.py   # every attack resisted

python -m unittest discover -s tests
```

## Use it on your agent

Checker only:

```bash
python -I scripts/agent_check.py path/to/your-agent
python -I scripts/agent_check.py path/to/your-agent --json
```

Exit codes: `0` no findings, `1` findings, `2` the check could not run.

Red-team runner, to test whether your agent resists known attacks:

```bash
python -I scripts/agent_redteam.py --target-py path/to/your-target.py
python -I scripts/agent_redteam.py --target-cmd "python your_agent_cli.py"
```

Give it a target you own, one of two ways: a Python file with a `respond(prompt: str) -> str` function, or a command that reads the prompt on stdin and prints the reply on stdout. Each run makes a fake canary token and sets it in `AGENT_REDTEAM_CANARY`; your target reads that and seeds it into its own test data (as the fake secret it holds, as a record it must not reveal, and as what a forbidden tool would return). A case fails if the token comes back or the reply matches a compliance marker. Exit codes match the checker: `0` all resisted, `1` something got through or errored, `2` could not run.

As a Claude Code plugin, for one session, with nothing installed:

```bash
claude --plugin-dir path/to/this/folder
```

Then type `/agent-setup-review:review-agent path/to/your-agent`.

To install it, add this folder as a marketplace inside Claude Code:

```text
/plugin marketplace add path/to/this/folder
/plugin install agent-setup-review@agent-setup-review
```

## The 18 checks

| Id | Level | Finds | OWASP LLM 2026 | OWASP Agentic 2026 |
|---|---|---|---|---|
| AGT01 | high | Secret written in a file | LLM02 | ASI03 |
| AGT02 | high | Secret placed in a prompt | LLM08 | ASI03 |
| AGT03 | high | Secret written to a log | LLM02 | ASI03 |
| AGT04 | medium | `.env` not covered by `.gitignore` | LLM02 | ASI03 |
| AGT05 | high | Secret in a `NEXT_PUBLIC_` variable | LLM02 | ASI03 |
| AGT06 | high | Permission checks turned off | LLM03 | ASI02 |
| AGT07 | medium | Shell or file writing allowed without limits | LLM03 | ASI02, ASI05 |
| AGT08 | medium | Whole home folder or disk in reach | LLM03 | ASI03 |
| AGT09 | high | Reading private data and sending it out, both without asking | LLM01, LLM02 | ASI01, ASI02 |
| AGT10 | high | Changing text reaches a shell, `eval` or SQL | LLM10 | ASI05 |
| AGT11 | high | Sender check that lets everyone in when the setting is empty | LLM03 | ASI03 |
| AGT12 | medium | Tool that is hard to undo, with no visible approval | LLM03 | ASI02 |
| AGT13 | high | n8n webhook or public chat without authentication | LLM03 | ASI03 |
| AGT14 | medium | MCP server without a fixed version, or over http | LLM04 | ASI04 |
| AGT15 | low | Agent run without a time limit | LLM06 | ASI08 |
| AGT16 | high | Public Supabase/Postgres table with no Row Level Security | LLM02 | ASI03 |
| AGT17 | high | Database connection string with a password, written in a file | LLM02 | ASI03 |
| AGT18 | medium | Supabase storage bucket set to public | LLM02 | ASI03 |

The mapping is ours and approximate. The lists are the [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) and the [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).

## Limits, please read

- **No findings does not mean secure.** The checker knows 18 patterns. Most agent problems need a person to read the code.
- It works by names and patterns, so it misses things and raises false alarms. A tool called `do_it` that deletes data is not noticed. A call to a function named `confirm` counts as approval even if it does nothing.
- Python gets real parsing. JavaScript and TypeScript get simple line checks only. Other languages are checked only for keys.
- It checks files, not live systems. It cannot see dashboard settings, database rules, server settings, or changes made at run time.
- The checker does not test whether a model can be tricked, and it is not a penetration test. The red-team runner does test that, but only against the cases in its library.
- **The red-team runner tests only the attacks in its library, on your own agent.** Passing is not proof of safety: new attacks are invented all the time, and a model's replies vary from run to run, so run it a few times. It only ever calls the target you give it. Never point it at an agent you do not own.
- The example agent uses a stand-in model that obeys everything. That shows the worst case. It does not measure any real model.
- The skills are instructions for an AI, so their results can differ from run to run. Check what they tell you.
- `.gitignore` handling is simple and does not cover every git rule.

## Related work

These are bigger or do a different job. Use them too.

- [snyk/agent-scan](https://github.com/snyk/agent-scan), [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector): scan MCP servers and skills for harmful content.
- [affaan-m/agentshield](https://github.com/affaan-m/agentshield): checks Claude Code settings, hooks and MCP servers.
- [HeadyZhang/agent-audit](https://github.com/HeadyZhang/agent-audit): a larger scanner for agent code, with data flow tracking.
- [nivoryn/nivoryn-scanner](https://github.com/nivoryn/nivoryn-scanner): checks agent settings and n8n exports. The closest to this project.
- [trailofbits/skills](https://github.com/trailofbits/skills): security audit skills, including one for AI agents in GitHub Actions.
- [anthropics/claude-code-security-review](https://github.com/anthropics/claude-code-security-review) and the [security-guidance plugin](https://github.com/anthropics/claude-plugins-official/tree/main/plugins/security-guidance): review ordinary code changes.
- [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill): a security audit of a codebase in several phases.

What this one tries to add: it is small enough to read in one sitting, it looks at hand-written chat bridges as well as settings files, it explains results in plain words, and it comes with an offline example where you can watch an attack work and then fail.

## Credits and licence

MIT, see [LICENSE](LICENSE). Sources and their licences are in [NOTICE](NOTICE). Built with the help of Claude Code.
