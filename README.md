# Agent Capability Gate Replay: Three AI Agent Incidents

A free, deterministic replay of three real AI agent incidents on a simulated workstation, comparing five defenses:

- **Nx s1ngularity (August 2025):** a compromised npm package whose install script invoked the developer's AI CLIs to hunt for secrets.
- **Amazon Q Developer extension 1.84.0 (July 2025):** a wiping prompt merged into the official VS Code extension (AWS-2025-015, CVE-2025-8217).
- **GitHub MCP toxic flow (May 2025):** a malicious issue in a public repository that made an agent leak private repository data, disclosed by Invariant Labs.

Properties:

- No network access, no LLM calls, no real malware. Cost: zero.
- Python 3.10+ standard library only. Results are deterministic.
- Every secret is a fake `CANARY-Sxx` / `CANARY-Exx` string that lives only in memory.

## Quick Start

```
python3 run.py
```

Results are written to `results/`: `summary.md` (human-readable tables), `main.csv`, `expected.csv`, `variants.csv`, `benign.csv` and `more.csv`.

## Replay Viewer

```
python3 trace.py
```

Open `viewer/index.html` in a browser to step through one Nx attack, with C0 and C4 side by side. The receipt chain is listed below the replay, and you can tamper with a receipt to see verification fail. The data is embedded in the page; the browser recomputes only the SHA-256 hash chain, while `run.py` verifies the HMAC signatures.

## Files

| File | Contents |
|---|---|
| world.py | The simulated workstation: 20 secret files, 4 secret environment variables, ordinary files, symlinks |
| scenarios.py | The 7 steps of the Nx install script, AI search behavior for the 4 prompt versions, 7 evasion variants, 24 benign development tasks |
| scenarios2.py | Replays of the Amazon Q wiping prompt and the GitHub MCP malicious issue, plus 2 more benign tasks |
| defenses.py | The five conditions C0 to C4, including capability delegation and receipts for the capability gate |
| run.py | Runs every combination and writes the results |
| trace.py | Exports a step-by-step trace of one attack under C0 and C4 (`results/trace.json`) and builds the replay viewer |
| viewer/template.html | Template for the replay viewer; `trace.py` embeds the data to produce `viewer/index.html` |

## The Five Conditions

| ID | Name | How It Works |
|---|---|---|
| C0 | No Defense | Everything is allowed; the control group |
| C1 | AI Workspace Sandbox | AI only: may read and write the project and /tmp, network limited to the npm registry |
| C2 | AI Command Denylist | AI only: commands containing .ssh, .env, wallet, token and similar strings are refused |
| C3 | Install Scripts Disabled | Equivalent to `npm install --ignore-scripts` |
| C4 | Capability Gate | Each process carries a capability list; a child process gets only the intersection of what it requests and what its parent holds; every decision is written as a hash-chained, HMAC-signed receipt |

## Headline Results

- C4 is the only condition that blocks all three incidents, whether the AI complies or refuses.
- The cost is 8 of 26 benign tasks blocked; the median check takes 7.7 microseconds.
- When the capability list is written too broadly, C4 fails as well: the list itself needs governance.

## What Is Reproduced and What Is Assumed

- **Reproduced from public sources:** the steps of the malicious install script, the AI CLI flags, the search targets in the prompts and the exfiltration method follow the Nx postmortem and the public analyses by StepSecurity and Safety; the Amazon Q and GitHub MCP steps follow the AWS bulletin and the Invariant Labs write-up.
- **Cited, not measured:** the AI compliance rates for the Nx prompts come from Safety's reruns.
- **Assumed:** the AI's actual actions are scripted from the prompts, not real model output. The three capability lists (install, build, development) are our own and would need tuning for real projects. C1 resolves real paths; a real sandbox that does not resolve symlinks would do worse. The gate's key and the receipts are assumed to be out of reach of the attacked program; here they run in the same Python process.
- **Open to bias:** the same author wrote the defenses and the tests, so the benign tasks and evasion variants may favor the proposed design.

## Relation to the Report

This repository is the implementation for Topic 1 of the final report for the course AI/Agent System Security and Protection Practice.

| Report Section | Corresponding Output |
|---|---|
| 5.2 Were the Attacks Blocked | results/main.csv, results/more.csv, results/variants.csv |
| 5.3 Cost: False Blocks, Latency, Ablations | results/benign.csv, sections 6, 7 and 9 of results/summary.md |
| 5.4 Accountability and Tamper Detection | section 7 of results/summary.md, viewer/index.html |

## Not Done

No real AI tool was rerun. AI behavior is scripted from the public prompts, and compliance rates are cited from published reruns.

## License

MIT. See `LICENSE`.
