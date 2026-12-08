# Autonomous Self-Healing AI Agent (Local LLM + Telemetry + Safety Guardrails)

A single-file, zero-cloud autonomous Site Reliability Engineering (SRE) and endpoint remediation agent built with **Python**, **Ollama (`qwen2.5-coder:7b`)**, **DuckDuckGo Web Search**, and **SQLite**.

It continuously monitors Windows and Linux hosts for application crashes (`STATUS_ACCESS_VIOLATION` / `0xc0000005`), Crashpad dumps, hardware degradation, and memory pressure—then researches fixes, generates self-verifying PowerShell/Bash scripts locally, enforces static safety guardrails, and logs every step to a live web dashboard.

---

## Architecture

```text
+-----------------------+      +-----------------------+      +-------------------------+
|   SystemObserver      | ---> |    WebResearcher      | ---> |   ScriptSynthesizer     |
| (WinEvent / Crashpad  |      | (Live DuckDuckGo      |      | (Local Ollama LLM       |
|  / Disk / RAM)        |      |  Error Enrichment)    |      |  Fix + Verify Script)   |
+-----------------------+      +-----------------------+      +-------------------------+
                                                                           |
                                                                           v
+-----------------------+      +-----------------------+      +-------------------------+
|   DashboardServer     | <--- |     MemoryVault       | <--- |      SafeExecutor       |
| (Live Web UI :8080    |      | (SQLite Audit Log &   |      | (Regex Safety Gate,     |
|  Full Scripts & Logs) |      |  Verified Fix Cache)  |      |  STDERR & Rollback)     |
+-----------------------+      +-----------------------+      +-------------------------+
Key Engineering Guardrails
Post-Startup Baseline Filtering: Captures AGENT_START_DT on launch so historical Event Viewer entries do not trigger disruptive replay loops.

Non-Disruptive Remediation Playbooks: Blocks Stop-Process, taskkill, or hidden process launches against active browsers (chrome.exe), favoring safe cache cleanup and registry policy enforcement (HardwareAccelerationModeEnabled=0).

Strict STDERR Verification: Rejects scripts that exit 0 if PowerShell emits ParameterBindingException, ParserError, or RuntimeException in STDERR, feeding errors back into a 5-attempt recursive rewrite loop.

Static Command Blocklist & Rollback: Blocks destructive disk, reboot, and system-directory commands before execution and snapshots modified files to ./agent_backups.

Silent Background Execution: Runs PowerShell probes and remediation via CREATE_NO_WINDOW and SW_HIDE without console popups.

Quick Start
Install Prerequisites:

Python 3.10+

Ollama running locally with qwen2.5-coder:7b:

Bash
ollama pull qwen2.5-coder:7b
Install Python Dependencies:

Bash
pip install -r requirements.txt
Run the Agent:

Bash
python agent.py
(On Windows, accept the UAC elevation prompt to enable administrative diagnostics and remediation.)

Open the Live Dashboard:
Navigate to http://127.0.0.1:8080 in your browser.

Simulating a Crash Event (Demo Mode)
With the agent running, open an Administrator terminal and inject a test Event ID 1000 crash signature:

PowerShell
eventcreate /ID 1000 /L APPLICATION /T ERROR /SO "DemoApp.exe" /D "Faulting application name: DemoApp.exe, version: 1.0.0.0, faulting module name: demo.dll, exception code: 0xc0000005"
Within 20 seconds, the agent detects the event, queries remediation context, generates a PowerShell verification script, and displays the full execution log on the dashboard.


---

### Step 3: Create & Push to GitHub
1. Sign in to **github.com**, click **`+`** (top right) $\rightarrow$ **New repository**.
2. Name it **`autonomous-self-healing-sre-agent`**, select **Public**, leave "Initialize this repository" unchecked, and click **Create repository**.
3. Open PowerShell inside your clean project folder and run:
   ```powershell
   git init
   git add agent.py requirements.txt .gitignore README.md
   git commit -m "Initial PoC: Autonomous local LLM self-healing SRE agent"
   git branch -M main
   git remote add origin https://github.com/<YOUR-GITHUB-USERNAME>/autonomous-self-healing-sre-agent.git
   git push -u origin main
