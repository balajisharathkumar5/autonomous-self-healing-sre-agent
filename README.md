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
