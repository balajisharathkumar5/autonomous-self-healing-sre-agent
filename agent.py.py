import ctypes
import glob
import hashlib
import html
import json
import os
import platform
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional, Tuple

import psutil
import requests
from ddgs import DDGS

# ==============================================================================
# 1. CONFIGURATION & CONSTANTS
# ==============================================================================
OLLAMA_BASE_URL = "http://localhost:11434"
OLLAMA_MODEL = "qwen2.5-coder:7b"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "agent_memory.db")
BACKUP_DIR = os.path.join(BASE_DIR, "agent_backups")

WEB_HOST = "127.0.0.1"
WEB_PORT = 8080

POLL_INTERVAL_SECONDS = 20
MAX_RETRIES = 5
SCRIPT_TIMEOUT_SECONDS = 90

DRY_RUN = False
AUTO_ELEVATE_ADMIN = True
RESET_DB_ON_START = True

OS_TYPE = platform.system()
AGENT_START_EPOCH = time.time()
AGENT_START_DT = datetime.now()


# ==============================================================================
# 2. SILENT EXECUTION & PRIVILEGE ELEVATION HELPERS
# ==============================================================================
def run_silent_command(cmd: List[str], timeout: int = 30) -> subprocess.CompletedProcess:
    kwargs = {"capture_output": True, "text": True, "timeout": timeout}
    if OS_TYPE == "Windows":
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0
        kwargs["startupinfo"] = si
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    return subprocess.run(cmd, **kwargs)


def build_silent_ps_cmd(script: str) -> List[str]:
    return [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]


def ensure_admin_privileges() -> None:
    if OS_TYPE != "Windows" or not AUTO_ELEVATE_ADMIN:
        return
    try:
        if ctypes.windll.shell32.IsUserAnAdmin():
            return
    except Exception:
        pass

    script_path = os.path.abspath(sys.argv[0])
    params = " ".join(f'"{arg}"' for arg in [script_path] + sys.argv[1:])
    rc = ctypes.windll.shell32.ShellExecuteW(
        None,
        "runas",
        sys.executable,
        params,
        os.path.dirname(script_path),
        1,
    )
    if rc > 32:
        sys.exit(0)


# ==============================================================================
# 3. DATA MODEL & SQLITE MEMORY VAULT (AUTO-RESET ON START)
# ==============================================================================
@dataclass
class SystemIssue:
    issue_id: str
    category: str
    signature: str
    details: str
    app_name: str = "-"
    faulting_module: str = "-"
    exception_code: str = "-"
    crash_count: int = 1
    target_path: Optional[str] = None


class MemoryVault:
    def __init__(self, db_path: str = DB_PATH, reset_on_start: bool = RESET_DB_ON_START):
        self.db_path = db_path
        self._lock = threading.Lock()

        if reset_on_start:
            self._clean_database_files()

        with self._lock, self._conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS known_fixes (
                    signature_hash TEXT PRIMARY KEY,
                    signature TEXT,
                    script TEXT,
                    success_count INTEGER DEFAULT 1,
                    last_used TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS issues_status (
                    issue_id TEXT PRIMARY KEY,
                    category TEXT,
                    app_name TEXT,
                    faulting_module TEXT,
                    exception_code TEXT,
                    crash_count INTEGER DEFAULT 1,
                    signature TEXT,
                    status TEXT,
                    attempts INTEGER DEFAULT 0,
                    web_sources TEXT,
                    last_script TEXT,
                    last_output TEXT,
                    updated_at TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    issue_id TEXT,
                    attempt INTEGER,
                    status TEXT,
                    script TEXT,
                    output TEXT
                )
                """
            )

    def _clean_database_files(self) -> None:
        for suffix in ("", "-wal", "-shm"):
            target = f"{self.db_path}{suffix}"
            if os.path.exists(target):
                try:
                    os.remove(target)
                except OSError as exc:
                    print(f"[DB RESET WARNING] Could not remove {target}: {exc}")
        print(f"[DB RESET] Initialized clean database at {self.db_path}")

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    @staticmethod
    def _hash_sig(signature: str) -> str:
        return hashlib.sha256(signature.strip().lower().encode("utf-8")).hexdigest()

    def get_known_fix(self, signature: str) -> Optional[str]:
        sig_hash = self._hash_sig(signature)
        with self._lock, self._conn() as conn:
            row = conn.execute(
                "SELECT script FROM known_fixes WHERE signature_hash = ?",
                (sig_hash,),
            ).fetchone()
            return row["script"] if row else None

    def save_fix(self, signature: str, script: str) -> None:
        sig_hash = self._hash_sig(signature)
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT INTO known_fixes (signature_hash, signature, script, success_count, last_used)
                VALUES (?, ?, ?, 1, ?)
                ON CONFLICT(signature_hash) DO UPDATE SET
                    script = excluded.script,
                    success_count = success_count + 1,
                    last_used = excluded.last_used
                """,
                (sig_hash, signature, script, now),
            )

    def upsert_issue_status(
        self,
        issue: SystemIssue,
        status: str,
        attempt: int,
        web_sources: str,
        script: str,
        output: str,
    ) -> None:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT INTO issues_status (
                    issue_id, category, app_name, faulting_module, exception_code,
                    crash_count, signature, status, attempts, web_sources,
                    last_script, last_output, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(issue_id) DO UPDATE SET
                    crash_count = excluded.crash_count,
                    status = excluded.status,
                    attempts = excluded.attempts,
                    web_sources = excluded.web_sources,
                    last_script = excluded.last_script,
                    last_output = excluded.last_output,
                    updated_at = excluded.updated_at
                """,
                (
                    issue.issue_id,
                    issue.category,
                    issue.app_name,
                    issue.faulting_module,
                    issue.exception_code,
                    issue.crash_count,
                    issue.signature,
                    status,
                    attempt,
                    web_sources[:5000],
                    script[:10000],
                    output[:8000],
                    now,
                ),
            )

    def log_attempt(self, issue_id: str, attempt: int, status: str, script: str, output: str) -> None:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._lock, self._conn() as conn:
            conn.execute(
                """
                INSERT INTO audit_log (timestamp, issue_id, attempt, status, script, output)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (now, issue_id, attempt, status, script, output[:8000]),
            )

    def get_dashboard_data(self) -> Dict:
        with self._lock, self._conn() as conn:
            issues = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM issues_status ORDER BY updated_at DESC"
                ).fetchall()
            ]
            known_count = conn.execute("SELECT COUNT(*) AS cnt FROM known_fixes").fetchone()["cnt"]
            return {"issues": issues, "known_count": known_count}


# ==============================================================================
# 4. LIVE FULL-LOG WEB DASHBOARD
# ==============================================================================
class DashboardServer:
    def __init__(self, memory: MemoryVault, model_name: str, is_admin: bool):
        self.memory = memory
        self.model_name = model_name
        self.is_admin = is_admin

    def start_background(self) -> None:
        mem = self.memory
        model_name = self.model_name
        is_admin = self.is_admin

        class DashboardHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path == "/api/status":
                    payload = json.dumps(mem.get_dashboard_data()).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                data = mem.get_dashboard_data()
                issues = data["issues"]
                fixed_cnt = sum(1 for x in issues if "RESOLVED" in x["status"])
                active_cnt = sum(1 for x in issues if x["status"] in ("IN_PROGRESS", "FAILED_RETRY"))
                escalated_cnt = sum(1 for x in issues if x["status"] == "ESCALATED")

                rows_html = ""
                for it in issues:
                    st = it["status"]
                    badge_cls = "ok" if "RESOLVED" in st else ("err" if st == "ESCALATED" else "warn")
                    rows_html += f"""
                    <tr class="main-row">
                        <td><span class="cat">{html.escape(it['category'])}</span></td>
                        <td><b>{html.escape(it['app_name'])}</b> ({it.get('crash_count', 1)}x) <small>[{html.escape(it['issue_id'])}]</small></td>
                        <td><code>{html.escape(it['faulting_module'])}</code> <small>({html.escape(it['exception_code'])})</small></td>
                        <td>{html.escape(it['signature'])}</td>
                        <td><span class="badge {badge_cls}">{html.escape(st)}</span> ({it['attempts']}/{MAX_RETRIES})</td>
                        <td><small>{html.escape(it['updated_at'])}</small></td>
                    </tr>
                    <tr class="log-row">
                        <td colspan="6">
                            <div class="log-block">
                                <div class="lbl lbl-blue">WEB RESEARCH SOURCES:</div>
                                <pre>{html.escape(it['web_sources'] or 'N/A')}</pre>
                            </div>
                            <div class="log-block">
                                <div class="lbl lbl-blue">FULL REMEDIATION &amp; VERIFICATION SCRIPT:</div>
                                <pre>{html.escape(it['last_script'] or 'Pending script generation...')}</pre>
                            </div>
                            <div class="log-block">
                                <div class="lbl lbl-green">FULL EXECUTION &amp; VERIFICATION LOG:</div>
                                <pre>{html.escape(it['last_output'] or 'Awaiting execution & verification...')}</pre>
                            </div>
                        </td>
                    </tr>
                    """

                if not rows_html:
                    rows_html = (
                        '<tr><td colspan="6" style="text-align:center;padding:24px;color:#8b949e">'
                        "Clean session active. No new crashes detected since agent start..."
                        "</td></tr>"
                    )

                priv_badge = (
                    '<span class="badge ok">ADMIN ELEVATED</span>'
                    if is_admin
                    else '<span class="badge warn">STANDARD USER</span>'
                )

                page = f"""<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>Self-Healing AI Monitor</title>
<style>
body {{ font-family: system-ui, -apple-system, sans-serif; background: #0d1117; color: #c9d1d9; margin: 0; padding: 20px; }}
h1 {{ font-size: 20px; margin: 0 0 4px; color: #f0f6fc; }}
.sub {{ color: #8b949e; font-size: 12px; margin-bottom: 16px; }}
.cards {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 18px; }}
.card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 12px; }}
.num {{ font-size: 24px; font-weight: 700; margin-top: 4px; }}
.g {{ color: #3fb950; }} .y {{ color: #d29922; }} .r {{ color: #f85149; }} .bl {{ color: #58a6ff; }}
table {{ width: 100%; border-collapse: collapse; background: #161b22; border: 1px solid #30363d; font-size: 13px; }}
th {{ background: #1f242c; padding: 10px; text-align: left; border-bottom: 1px solid #30363d; }}
.main-row td {{ padding: 12px 12px 6px; border-top: 2px solid #30363d; background: #161b22; }}
.log-row td {{ padding: 6px 12px 14px; background: #12161d; }}
.log-block {{ margin-top: 8px; }}
.lbl {{ font-size: 11px; font-weight: 700; margin-bottom: 4px; letter-spacing: 0.4px; }}
.lbl-blue {{ color: #58a6ff; }}
.lbl-green {{ color: #3fb950; }}
pre {{ background: #0d1117; border: 1px solid #30363d; padding: 10px; border-radius: 6px; white-space: pre-wrap; word-break: break-word; margin: 0; font-size: 12px; line-height: 1.45; color: #c9d1d9; }}
.badge {{ padding: 2px 8px; border-radius: 10px; font-size: 11px; font-weight: 600; }}
.ok {{ background: #3fb95026; color: #3fb950; border: 1px solid #3fb95066; }}
.warn {{ background: #d2992226; color: #d29922; border: 1px solid #d2992266; }}
.err {{ background: #f8514926; color: #f85149; border: 1px solid #f8514966; }}
.cat {{ background: #21262d; padding: 2px 6px; border-radius: 4px; font-size: 11px; text-transform: uppercase; }}
</style>
<script>
setInterval(() => {{
    if (window.getSelection().toString() === '') {{
        location.reload();
    }}
}}, 8000);
</script>
</head>
<body>
<h1>Autonomous Self-Healing AI Agent — Full Crash &amp; Remediation Log {priv_badge}</h1>
<div class="sub">
    OS: {html.escape(OS_TYPE)} | Model: {html.escape(model_name)} |
    Mode: {"DRY-RUN" if DRY_RUN else "SILENT CHROME-SAFE AUTO-FIX"} |
    DB Auto-Clean: ON | Started {AGENT_START_DT.strftime('%H:%M:%S')}
</div>
<div class="cards">
    <div class="card">Tracked Issues<div class="num bl">{len(issues)}</div></div>
    <div class="card">Fixed &amp; Verified<div class="num g">{fixed_cnt}</div></div>
    <div class="card">Active / Retrying<div class="num y">{active_cnt}</div></div>
    <div class="card">Escalated / Vault<div class="num r">{escalated_cnt} <small style="font-size:13px;color:#8b949e">({data['known_count']} cached)</small></div></div>
</div>
<table>
    <thead>
        <tr>
            <th>Category</th>
            <th>Faulty Application</th>
            <th>Faulting Module &amp; Code</th>
            <th>Crash / Violation Signature</th>
            <th>Fixed Status</th>
            <th>Updated</th>
        </tr>
    </thead>
    <tbody>{rows_html}</tbody>
</table>
</body>
</html>""".encode("utf-8")

                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page)

        server = ThreadingHTTPServer((WEB_HOST, WEB_PORT), DashboardHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        print(f"=== Dashboard live at http://{WEB_HOST}:{WEB_PORT} ===")


# ==============================================================================
# 5. SYSTEM TELEMETRY & CRASH OBSERVER (POST-START BASELINE)
# ==============================================================================
class SystemObserver:
    def __init__(self):
        self.seen_dumps = set()

    def scan_all_issues(self) -> List[SystemIssue]:
        return (
            self._check_application_crashes()
            + self._check_chrome_crashpad_dumps()
            + self._check_disk_hardware()
            + self._check_memory_pressure()
        )

    def _check_application_crashes(self) -> List[SystemIssue]:
        found: List[SystemIssue] = []
        if OS_TYPE == "Windows":
            since_iso = AGENT_START_DT.strftime("%Y-%m-%dT%H:%M:%S")
            ps_query = (
                f"$s=[datetime]'{since_iso}';"
                "Get-WinEvent -FilterHashtable @{LogName='Application';Id=1000,1002,1026;StartTime=$s} "
                "-ErrorAction SilentlyContinue | Select-Object -First 30 Id,Message | ConvertTo-Json -Compress"
            )
            raw = run_silent_command(build_silent_ps_cmd(ps_query), timeout=15).stdout.strip()
            if not raw:
                return found
            try:
                events = json.loads(raw)
                if isinstance(events, dict):
                    events = [events]
                grouped: Dict[str, Dict] = {}
                for ev in events:
                    msg = ev.get("Message", "")
                    app_m = re.search(r"Faulting application name:\s*([^\r\n,]+)", msg, re.I)
                    mod_m = re.search(r"Faulting module name:\s*([^\r\n,]+)", msg, re.I)
                    exc_m = re.search(r"Exception code:\s*([^\r\n,]+)", msg, re.I)
                    app = app_m.group(1).strip() if app_m else "Unknown.exe"
                    mod = mod_m.group(1).strip() if mod_m else "unknown.dll"
                    exc = exc_m.group(1).strip().lower() if exc_m else "unknown"
                    key = f"{app.lower()}_{mod.lower()}_{exc}"
                    if key not in grouped:
                        grouped[key] = {"app": app, "mod": mod, "exc": exc, "cnt": 1, "msg": msg[:1200]}
                    else:
                        grouped[key]["cnt"] += 1

                for info in grouped.values():
                    human_exc = (
                        "STATUS_ACCESS_VIOLATION (0xc0000005)"
                        if "c0000005" in info["exc"]
                        else info["exc"]
                    )
                    playbook = ""
                    if "chrome.exe" in info["app"].lower():
                        playbook = (
                            "\nSAFE CHROME PLAYBOOK: DO NOT kill or launch chrome.exe. "
                            "Clear unlocked cache folders ($env:LOCALAPPDATA\\Google\\Chrome\\User Data\\Default\\GPUCache, "
                            "Code Cache, ShaderCache) with -ErrorAction SilentlyContinue and set "
                            "HKLM:\\SOFTWARE\\Policies\\Google\\Chrome HardwareAccelerationModeEnabled=0."
                        )
                    found.append(
                        SystemIssue(
                            issue_id=f"APP_CRASH_{info['app']}_{info['exc']}",
                            category="application_crash",
                            app_name=info["app"],
                            faulting_module=info["mod"],
                            exception_code=human_exc,
                            crash_count=info["cnt"],
                            signature=f"[CRASH x{info['cnt']}] {info['app']} ({info['mod']}) {human_exc}",
                            details=(
                                f"App: {info['app']} | Count: {info['cnt']} | Module: {info['mod']} | "
                                f"Code: {human_exc}{playbook}\nEvent Log:\n{info['msg']}"
                            ),
                        )
                    )
            except json.JSONDecodeError:
                pass

        elif OS_TYPE == "Linux":
            since_str = AGENT_START_DT.strftime("%Y-%m-%d %H:%M:%S")
            res = run_silent_command(
                ["journalctl", "--since", since_str, "-p", "err", "--no-pager", "-n", "30"],
                timeout=10,
            )
            for line in res.stdout.splitlines():
                if any(w in line.lower() for w in ("segfault", "core-dump", "dumped core")):
                    pm = re.search(r"\b([a-zA-Z0-9_.-]+)\[\d+\]:", line)
                    proc_name = pm.group(1) if pm else "unknown_process"
                    found.append(
                        SystemIssue(
                            issue_id=f"APP_CRASH_{proc_name}",
                            category="application_crash",
                            app_name=proc_name,
                            faulting_module="libc/kernel",
                            exception_code="SIGSEGV",
                            signature=f"Linux crash: {proc_name}",
                            details=line,
                        )
                    )
        return found

    def _check_chrome_crashpad_dumps(self) -> List[SystemIssue]:
        if OS_TYPE != "Windows":
            return []
        crashpad_dir = os.path.join(
            os.environ.get("LOCALAPPDATA", ""),
            "Google",
            "Chrome",
            "User Data",
            "Crashpad",
            "reports",
        )
        if not os.path.isdir(crashpad_dir):
            return []

        new_dumps = [
            f
            for f in glob.glob(os.path.join(crashpad_dir, "*.dmp"))
            if os.path.getmtime(f) >= AGENT_START_EPOCH and f not in self.seen_dumps
        ]
        if not new_dumps:
            return []

        self.seen_dumps.update(new_dumps)
        return [
            SystemIssue(
                issue_id=f"CHROME_DUMP_{int(time.time())}",
                category="application_crash",
                app_name="chrome.exe",
                faulting_module="chrome.dll / GPUCache",
                exception_code="STATUS_ACCESS_VIOLATION",
                crash_count=len(new_dumps),
                signature=f"Chrome Crashpad: {len(new_dumps)} new dump(s) (STATUS_ACCESS_VIOLATION)",
                details=(
                    f"Detected {len(new_dumps)} new .dmp file(s) after agent start. "
                    "DO NOT stop or start chrome.exe. Safely remove unlocked GPUCache/Code Cache/ShaderCache "
                    "and set HKLM:\\SOFTWARE\\Policies\\Google\\Chrome HardwareAccelerationModeEnabled=0."
                ),
            )
        ]

    def _check_disk_hardware(self) -> List[SystemIssue]:
        found: List[SystemIssue] = []
        if OS_TYPE == "Windows":
            ps_disk = (
                "Get-PhysicalDisk | Where-Object { $_.HealthStatus -ne 'Healthy' -or $_.OperationalStatus -ne 'OK' } | "
                "Select-Object FriendlyName, HealthStatus, OperationalStatus | ConvertTo-Json -Compress"
            )
            raw = run_silent_command(build_silent_ps_cmd(ps_disk), timeout=10).stdout.strip()
            if raw:
                try:
                    disks = json.loads(raw)
                    if isinstance(disks, dict):
                        disks = [disks]
                    for d in disks:
                        name = d.get("FriendlyName", "PhysicalDisk")
                        found.append(
                            SystemIssue(
                                issue_id=f"DISK_HW_{name}",
                                category="storage_hardware",
                                app_name=name,
                                signature=f"Physical disk degraded: {name} ({d.get('HealthStatus')})",
                                details=json.dumps(d),
                            )
                        )
                except json.JSONDecodeError:
                    pass
        return found

    def _check_memory_pressure(self, threshold_percent: float = 92.0) -> List[SystemIssue]:
        mem = psutil.virtual_memory()
        if mem.percent >= threshold_percent:
            return [
                SystemIssue(
                    issue_id="MEM_PRESSURE",
                    category="memory",
                    app_name="System RAM",
                    signature=f"Critical RAM utilization ({mem.percent}%)",
                    details=f"System RAM at {mem.percent}% ({mem.available // (1024**2)} MB free).",
                )
            ]
        return []


# ==============================================================================
# 6. LIVE WEB RESEARCH ENGINE
# ==============================================================================
class WebResearcher:
    def search_remediation(self, issue: SystemIssue, previous_error: str = "") -> str:
        hint = previous_error.splitlines()[-1][:100] if previous_error else ""
        if issue.category == "application_crash":
            query = f"{OS_TYPE} {issue.app_name} {issue.faulting_module} {issue.exception_code} {hint} fix".strip()
        else:
            query = f"{OS_TYPE} {issue.signature} {hint} fix".strip()

        print(f"    [WEB SEARCH] '{query}'")
        try:
            with DDGS() as ddgs:
                results = ddgs.text(query, max_results=4)
                snippets = [
                    f"- {r.get('title', '')}: {r.get('body', '')}\n  URL: {r.get('href', '')}"
                    for r in results
                ]
                return "\n".join(snippets) if snippets else "No external snippets found."
        except Exception as exc:
            return f"Web search error: {exc}"


# ==============================================================================
# 7. RECURSIVE OLLAMA SCRIPT SYNTHESIZER
# ==============================================================================
class ScriptSynthesizer:
    def __init__(self, preferred_model: str = OLLAMA_MODEL, base_url: str = OLLAMA_BASE_URL):
        self.base_url = base_url.rstrip("/")
        self.endpoint = f"{self.base_url}/api/generate"
        self.model = self._resolve_model(preferred_model)

    def _resolve_model(self, preferred_model: str) -> str:
        res = requests.get(f"{self.base_url}/api/tags", timeout=10)
        res.raise_for_status()
        models = [m["name"] for m in res.json().get("models", [])]
        if not models:
            raise RuntimeError("No Ollama models installed. Run: ollama pull qwen2.5-coder:7b")
        return preferred_model if preferred_model in models else models[0]

    def generate_or_rewrite(
        self,
        issue: SystemIssue,
        web_context: str,
        previous_script: str = "",
        previous_output: str = "",
    ) -> str:
        shell_lang = "PowerShell" if OS_TYPE == "Windows" else "Bash"
        fence = "`" * 3
        mode_note = (
            "Write a self-contained remediation and verification script."
            if not previous_script
            else "The previous script FAILED verification. Analyze STDERR/STDOUT below and REWRITE the script."
        )

        prompt = (
            f"You are an autonomous Site Reliability Engineering (SRE) Administrator on {OS_TYPE}.\n"
            f"{mode_note}\n\n"
            f"### ISSUE DETAILS\n"
            f"- Signature: {issue.signature}\n"
            f"- Application: {issue.app_name}\n"
            f"- Faulting Module: {issue.faulting_module}\n"
            f"- Exception Code: {issue.exception_code}\n"
            f"- Diagnostics:\n{issue.details}\n\n"
            f"### WEB RESEARCH CONTEXT\n{web_context}\n\n"
            f"### PREVIOUS ATTEMPT\n"
            f"Previous Script:\n{fence}\n{previous_script}\n{fence}\n"
            f"Previous Output:\n{fence}\n{previous_output}\n{fence}\n\n"
            f"### STRICT RULES\n"
            f"1. Output ONLY executable {shell_lang} code inside a single {fence} block. No prose outside.\n"
            f"2. For PowerShell: Start with `$ErrorActionPreference = 'Stop'`. Always wrap cmdlet calls in parentheses "
            f"inside conditionals, e.g. `if ((Test-Path $a) -or (Test-Path $b))`.\n"
            f"3. NEVER terminate, kill, or launch chrome.exe (do not use Stop-Process, taskkill, or Start-Process on chrome).\n"
            f"4. Fix safely (clear unlocked GPUCache/Code Cache, set HardwareAccelerationModeEnabled=0 policy, or repair runtimes).\n"
            f"5. End with a strict VERIFICATION CHECK; exit 0 ONLY if verified with zero stderr errors, else exit 1.\n"
        )

        response = requests.post(
            self.endpoint,
            json={"model": self.model, "prompt": prompt, "stream": False, "options": {"temperature": 0.2}},
            timeout=180,
        )
        response.raise_for_status()
        raw_text = response.json().get("response", "")
        match = re.search(rf"{fence}(?:bash|sh|powershell|ps1)?\s*\n(.*?){fence}", raw_text, re.DOTALL | re.I)
        return match.group(1).strip() if match else raw_text.strip()


# ==============================================================================
# 8. SAFETY GATE & STRICT EXECUTOR
# ==============================================================================
class SafeExecutor:
    BLOCKED_PATTERNS = [
        r"rm\s+-rf\s+/(?:\s|$|\*)",
        r"mkfs\.",
        r"dd\s+if=",
        r":\(\)\s*\{\s*:\|\:&\s*\}\s*;:",
        r"Format-Volume",
        r"Remove-Item\s+.*-Recurse\s+.*C:\\Windows",
        r"shutdown\s+",
        r"reboot\b",
        r"Restart-Computer",
        r"Stop-Computer",
        r"(?:Stop-Process|taskkill|pkill|killall).*chrome",
        r"(?:Start-Process|&)\s+.*chrome\.exe",
    ]

    def __init__(self):
        os.makedirs(BACKUP_DIR, exist_ok=True)

    def run_and_verify(self, script: str, target_path: Optional[str] = None) -> Tuple[bool, str]:
        if not script.strip():
            return False, "Empty script generated."

        for pattern in self.BLOCKED_PATTERNS:
            if re.search(pattern, script, re.I):
                return False, f"SECURITY_REJECTED: Blocked command matching '{pattern}'"

        if DRY_RUN:
            return True, "DRY_RUN: Execution skipped."

        backup_file = None
        if target_path and os.path.isfile(target_path):
            ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            backup_file = os.path.join(BACKUP_DIR, f"{os.path.basename(target_path)}.{ts}.bak")
            shutil.copy2(target_path, backup_file)

        try:
            cmd = build_silent_ps_cmd(script) if OS_TYPE == "Windows" else ["bash", "-e", "-c", script]
            proc = run_silent_command(cmd, timeout=SCRIPT_TIMEOUT_SECONDS)
            combined = f"EXIT_CODE: {proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"

            has_ps_err = bool(
                re.search(
                    r"(ParameterBindingException|ParserError|CommandNotFoundException|RuntimeException|At line:\d+)",
                    proc.stderr,
                )
            )
            passed = (proc.returncode == 0) and not has_ps_err

            if not passed and backup_file and target_path and os.path.exists(backup_file):
                shutil.copy2(backup_file, target_path)
                combined += f"\n[ROLLBACK] Restored {target_path} from {backup_file}"

            return passed, combined
        except subprocess.TimeoutExpired:
            return False, f"TIMEOUT: Script exceeded {SCRIPT_TIMEOUT_SECONDS}s limit."
        except Exception as exc:
            return False, f"EXECUTION_ERROR: {exc}"


# ==============================================================================
# 9. AUTONOMOUS SELF-HEALING ORCHESTRATOR
# ==============================================================================
class AutonomousSelfHealingAgent:
    def __init__(self):
        self.memory = MemoryVault(DB_PATH, reset_on_start=RESET_DB_ON_START)
        self.observer = SystemObserver()
        self.researcher = WebResearcher()
        self.synthesizer = ScriptSynthesizer()
        self.executor = SafeExecutor()

        is_admin = (
            bool(ctypes.windll.shell32.IsUserAnAdmin())
            if OS_TYPE == "Windows"
            else (os.geteuid() == 0)
        )
        self.dashboard = DashboardServer(self.memory, self.synthesizer.model, is_admin)

    def heal_issue(self, issue: SystemIssue) -> bool:
        print(f"\n[DETECTED] {issue.issue_id} -> {issue.signature}")
        self.memory.upsert_issue_status(issue, "IN_PROGRESS", 0, "", "", "")

        cached_script = self.memory.get_known_fix(issue.signature)
        if cached_script:
            passed, output = self.executor.run_and_verify(cached_script, issue.target_path)
            if passed:
                print(f"  [RESOLVED VIA CACHE] {issue.issue_id}")
                self.memory.log_attempt(issue.issue_id, 0, "RESOLVED_CACHED", cached_script, output)
                self.memory.upsert_issue_status(
                    issue, "RESOLVED_CACHED", 0, "Memory Vault", cached_script, output
                )
                return True

        script = ""
        last_output = ""
        web_context = ""
        seen_hashes = set()

        for attempt in range(1, MAX_RETRIES + 1):
            print(f"  [ATTEMPT {attempt}/{MAX_RETRIES}] {issue.issue_id}")
            web_context = self.researcher.search_remediation(issue, last_output)
            script = self.synthesizer.generate_or_rewrite(issue, web_context, script, last_output)

            script_hash = hashlib.sha256(script.encode("utf-8")).hexdigest()
            if script_hash in seen_hashes:
                last_output += "\n[AGENT NOTE] Duplicate script generated; try a different diagnostic fix."
                continue
            seen_hashes.add(script_hash)

            passed, output = self.executor.run_and_verify(script, issue.target_path)
            status = "RESOLVED" if passed else "FAILED_RETRY"
            self.memory.log_attempt(issue.issue_id, attempt, status, script, output)
            self.memory.upsert_issue_status(issue, status, attempt, web_context, script, output)

            if passed:
                print(f"  [RESOLVED] {issue.issue_id} on attempt {attempt}")
                if not DRY_RUN:
                    self.memory.save_fix(issue.signature, script)
                return True

            last_output = output

        print(f"  [ESCALATED] {issue.issue_id}")
        self.memory.upsert_issue_status(issue, "ESCALATED", MAX_RETRIES, web_context, script, last_output)
        return False

    def run_forever(self) -> None:
        print(f"=== Self-Healing AI Agent Started ({OS_TYPE} | Model: {self.synthesizer.model}) ===")
        self.dashboard.start_background()

        while True:
            try:
                issues = self.observer.scan_all_issues()
                if not issues:
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] Healthy. 0 new crashes.")
                else:
                    for issue in issues:
                        self.heal_issue(issue)
            except KeyboardInterrupt:
                print("\n[SHUTDOWN] Agent stopped by user.")
                break
            except Exception as err:
                print(f"[ORCHESTRATOR ERROR] {err}")

            time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    ensure_admin_privileges()
    AutonomousSelfHealingAgent().run_forever()
