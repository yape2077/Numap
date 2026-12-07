import json
import logging
import os
import re
import shlex
import shutil
import subprocess
import threading
import time
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from flask import Flask, jsonify, render_template_string, request

app = Flask(__name__)
logging.getLogger("werkzeug").setLevel(logging.ERROR)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(BASE_DIR, "data.json")
DATA_LOCK = threading.Lock()

JOBS = {}
JOBS_LOCK = threading.Lock()
EXECUTOR = ThreadPoolExecutor(max_workers=12)

INSTALL_STATE = {"status": "idle", "logs": [], "started_at": None}
INSTALL_LOCK = threading.Lock()

IS_WINDOWS = os.name == "nt"


def load_commands():
    with DATA_LOCK:
        if not os.path.isfile(DATA_FILE):
            with open(DATA_FILE, "w", encoding="utf-8") as f:
                json.dump({"commands": []}, f, indent=2)
            return []
        try:
            with open(DATA_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            raw_cmds = data.get("commands") if isinstance(data, dict) else data
            if not isinstance(raw_cmds, list):
                return []

            cmds = []
            changed = False
            for idx, entry in enumerate(raw_cmds, start=1):
                if not isinstance(entry, dict):
                    continue
                name = str(entry.get("name", "")).strip()
                flags = str(entry.get("flags", "")).strip()
                if not name or not flags:
                    continue
                cmd_id = str(entry.get("id", "")).strip()
                if not cmd_id:
                    cmd_id = f"cmd-{idx:02d}-{uuid.uuid4().hex[:4]}"
                    changed = True
                cmds.append({
                    "id": cmd_id,
                    "name": name,
                    "flags": flags,
                    "description": str(entry.get("description") or entry.get("desc") or "").strip()
                })

            if changed:
                with open(DATA_FILE, "w", encoding="utf-8") as f:
                    json.dump({"commands": cmds}, f, indent=2)
            return cmds
        except Exception:
            return []


def save_commands(commands_list):
    with DATA_LOCK:
        with open(DATA_FILE, "w", encoding="utf-8") as f:
            json.dump({"commands": commands_list}, f, indent=2)


def find_nmap_bin():
    found = shutil.which("nmap")
    if found:
        return found
    if IS_WINDOWS:
        for base in (
            os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            os.environ.get("ProgramFiles", r"C:\Program Files"),
        ):
            candidate = os.path.join(base, "Nmap", "nmap.exe")
            if os.path.isfile(candidate):
                return candidate
    return None


def detect_os_and_installer():
    if IS_WINDOWS:
        for mgr in ("winget", "choco"):
            if shutil.which(mgr):
                return {"os": "Windows", "distro": "Windows", "method": mgr, "label": f"Install Nmap ({mgr})"}
        return {"os": "Windows", "distro": "Windows", "method": "nmap_org_exe", "label": "Install Nmap (nmap.org)"}

    distro = "Linux"
    if os.path.isfile("/etc/os-release"):
        try:
            with open("/etc/os-release", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("PRETTY_NAME="):
                        distro = line.split("=", 1)[1].strip().strip('"')
                        break
        except Exception:
            pass

    for mgr in ("apt-get", "dnf", "yum", "pacman", "zypper", "apk", "pkg"):
        if shutil.which(mgr):
            return {"os": "Linux", "distro": distro, "method": mgr, "label": f"Install Nmap ({mgr})"}

    return {"os": "Linux", "distro": distro, "method": None, "label": f"Install Nmap ({distro})"}


def parse_targets_list(raw_target_str):
    parts = [t.strip() for t in re.split(r"[\s,;]+", raw_target_str.strip()) if t.strip()]
    if not parts:
        raise ValueError("Enter at least one target.")
    return parts


def parse_flags_tokens(raw_flags):
    return shlex.split(raw_flags.strip(), posix=not IS_WINDOWS)


def download_and_run_windows_nmap():
    dist_url = "https://nmap.org/dist/"
    with INSTALL_LOCK:
        INSTALL_STATE["logs"].append(f"[INFO] Checking {dist_url} ...")
    req = urllib.request.Request(dist_url, headers={"User-Agent": "Mozilla/5.0"})
    html = urllib.request.urlopen(req, timeout=15).read().decode("utf-8", errors="ignore")
    matches = re.findall(r'href="(nmap-[0-9.]+-setup\.exe)"', html)
    if not matches:
        raise RuntimeError("Could not locate nmap-setup.exe on nmap.org/dist/.")
    exe_name = matches[-1]
    dest_path = os.path.join(os.environ.get("TEMP", "."), exe_name)
    with INSTALL_LOCK:
        INSTALL_STATE["logs"].append(f"[INFO] Downloading {exe_name} ...")
    urllib.request.urlretrieve(dist_url + exe_name, dest_path)
    subprocess.Popen([dest_path, "/S"]).wait()


def run_install_worker(method):
    with INSTALL_LOCK:
        INSTALL_STATE["status"] = "running"
        INSTALL_STATE["logs"] = [f"[ACK] Installer: {method}"]
        INSTALL_STATE["started_at"] = time.time()

    commands = {
        "winget": [["winget", "install", "--id", "Insecure.Nmap", "-e", "--accept-package-agreements", "--accept-source-agreements"]],
        "choco": [["choco", "install", "nmap", "-y"]],
        "apt-get": [["sudo", "-n", "apt-get", "update"], ["sudo", "-n", "apt-get", "install", "-y", "nmap"]],
        "dnf": [["sudo", "-n", "dnf", "install", "-y", "nmap"]],
        "yum": [["sudo", "-n", "yum", "install", "-y", "nmap"]],
        "pacman": [["sudo", "-n", "pacman", "-Sy", "--noconfirm", "nmap"]],
        "zypper": [["sudo", "-n", "zypper", "--non-interactive", "install", "nmap"]],
        "apk": [["sudo", "-n", "apk", "add", "nmap"]],
        "pkg": [["pkg", "install", "-y", "nmap"]],
    }.get(method, [])

    try:
        if method == "nmap_org_exe":
            download_and_run_windows_nmap()
        else:
            for cmd in commands:
                with INSTALL_LOCK:
                    INSTALL_STATE["logs"].append(f"$ {' '.join(cmd)}")
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
                out, _ = proc.communicate()
                if out:
                    with INSTALL_LOCK:
                        INSTALL_STATE["logs"].extend(out.strip().splitlines()[-10:])
                if proc.returncode != 0:
                    raise RuntimeError(f"Exit code {proc.returncode}")

        if IS_WINDOWS:
            for folder in (r"C:\Program Files (x86)\Nmap", r"C:\Program Files\Nmap"):
                if os.path.isdir(folder) and folder not in os.environ.get("PATH", ""):
                    os.environ["PATH"] += os.pathsep + folder

        nmap_bin = find_nmap_bin()
        with INSTALL_LOCK:
            if nmap_bin:
                INSTALL_STATE["status"] = "done"
                INSTALL_STATE["logs"].append(f"[DONE] Nmap ready: {nmap_bin}")
            else:
                INSTALL_STATE["status"] = "failed"
                INSTALL_STATE["logs"].append("[WARN] Nmap binary not found after install.")
    except Exception as exc:
        with INSTALL_LOCK:
            INSTALL_STATE["status"] = "failed"
            INSTALL_STATE["logs"].append(f"[ERROR] {exc}")


def run_scan_worker(job_id, cmd_args):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if not job or job["status"] == "cancelled":
            return
        job["status"] = "running"

    try:
        proc = subprocess.Popen(
            cmd_args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace"
        )
        with JOBS_LOCK:
            job = JOBS.get(job_id)
            if not job or job["status"] == "cancelled":
                proc.terminate()
                return
            job["proc"] = proc

        stdout_txt, stderr_txt = proc.communicate()

        with JOBS_LOCK:
            job = JOBS.get(job_id)
            if not job:
                return
            elapsed = round(time.time() - job["started_at"], 1)
            if job["status"] == "cancelled":
                job["elapsed"] = elapsed
                job["proc"] = None
                return

            if proc.returncode == 0:
                job["status"] = "done"
                job["raw_output"] = stdout_txt or "(No output produced)"
                job["error"] = stderr_txt.strip()
            else:
                job["status"] = "failed"
                job["raw_output"] = stdout_txt
                job["error"] = stderr_txt.strip() or f"Nmap exited with code {proc.returncode}."

            job["elapsed"] = elapsed
            job["proc"] = None

    except Exception as exc:
        with JOBS_LOCK:
            job = JOBS.get(job_id)
            if job:
                job["status"] = "failed"
                job["error"] = str(exc)
                job["elapsed"] = round(time.time() - job["started_at"], 1)
                job["proc"] = None


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>nmap-ui</title>
  <style>
    :root, [data-theme="dark"] {
      color-scheme: dark;
      --bg: #0b0d10;
      --panel: #12151a;
      --elevated: #171b22;
      --input: #080a0d;
      --hover: #1d222b;
      --border: rgba(255, 255, 255, 0.08);
      --border-strong: rgba(255, 255, 255, 0.16);
      --text: #eef1f5;
      --muted: #8b94a5;
      --accent: #38bdf8;
      --accent-soft: rgba(56, 189, 248, 0.12);
      --accent-text: #061018;
      --ok: #34d399;
      --ok-soft: rgba(52, 211, 153, 0.12);
      --err: #f87171;
      --err-soft: rgba(248, 113, 113, 0.12);
      --mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    [data-theme="light"] {
      color-scheme: light;
      --bg: #f3f5f8;
      --panel: #ffffff;
      --elevated: #f8fafc;
      --input: #f8fafc;
      --hover: #eef2f6;
      --border: rgba(15, 23, 42, 0.10);
      --border-strong: rgba(15, 23, 42, 0.20);
      --text: #0f172a;
      --muted: #64748b;
      --accent: #0284c7;
      --accent-soft: rgba(2, 132, 199, 0.10);
      --accent-text: #ffffff;
      --ok: #059669;
      --ok-soft: rgba(5, 150, 105, 0.10);
      --err: #dc2626;
      --err-soft: rgba(220, 38, 38, 0.10);
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0; padding: 0; height: 100%; overflow: hidden;
      background: var(--bg); color: var(--text);
      font-family: var(--sans); font-size: 13px;
      -webkit-font-smoothing: antialiased;
    }
    header {
      height: 48px; padding: 0 16px;
      background: var(--panel); border-bottom: 1px solid var(--border);
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
    }
    .brand { font-family: var(--mono); font-weight: 700; font-size: 14px; letter-spacing: -0.02em; display: flex; align-items: center; gap: 10px; }
    .brand-mark {
      width: 8px; height: 8px; border-radius: 2px;
      background: var(--accent); box-shadow: 0 0 10px var(--accent);
    }
    .tag {
      font-family: var(--mono); font-size: 11px; font-weight: 500;
      font-variant-numeric: tabular-nums;
      padding: 3px 8px; border-radius: 4px;
      border: 1px solid var(--border); background: var(--elevated); color: var(--muted);
    }
    .tag.ok { color: var(--ok); border-color: rgba(52, 211, 153, 0.35); background: var(--ok-soft); }
    .tag.err { color: var(--err); border-color: rgba(248, 113, 113, 0.35); background: var(--err-soft); }
    .tag.run { color: var(--accent); border-color: rgba(56, 189, 248, 0.35); background: var(--accent-soft); }

    .layout { display: grid; grid-template-columns: 332px 1fr; height: calc(100vh - 48px); }
    @media (max-width: 860px) { .layout { grid-template-columns: 1fr; height: auto; } }

    aside {
      background: var(--panel); border-right: 1px solid var(--border);
      display: flex; flex-direction: column; overflow: hidden;
    }
    .pane-head {
      padding: 10px 14px; border-bottom: 1px solid var(--border);
      display: flex; align-items: center; justify-content: space-between;
      font-family: var(--mono); font-size: 11px; font-weight: 600;
      text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted);
    }
    .add-cmd-box {
      padding: 12px 14px; background: var(--elevated);
      border-bottom: 1px solid var(--border); display: flex; flex-direction: column; gap: 8px;
    }
    .preset-list { flex: 1; overflow-y: auto; }
    .preset-item {
      padding: 10px 14px; border-bottom: 1px solid var(--border);
      cursor: pointer; display: flex; align-items: flex-start; gap: 10px;
      transition: background 120ms ease;
    }
    .preset-item:hover { background: var(--hover); }
    .preset-item.active {
      background: var(--accent-soft);
      border-left: 2px solid var(--accent);
      padding-left: 12px;
    }
    .preset-item input[type="checkbox"] { margin-top: 2px; accent-color: var(--accent); cursor: pointer; }
    .preset-body { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 3px; }
    .preset-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
    .preset-name { font-weight: 600; font-size: 13px; }
    .preset-flags { font-family: var(--mono); font-size: 11px; color: var(--accent); word-break: break-all; }
    .preset-desc { font-size: 11.5px; color: var(--muted); line-height: 1.4; }

    main { display: flex; flex-direction: column; overflow: hidden; background: var(--bg); }
    .builder {
      padding: 14px 16px; background: var(--panel); border-bottom: 1px solid var(--border);
      display: flex; flex-direction: column; gap: 10px;
    }
    .grid-inputs { display: grid; grid-template-columns: 1fr 1.15fr auto; gap: 10px; align-items: center; }
    @media (max-width: 720px) { .grid-inputs { grid-template-columns: 1fr; } }

    input[type="text"] {
      background: var(--input); color: var(--text); border: 1px solid var(--border-strong);
      padding: 0 11px; font-family: var(--mono); font-size: 12px; border-radius: 5px; width: 100%;
      height: 36px; overflow: hidden; white-space: nowrap; text-overflow: ellipsis;
      transition: border-color 120ms ease, box-shadow 120ms ease;
    }
    input:focus {
      outline: none; border-color: var(--accent);
      box-shadow: 0 0 0 3px var(--accent-soft);
    }

    .cmd-strip {
      display: flex; align-items: center; justify-content: space-between; gap: 10px;
      background: var(--input); border: 1px solid var(--border); border-radius: 5px;
      padding: 7px 11px; font-family: var(--mono); font-size: 12px;
    }
    .cmd-strip code { color: var(--ok); overflow: hidden; white-space: nowrap; text-overflow: ellipsis; }

    button, .file-btn {
      font-family: var(--mono); font-size: 12px; font-weight: 500;
      padding: 0 12px; height: 32px;
      border: 1px solid var(--border-strong); background: var(--elevated); color: var(--text);
      cursor: pointer; border-radius: 5px; white-space: nowrap;
      display: inline-flex; align-items: center; justify-content: center; gap: 6px;
      transition: background 120ms ease, border-color 120ms ease, color 120ms ease;
    }
    button:hover, .file-btn:hover { background: var(--hover); border-color: var(--muted); }
    button:disabled { opacity: 0.45; cursor: not-allowed; }
    button.primary {
      height: 36px; padding: 0 16px;
      background: var(--accent); color: var(--accent-text);
      border-color: var(--accent); font-weight: 700;
    }
    button.primary:hover { filter: brightness(1.06); }
    button.danger { color: var(--err); border-color: rgba(248, 113, 113, 0.35); background: var(--err-soft); }
    button.danger:hover { background: var(--err); color: #ffffff; border-color: var(--err); }
    button.xs, .file-btn.xs { height: 24px; padding: 0 8px; font-size: 11px; border-radius: 4px; }

    .workspace { flex: 1; overflow-y: auto; padding: 16px; display: flex; flex-direction: column; gap: 12px; }
    .status-line {
      display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;
      padding: 10px 12px; background: var(--panel); border: 1px solid var(--border);
      border-radius: 6px; font-family: var(--mono); font-size: 12px;
    }
    #job-cmd { color: var(--text); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 65vw; }

    pre.term {
      margin: 0; padding: 14px 16px; background: var(--input); border: 1px solid var(--border);
      border-radius: 6px; font-family: var(--mono); font-size: 12px; line-height: 1.5;
      overflow-x: auto; white-space: pre; tab-size: 8;
    }
    .row { display: flex; align-items: center; gap: 8px; }
    .hidden { display: none !important; }
    .muted { color: var(--muted); }

    .fs-overlay { position: fixed; inset: 0; z-index: 999; background: #080a0d; color: #eef1f5; display: flex; flex-direction: column; }
    .fs-bar {
      height: 46px; padding: 0 16px; background: #12151a;
      border-bottom: 1px solid rgba(255, 255, 255, 0.10);
      display: flex; align-items: center; justify-content: space-between;
      font-family: var(--mono); font-size: 12px;
    }
    .fs-bar button { background: #171b22; color: #eef1f5; border-color: rgba(255, 255, 255, 0.16); }
    .fs-pre { flex: 1; margin: 0; padding: 18px 22px; overflow: auto; font-family: var(--mono); font-size: 13px; line-height: 1.5; white-space: pre; tab-size: 8; }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <span class="brand-mark"></span>
      <span>nmap-ui</span>
      <span id="nmap-status" class="tag">checking...</span>
      <span id="active-counter" class="tag">idle</span>
    </div>
    <div class="row">
      <button id="theme-btn">light</button>
      <button id="install-btn">install nmap</button>
    </div>
  </header>

  <div id="install-bar" class="hidden" style="padding:10px 16px; background:var(--panel); border-bottom:1px solid var(--border);">
    <div class="row" style="justify-content:space-between; margin-bottom:8px;">
      <span id="install-msg" style="font-family:var(--mono); font-size:12px;">Installing Nmap...</span>
      <button id="hide-install" class="xs">close</button>
    </div>
    <pre id="install-logs" class="term" style="max-height:140px;"></pre>
  </div>

  <div class="layout">
    <aside>
      <div class="pane-head">
        <span>Commands (<span id="cmd-count">0</span>)</span>
        <div class="row">
          <button id="toggle-add-btn" class="xs primary">+ Add</button>
          <label class="file-btn xs" style="cursor:pointer;">
            + JSON
            <input type="file" id="upload-json-input" accept=".json" hidden />
          </label>
        </div>
      </div>

      <div id="add-cmd-box" class="add-cmd-box hidden">
        <input type="text" id="new-cmd-name" placeholder="Name (e.g. Service Scan)" />
        <input type="text" id="new-cmd-flags" placeholder="Flags (any nmap options)" />
        <input type="text" id="new-cmd-desc" placeholder="Description (optional)" />
        <div class="row" style="justify-content:flex-end;">
          <button id="cancel-add-btn" class="xs">Cancel</button>
          <button id="save-new-cmd-btn" class="xs primary">Save</button>
        </div>
      </div>

      <div id="command-list" class="preset-list"></div>
    </aside>

    <main>
      <div class="builder">
        <div class="grid-inputs">
          <input type="text" id="target" placeholder="Target (IP, domain, CIDR)" autocomplete="off" spellcheck="false" />
          <input type="text" id="custom-flags" placeholder="Flags / arguments (or select command on left)" autocomplete="off" spellcheck="false" />
          <button id="run-btn" class="primary">Run Scan</button>
        </div>
        <div class="cmd-strip">
          <code id="cmd-text">nmap &lt;target&gt;</code>
          <button id="copy-btn" class="xs">copy</button>
        </div>
      </div>

      <div id="workspace" class="workspace">
        <div id="empty-state" class="muted" style="font-family:var(--mono); padding:24px 4px;">
          Enter target and run any Nmap command.
        </div>

        <div id="job-view" class="hidden" style="display:flex; flex-direction:column; gap:12px;">
          <div class="status-line">
            <div class="row" style="gap:10px; min-width:0; flex:1;">
              <span id="job-badge" class="tag">IDLE</span>
              <span id="job-cmd"></span>
            </div>
            <div class="row">
              <button id="stop-btn" class="danger xs hidden">cancel</button>
              <button id="fullscreen-btn" class="xs hidden">full screen</button>
              <button id="save-txt-btn" class="xs hidden">save .txt</button>
            </div>
          </div>

          <div id="result-preview"></div>
        </div>
      </div>
    </main>
  </div>

  <div id="fullscreen-modal" class="fs-overlay hidden">
    <div class="fs-bar">
      <span id="fs-cmd" class="muted"></span>
      <div class="row">
        <button id="fs-copy-btn" class="xs">copy</button>
        <button id="fs-close-btn" class="xs danger">close [esc]</button>
      </div>
    </div>
    <pre id="fs-raw-content" class="fs-pre"></pre>
  </div>

  <script>
    let commands = [];
    let selectedCmdIds = new Set();
    let currentJob = null;
    let cachedResult = null;
    let lastRenderedSig = "";
    let installTimer = null;
    let pollInFlight = false;

    const $ = (id) => document.getElementById(id);

    // THEME
    function applyTheme(t) {
      document.documentElement.setAttribute("data-theme", t);
      localStorage.setItem("nmap_ui_theme", t);
      $("theme-btn").textContent = t === "dark" ? "light" : "dark";
    }
    applyTheme(localStorage.getItem("nmap_ui_theme") || "dark");
    $("theme-btn").addEventListener("click", () => {
      applyTheme(document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark");
    });

    // FULLSCREEN RAW OUTPUT
    $("fullscreen-btn").addEventListener("click", () => {
      if (!cachedResult || !currentJob) return;
      $("fs-cmd").textContent = currentJob.command;
      $("fs-raw-content").textContent = cachedResult.raw_output || "(No output)";
      $("fullscreen-modal").classList.remove("hidden");
    });
    $("fs-close-btn").addEventListener("click", () => $("fullscreen-modal").classList.add("hidden"));
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") $("fullscreen-modal").classList.add("hidden");
    });
    $("fs-copy-btn").addEventListener("click", async () => {
      await navigator.clipboard.writeText($("fs-raw-content").textContent);
      $("fs-copy-btn").textContent = "copied";
      setTimeout(() => ($("fs-copy-btn").textContent = "copy"), 1200);
    });

    function downloadTxt(content, filename) {
      const blob = new Blob([content], { type: "text/plain" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
    }

    $("save-txt-btn").addEventListener("click", () => {
      if (cachedResult && currentJob) {
        const safeTarget = currentJob.target.replace(/[^a-zA-Z0-9._-]/g, "_");
        downloadTxt(cachedResult.raw_output || "", `nmap_${safeTarget}_${currentJob.id}.txt`);
      }
    });

    // STATUS & INSTALL
    async function checkStatus() {
      const res = await fetch("/api/status");
      const data = await res.json();
      const badge = $("nmap-status");
      const btn = $("install-btn");
      if (data.installed) {
        badge.textContent = `${data.version} (${data.os})`;
        badge.className = "tag ok";
        btn.textContent = "installed";
        btn.disabled = true;
      } else {
        badge.textContent = `missing (${data.distro})`;
        badge.className = "tag err";
        btn.textContent = data.install_label || "install nmap";
        btn.disabled = false;
      }
    }

    $("install-btn").addEventListener("click", async () => {
      $("install-btn").disabled = true;
      $("install-bar").classList.remove("hidden");
      $("install-msg").textContent = "Installing Nmap...";
      const res = await fetch("/api/install", { method: "POST" });
      const data = await res.json();
      if (!res.ok) {
        $("install-msg").textContent = data.error;
        $("install-btn").disabled = false;
        return;
      }
      if (installTimer) clearInterval(installTimer);
      installTimer = setInterval(pollInstall, 1500);
      pollInstall();
    });
    $("hide-install").addEventListener("click", () => $("install-bar").classList.add("hidden"));

    async function pollInstall() {
      const res = await fetch("/api/install/status");
      const data = await res.json();
      $("install-logs").textContent = (data.logs || []).join("\n");
      if (data.status !== "running") {
        clearInterval(installTimer);
        $("install-msg").textContent = data.status === "done" ? "Nmap installed." : "Install failed.";
        checkStatus();
      }
    }

    // ADD & IMPORT COMMANDS
    $("toggle-add-btn").addEventListener("click", () => {
      $("add-cmd-box").classList.toggle("hidden");
      if (!$("add-cmd-box").classList.contains("hidden")) {
        $("new-cmd-flags").value = $("custom-flags").disabled ? "" : $("custom-flags").value.trim();
        $("new-cmd-name").focus();
      }
    });
    $("cancel-add-btn").addEventListener("click", () => $("add-cmd-box").classList.add("hidden"));

    $("save-new-cmd-btn").addEventListener("click", async () => {
      const name = $("new-cmd-name").value.trim();
      const flags = $("new-cmd-flags").value.trim();
      const description = $("new-cmd-desc").value.trim();
      if (!name || !flags) return alert("Enter name and flags.");

      const res = await fetch("/api/commands/add", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, flags, description })
      });
      const data = await res.json();
      if (!res.ok) return alert(data.error || "Failed to save.");

      commands = data.commands || [];
      selectedCmdIds.clear();
      if (data.added) selectedCmdIds.add(data.added.id);
      $("new-cmd-name").value = "";
      $("new-cmd-flags").value = "";
      $("new-cmd-desc").value = "";
      $("add-cmd-box").classList.add("hidden");
      syncFlagsInput();
      renderCommandList();
      renderCommandPreview();
    });

    async function fetchCommands() {
      const res = await fetch("/api/commands");
      const data = await res.json();
      commands = data.commands || [];
      renderCommandList();
    }

    function renderCommandList() {
      $("cmd-count").textContent = commands.length;
      const el = $("command-list");
      if (!commands.length) {
        el.innerHTML = `<div class="muted" style="padding:14px; font-family:var(--mono); font-size:11px;">No commands in data.json.<br>Click <b>+ Add</b> or <b>+ JSON</b>.</div>`;
        return;
      }
      el.innerHTML = commands.map((c) => {
        const checked = selectedCmdIds.has(c.id);
        const desc = c.description || c.desc || "";
        return `
          <div class="preset-item ${checked ? "active" : ""}" onclick="selectSingleCommand('${c.id}')">
            <input type="checkbox" ${checked ? "checked" : ""} onclick="toggleCommandCheck('${c.id}', event)" />
            <div class="preset-body">
              <div class="preset-top">
                <span class="preset-name">${esc(c.name)}</span>
                <button class="xs danger" onclick="deleteCommand('${c.id}', event)">x</button>
              </div>
              <div class="preset-flags">${esc(c.flags)}</div>
              ${desc ? `<div class="preset-desc">${esc(desc)}</div>` : ""}
            </div>
          </div>
        `;
      }).join("");
    }

    function syncFlagsInput() {
      const selected = commands.filter((c) => selectedCmdIds.has(c.id));
      if (selected.length === 1) {
        $("custom-flags").value = selected[0].flags;
        $("custom-flags").disabled = false;
      } else if (selected.length > 1) {
        $("custom-flags").value = `${selected.length} commands selected`;
        $("custom-flags").disabled = true;
      } else {
        if ($("custom-flags").disabled) $("custom-flags").value = "";
        $("custom-flags").disabled = false;
      }
    }

    function selectSingleCommand(id) {
      selectedCmdIds.clear();
      selectedCmdIds.add(id);
      syncFlagsInput();
      renderCommandList();
      renderCommandPreview();
    }

    function toggleCommandCheck(id, e) {
      e.stopPropagation();
      selectedCmdIds.has(id) ? selectedCmdIds.delete(id) : selectedCmdIds.add(id);
      syncFlagsInput();
      renderCommandList();
      renderCommandPreview();
    }

    async function deleteCommand(id, e) {
      e.stopPropagation();
      const res = await fetch(`/api/commands/${id}`, { method: "DELETE" });
      const data = await res.json();
      commands = data.commands || [];
      selectedCmdIds.delete(id);
      syncFlagsInput();
      renderCommandList();
      renderCommandPreview();
    }

    $("upload-json-input").addEventListener("change", async (e) => {
      const file = e.target.files[0];
      if (!file) return;
      try {
        const parsed = JSON.parse(await file.text());
        const res = await fetch("/api/commands/upload", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ payload: parsed })
        });
        const data = await res.json();
        if (!res.ok) return alert(data.error || "Invalid JSON.");
        commands = data.commands || [];
        selectedCmdIds.clear();
        if (commands.length) selectedCmdIds.add(commands[0].id);
        syncFlagsInput();
        renderCommandList();
        renderCommandPreview();
      } catch (_) {
        alert("Invalid JSON file.");
      } finally {
        e.target.value = "";
      }
    });

    function parseTargetsClient(raw) {
      return raw.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
    }

    function renderCommandPreview() {
      const targets = parseTargetsClient($("target").value);
      const selected = commands.filter((c) => selectedCmdIds.has(c.id));
      const tStr = targets.length ? targets[0] : "<target>";

      if (selected.length > 1) {
        $("cmd-text").textContent = `nmap {${selected.map((p) => p.flags).join(" | ")}} ${tStr}`;
      } else {
        const flags = selected.length === 1 ? selected[0].flags : $("custom-flags").value.trim();
        $("cmd-text").textContent = `nmap ${flags} ${tStr}`.replace(/\s+/g, " ");
      }
    }

    $("custom-flags").addEventListener("input", () => {
      selectedCmdIds.clear();
      renderCommandList();
      renderCommandPreview();
    });
    $("target").addEventListener("input", renderCommandPreview);
    $("target").addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        $("run-btn").click();
      }
    });

    $("copy-btn").addEventListener("click", async () => {
      await navigator.clipboard.writeText($("cmd-text").textContent);
      $("copy-btn").textContent = "copied";
      setTimeout(() => ($("copy-btn").textContent = "copy"), 1200);
    });

    // RUN SCAN (clears old result and shows only 1)
    $("run-btn").addEventListener("click", async () => {
      const target = $("target").value.trim();
      if (!target) return $("target").focus();

      const selected = commands.filter((c) => selectedCmdIds.has(c.id));
      const scans = selected.length > 1
        ? selected.map((c) => ({ preset_name: c.name, flags_str: c.flags }))
        : [{
            preset_name: selected.length === 1 ? selected[0].name : "",
            flags_str: selected.length === 1 ? selected[0].flags : $("custom-flags").value.trim()
          }];

      currentJob = null;
      cachedResult = null;
      lastRenderedSig = "";
      $("result-preview").innerHTML = "";
      $("fullscreen-btn").classList.add("hidden");
      $("save-txt-btn").classList.add("hidden");

      $("run-btn").disabled = true;
      try {
        const res = await fetch("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target, scans })
        });
        const data = await res.json();
        if (!res.ok) return alert(data.error || "Failed to start scan.");

        if (data.jobs && data.jobs.length) {
          currentJob = {
            id: data.jobs[0].job_id,
            target: data.jobs[0].target,
            command: data.jobs[0].command || `nmap ${target}`,
            status: "acknowledged",
            elapsed: 0
          };
          renderActiveJob();
        }
      } finally {
        $("run-btn").disabled = false;
      }
    });

    $("stop-btn").addEventListener("click", async () => {
      if (!currentJob) return;
      await fetch(`/api/jobs/${currentJob.id}/cancel`, { method: "POST" });
      lastRenderedSig = "";
    });

    async function pollJobs() {
      if (pollInFlight) return;
      pollInFlight = true;
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 3000);
      try {
        const res = await fetch("/api/jobs", { signal: controller.signal });
        const data = await res.json();
        const jobs = data.jobs || [];
        if (jobs.length) {
          currentJob = jobs[0];
          await renderActiveJob();
        } else {
          $("active-counter").textContent = "idle";
          $("active-counter").className = "tag";
        }
      } catch (_) {
      } finally {
        clearTimeout(timeoutId);
        pollInFlight = false;
        setTimeout(pollJobs, 1500);
      }
    }

    async function renderActiveJob() {
      const job = currentJob;
      if (!job) return;

      const isRunning = job.status === "acknowledged" || job.status === "running";
      const counter = $("active-counter");
      counter.textContent = isRunning ? "1 running" : job.status;
      counter.className = isRunning ? "tag run" : (job.status === "done" ? "tag ok" : "tag err");

      $("empty-state").classList.add("hidden");
      $("job-view").classList.remove("hidden");

      const badge = $("job-badge");
      badge.textContent = `${job.status.toUpperCase()} (${job.elapsed}s)`;
      badge.className = isRunning ? "tag run" : (job.status === "done" ? "tag ok" : "tag err");
      $("job-cmd").textContent = job.command;

      $("stop-btn").classList.toggle("hidden", !isRunning);
      $("fullscreen-btn").classList.toggle("hidden", job.status !== "done");
      $("save-txt-btn").classList.toggle("hidden", job.status !== "done");

      if (isRunning) {
        $("result-preview").innerHTML = `<pre class="term">Running: ${esc(job.command)}\nElapsed: ${job.elapsed}s ...</pre>`;
        return;
      }

      const sig = `${job.id}:${job.status}`;
      if (lastRenderedSig === sig) return;
      lastRenderedSig = sig;

      if (job.status === "failed" || job.status === "cancelled") {
        const extra = job.raw_output ? `\n\n${job.raw_output}` : "";
        $("result-preview").innerHTML = `<pre class="term" style="color:var(--err);">${esc((job.error || "Scan stopped.") + extra)}</pre>`;
        return;
      }

      if (job.status === "done") {
        if (!cachedResult || cachedResult.id !== job.id) {
          const res = await fetch(`/api/jobs/${job.id}`);
          const full = await res.json();
          cachedResult = { id: job.id, raw_output: full.raw_output || "", error: full.error || "" };
        }

        const rawText = cachedResult.raw_output;
        const warnText = cachedResult.error;
        const display = warnText ? `[STDERR]\n${warnText}\n\n${rawText}` : rawText;
        $("result-preview").innerHTML = `<pre class="term">${esc(display)}</pre>`;
      }
    }

    function esc(s) {
      return String(s || "").replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
    }

    checkStatus();
    fetchCommands();
    renderCommandPreview();
    pollJobs();
  </script>
</body>
</html>
"""


@app.route("/")
def index():
    return render_template_string(HTML_PAGE)


@app.route("/api/status")
def nmap_status():
    nmap_path = find_nmap_bin()
    info = detect_os_and_installer()
    version = ""
    if nmap_path:
        try:
            first_line = subprocess.check_output([nmap_path, "--version"], text=True).splitlines()[0]
            version = first_line.replace("Nmap version ", "v").split(" (")[0]
        except Exception:
            version = "installed"
    return jsonify({
        "installed": bool(nmap_path),
        "version": version,
        "os": info["os"],
        "distro": info["distro"],
        "install_label": info["label"]
    })


@app.route("/api/commands", methods=["GET"])
def get_commands():
    return jsonify({"commands": load_commands()})


@app.route("/api/commands/add", methods=["POST"])
def add_command():
    body = request.get_json(force=True)
    name = str(body.get("name", "")).strip()
    flags = str(body.get("flags", "")).strip()
    description = str(body.get("description", "")).strip()
    if not name or not flags:
        return jsonify({"error": "Name and flags are required."}), 400

    cmds = load_commands()
    new_entry = {
        "id": f"cmd-{uuid.uuid4().hex[:6]}",
        "name": name,
        "flags": flags,
        "description": description
    }
    cmds.append(new_entry)
    save_commands(cmds)
    return jsonify({"ok": True, "added": new_entry, "commands": cmds})


@app.route("/api/commands/upload", methods=["POST"])
def upload_commands():
    body = request.get_json(force=True)
    payload = body.get("payload")
    raw_list = payload.get("commands") if isinstance(payload, dict) else payload
    if not isinstance(raw_list, list) or not raw_list:
        return jsonify({"error": "JSON must be a non-empty list or {\"commands\": [...]}."}), 400

    cmds = load_commands()
    imported = 0
    for entry in raw_list:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name", "")).strip()
        flags = str(entry.get("flags", "")).strip()
        description = str(entry.get("description") or entry.get("desc") or "").strip()
        if name and flags:
            cmds.append({
                "id": f"cmd-{uuid.uuid4().hex[:6]}",
                "name": name,
                "flags": flags,
                "description": description
            })
            imported += 1

    if not imported:
        return jsonify({"error": "Each JSON item needs 'name' and 'flags'."}), 400

    save_commands(cmds)
    return jsonify({"ok": True, "commands": cmds})


@app.route("/api/commands/<cmd_id>", methods=["DELETE"])
def delete_command(cmd_id):
    cmds = [c for c in load_commands() if c.get("id") != cmd_id]
    save_commands(cmds)
    return jsonify({"ok": True, "commands": cmds})


@app.route("/api/install", methods=["POST"])
def install_nmap():
    if find_nmap_bin():
        return jsonify({"ok": True, "status": "done"})
    with INSTALL_LOCK:
        if INSTALL_STATE["status"] == "running":
            return jsonify({"ok": True, "status": "running"})

    info = detect_os_and_installer()
    if not info["method"]:
        return jsonify({"ok": False, "error": f"No package manager found on {info['distro']}."}), 400

    threading.Thread(target=run_install_worker, args=(info["method"],), daemon=True).start()
    return jsonify({"ok": True, "status": "running"})


@app.route("/api/install/status")
def install_status():
    with INSTALL_LOCK:
        return jsonify({"status": INSTALL_STATE["status"], "logs": INSTALL_STATE["logs"][-40:]})


@app.route("/api/scan", methods=["POST"])
def start_scan():
    nmap_bin = find_nmap_bin()
    if not nmap_bin:
        return jsonify({"error": "Nmap is not installed yet."}), 400

    data = request.get_json(force=True)
    try:
        targets = parse_targets_list(data.get("target", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    scans_payload = data.get("scans")
    if not isinstance(scans_payload, list) or not scans_payload:
        scans_payload = [{"preset_name": "", "flags_str": data.get("flags_str", "")}]

    try:
        sc = scans_payload[0]
        preset_name = str(sc.get("preset_name", "")).strip()
        tokens = parse_flags_tokens(sc.get("flags_str", ""))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    target = targets[0]
    job_id = uuid.uuid4().hex[:6]
    cmd_args = [nmap_bin, *tokens, target]
    display_cmd = " ".join(["nmap", *tokens, target])

    with JOBS_LOCK:
        for old_job in JOBS.values():
            if old_job["status"] in ("acknowledged", "running"):
                old_job["status"] = "cancelled"
                if old_job.get("proc") and old_job["proc"].poll() is None:
                    try:
                        old_job["proc"].terminate()
                    except Exception:
                        pass
        JOBS.clear()
        JOBS[job_id] = {
            "id": job_id,
            "target": target,
            "preset_name": preset_name,
            "command": display_cmd,
            "status": "acknowledged",
            "started_at": time.time(),
            "elapsed": 0,
            "error": "",
            "raw_output": "",
            "proc": None
        }

    EXECUTOR.submit(run_scan_worker, job_id, cmd_args)
    return jsonify({
        "jobs": [{
            "job_id": job_id,
            "target": target,
            "preset_name": preset_name,
            "command": display_cmd
        }]
    })


@app.route("/api/jobs")
def list_jobs():
    with JOBS_LOCK:
        out = []
        for j in reversed(list(JOBS.values())):
            is_active = j["status"] in ("acknowledged", "running")
            elapsed = round(time.time() - j["started_at"], 1) if is_active else j["elapsed"]
            out.append({
                "id": j["id"],
                "target": j["target"],
                "preset_name": j.get("preset_name", ""),
                "command": j["command"],
                "status": j["status"],
                "elapsed": elapsed,
                "error": j["error"]
            })
    return jsonify({"jobs": out[:1]})


@app.route("/api/jobs/<job_id>")
def get_job_result(job_id):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if not job:
            return jsonify({"error": "Job not found"}), 404
        return jsonify({
            "id": job["id"],
            "raw_output": job.get("raw_output", ""),
            "error": job.get("error", "")
        })


@app.route("/api/jobs/<job_id>/cancel", methods=["POST"])
def cancel_job(job_id):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if job and job["status"] in ("acknowledged", "running"):
            if job.get("proc") and job["proc"].poll() is None:
                job["proc"].terminate()
            job["status"] = "cancelled"
            job["error"] = "Cancelled by user."
    return jsonify({"ok": True})


if __name__ == "__main__":
    import flask.cli
    flask.cli.show_server_banner = lambda *args, **kwargs: None
    load_commands()
    print("nmap web is running on http://127.0.0.1:5050")
    app.run(host="127.0.0.1", port=5050, debug=False, threaded=True)