#!/usr/bin/env python3
"""Dara Localhost Interactive Playground Server (pure Python 3 stdlib).
Binds strictly to 127.0.0.1, enforces per-process CSRF/Auth token, Host/Origin/Sec-Fetch-Site
validation (DNS-rebinding & cross-origin RCE protection), and runs against the compiled Dara binary.
"""
import json
import os
import secrets
import subprocess
import sys
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT_DIR = Path(__file__).resolve().parent.parent
BIN_PATH = ROOT_DIR / "build" / "dara"
WEB_DIR = Path(__file__).resolve().parent
PORT = int(os.environ.get("DARA_WEB_PORT", "8787"))

# DARA-01: Per-launch cryptographic bearer/CSRF token & strict loopback Host/Origin allowlists
SERVER_TOKEN = os.environ.get("DARA_WEB_TOKEN") or secrets.token_urlsafe(32)
ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
ALLOWED_ORIGINS = {f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"}
MAX_BODY_BYTES = 65536

SESSION = {
    "cwd": str(ROOT_DIR),
    "theme": "obsidian",
    "mode": "human",          # human | agent | ci | hybrid
    "ascii": False,
    "transient": True,
    "prod_context": False,
    "last_exit": 0,
    "last_duration_ms": 0,
}

PLAYGROUND_STATE = ROOT_DIR / "build" / "web-state"
PLAYGROUND_STATE.mkdir(parents=True, exist_ok=True)


def build_env():
    env = os.environ.copy()
    for k in ("ANTIGRAVITY", "ANTIGRAVITY_AGENT", "CLAUDE_CODE", "CURSOR_AGENT", "CI", "NO_COLOR", "AWS_PROFILE"):
        env.pop(k, None)
    env["TERM"] = "xterm-256color"
    env["PATH"] = f"{BIN_PATH.parent}:{env.get('PATH', '/usr/bin:/bin')}"
    env["DARA_CONFIG_DIR"] = str(PLAYGROUND_STATE / "config")
    env["DARA_DATA_DIR"] = str(PLAYGROUND_STATE / "data")
    env["DARA_CACHE_DIR"] = str(PLAYGROUND_STATE / "cache")
    env["DARA_THEME"] = SESSION["theme"]
    if SESSION["ascii"]:
        env["DARA_ASCII"] = "1"
    else:
        env.pop("DARA_ASCII", None)
    if SESSION["prod_context"]:
        env["AWS_PROFILE"] = "prod-eu"
    if SESSION["mode"] == "agent":
        env["ANTIGRAVITY"] = "1"
    elif SESSION["mode"] == "ci":
        env["CI"] = "true"
    else:
        env["DARA_MODE"] = SESSION["mode"]
    return env


def run_dara(args, timeout=10):
    t0 = time.perf_counter()
    p = subprocess.run(
        [str(BIN_PATH), *args],
        cwd=SESSION["cwd"],
        env=build_env(),
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    ms = round((time.perf_counter() - t0) * 1000, 2)
    return p.returncode, p.stdout, p.stderr, ms


def ensure_initialized():
    cfg_file = PLAYGROUND_STATE / "config" / "config.toml"
    if not cfg_file.exists():
        run_dara(["config", "init"])
        run_dara(["module", "lock"])


def collect_state():
    ensure_initialized()
    _, prompt_raw, _, prompt_ms = run_dara([
        "prompt",
        "--mode", SESSION["mode"],
        "--theme", SESSION["theme"],
        "--status", str(SESSION["last_exit"]),
        "--duration-ms", str(SESSION["last_duration_ms"]),
    ])
    _, rprompt_raw, _, _ = run_dara([
        "rprompt",
        "--mode", SESSION["mode"],
        "--theme", SESSION["theme"],
        "--status", str(SESSION["last_exit"]),
        "--duration-ms", str(SESSION["last_duration_ms"]),
    ])
    _, ctx_out, _, _ = run_dara(["context", "--json", "--mode", SESSION["mode"]])
    _, themes_out, _, _ = run_dara(["theme", "list"])
    _, mods_out, _, _ = run_dara(["module", "list", "--json"])
    _, blocks_out, _, _ = run_dara(["blocks", "--last", "12", "--json"])

    try:
        ctx = json.loads(ctx_out)
    except Exception:
        ctx = {}
    try:
        modules = json.loads(mods_out)
    except Exception:
        modules = []
    try:
        blocks = json.loads(blocks_out)
    except Exception:
        blocks = []

    themes = [line.lstrip("* ").strip() for line in themes_out.splitlines() if line.strip()]
    return {
        "session": SESSION,
        "prompt_raw": prompt_raw,
        "rprompt_raw": rprompt_raw,
        "prompt_ms": prompt_ms,
        "context": ctx,
        "themes": themes,
        "modules": modules,
        "blocks": blocks,
    }


class DaraHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write(f"[dara-web] {self.address_string()} - {fmt % args}\n")

    def _send_security_headers(self):
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
        )
        self.send_header("Cache-Control", "no-store")

    def _send_json(self, data, status=200):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _has_valid_session_cookie(self) -> bool:
        raw_cookie = self.headers.get("Cookie") or ""
        if not raw_cookie:
            return False
        jar = SimpleCookie()
        try:
            jar.load(raw_cookie)
        except Exception:
            return False
        morsel = jar.get("dara_session")
        return bool(morsel and secrets.compare_digest(morsel.value, SERVER_TOKEN))

    def _verify_request_security(self, require_token: bool, require_json_post: bool) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        if host not in ALLOWED_HOSTS:
            self._send_json({"error": "Forbidden Host header (DNS-rebinding protection)"}, status=403)
            return False

        sec_fetch = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sec_fetch == "cross-site":
            self._send_json({"error": "Cross-site request blocked"}, status=403)
            return False

        origin = (self.headers.get("Origin") or "").strip().lower()
        if origin and origin not in ALLOWED_ORIGINS:
            self._send_json({"error": "Forbidden Origin"}, status=403)
            return False

        if require_token:
            provided = self.headers.get("X-Dara-Token") or ""
            if not provided or not secrets.compare_digest(provided, SERVER_TOKEN):
                self._send_json({"error": "Unauthorized: missing or invalid X-Dara-Token"}, status=401)
                return False

        if require_json_post:
            ctype = (self.headers.get("Content-Type") or "").lower()
            if not ctype.startswith("application/json"):
                self._send_json({"error": "Content-Type must be application/json"}, status=415)
                return False

        return True

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0 or length > MAX_BODY_BYTES:
            raise ValueError("Payload too large")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8") or "{}")

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            if not self._verify_request_security(require_token=False, require_json_post=False):
                return
            # DARA-26: Never leak SERVER_TOKEN to unauthenticated local users on GET /!
            # Require either the one-time launch URL (?token=...) -> sets HttpOnly SameSite=Strict cookie,
            # a valid dara_session cookie, or X-Dara-Token header.
            qs = parse_qs(parsed.query)
            q_tok = (qs.get("token") or [""])[0]
            h_tok = self.headers.get("X-Dara-Token") or ""
            if q_tok and secrets.compare_digest(q_tok, SERVER_TOKEN):
                self.send_response(302)
                self.send_header("Location", "/")
                self.send_header("Set-Cookie", f"dara_session={SERVER_TOKEN}; HttpOnly; SameSite=Strict; Path=/")
                self._send_security_headers()
                self.end_headers()
                return
            authed = self._has_valid_session_cookie() or (bool(h_tok) and secrets.compare_digest(h_tok, SERVER_TOKEN))
            if not authed:
                self._send_json(
                    {"error": "Unauthorized: open the tokenized launch URL printed in your terminal"},
                    status=401,
                )
                return
            html_str = (WEB_DIR / "index.html").read_text(encoding="utf-8")
            token_tag = f'<script>window.__DARA_TOKEN__ = {json.dumps(SERVER_TOKEN)};</script></head>'
            html_bytes = html_str.replace("</head>", token_tag, 1).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_bytes)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(html_bytes)
            return

        if not self._verify_request_security(require_token=True, require_json_post=False):
            return

        if parsed.path == "/api/state":
            self._send_json(collect_state())
            return
        if parsed.path == "/api/blocks":
            _, out, _, _ = run_dara(["blocks", "--last", "15", "--json"])
            try:
                self._send_json({"blocks": json.loads(out)})
            except Exception:
                self._send_json({"blocks": []})
            return
        self.send_error(404)

    def do_POST(self):
        if not self._verify_request_security(require_token=True, require_json_post=True):
            return
        parsed = urlparse(self.path)
        try:
            body = self._read_json()
        except ValueError:
            self._send_json({"error": "Invalid or oversized JSON payload"}, status=413)
            return
        except Exception:
            self._send_json({"error": "Malformed JSON"}, status=400)
            return

        if parsed.path == "/api/settings":
            for k in ("theme", "mode"):
                if k in body and isinstance(body[k], str):
                    SESSION[k] = body[k]
            for k in ("ascii", "transient", "prod_context"):
                if k in body and isinstance(body[k], bool):
                    SESSION[k] = body[k]
            self._send_json(collect_state())
            return

        if parsed.path == "/api/exec":
            cmd = (body.get("command") or "").strip()
            confirm_token = (body.get("confirm_token") or "").strip()
            if not cmd:
                self._send_json({"empty": True, "state": collect_state()})
                return

            parts = cmd.split(None, 1)
            first = parts[0]
            rest = parts[1].strip() if len(parts) > 1 else ""

            if first == "cd":
                target = os.path.expanduser(rest) if rest else str(ROOT_DIR)
                if not os.path.isabs(target):
                    target = os.path.normpath(os.path.join(SESSION["cwd"], target))
                if os.path.isdir(target):
                    SESSION["cwd"] = target
                    SESSION["last_exit"] = 0
                    SESSION["last_duration_ms"] = 1
                    self._send_json({
                        "blocked": False, "exit_code": 0, "duration_ms": 1,
                        "stdout": "", "stderr": "", "redacted": [],
                        "state": collect_state(),
                    })
                else:
                    SESSION["last_exit"] = 1
                    SESSION["last_duration_ms"] = 1
                    self._send_json({
                        "blocked": False, "exit_code": 1, "duration_ms": 1,
                        "stdout": "", "stderr": f"cd: no such directory: {target}\n", "redacted": [],
                        "state": collect_state(),
                    })
                return

            if first == "theme" and rest:
                SESSION["theme"] = rest
                SESSION["last_exit"] = 0
                SESSION["last_duration_ms"] = 1
                self._send_json({
                    "blocked": False, "exit_code": 0, "duration_ms": 1,
                    "stdout": f"Switched theme to `{rest}`.\n", "stderr": "", "redacted": [],
                    "state": collect_state(),
                })
                return

            if first == "mode" and rest in ("human", "agent", "ci", "hybrid"):
                SESSION["mode"] = rest
                SESSION["last_exit"] = 0
                SESSION["last_duration_ms"] = 1
                self._send_json({
                    "blocked": False, "exit_code": 0, "duration_ms": 1,
                    "stdout": f"Switched mode to `{rest}`.\n", "stderr": "", "redacted": [],
                    "state": collect_state(),
                })
                return

            g_rc, g_out, _, _ = run_dara(["guard", "--json", "--mode", SESSION["mode"], "--", cmd])
            try:
                guard = json.loads(g_out)
            except Exception:
                guard = {"action": "allow"}

            if g_rc != 0 and guard.get("action") == "deny":
                SESSION["last_exit"] = 126
                SESSION["last_duration_ms"] = 1
                self._send_json({
                    "blocked": True,
                    "needs_confirm": False,
                    "guard": guard,
                    "exit_code": 126,
                    "state": collect_state(),
                })
                return

            if g_rc != 0 and guard.get("action") == "confirm":
                expected = guard.get("confirm_token", "")
                if confirm_token != expected:
                    SESSION["last_exit"] = 126
                    SESSION["last_duration_ms"] = 1
                    self._send_json({
                        "blocked": True,
                        "needs_confirm": True,
                        "guard": guard,
                        "exit_code": 126,
                        "state": collect_state(),
                    })
                    return
                SESSION["last_exit"] = 0
                SESSION["last_duration_ms"] = 2
                self._send_json({
                    "blocked": False,
                    "exit_code": 0,
                    "duration_ms": 2,
                    "stdout": f"[playground safe-confirm] Confirmation token '{confirm_token}' accepted for: {cmd}\n(Skipped actual destructive execution in web playground.)\n",
                    "stderr": "",
                    "redacted": [],
                    "state": collect_state(),
                })
                return

            rc, out, err, wall_ms = run_dara(
                ["run", "--json", "--mode", SESSION["mode"], "--timeout-ms", "8000", "--", cmd],
                timeout=12,
            )
            try:
                res = json.loads(out)
            except Exception:
                res = {
                    "blocked": False,
                    "exit_code": rc,
                    "duration_ms": int(wall_ms),
                    "stdout": out,
                    "stderr": err,
                    "redacted": [],
                }

            SESSION["last_exit"] = res.get("exit_code", rc)
            SESSION["last_duration_ms"] = res.get("duration_ms", int(wall_ms))
            res["state"] = collect_state()
            self._send_json(res)
            return

        self.send_error(404)


def main():
    if not BIN_PATH.exists():
        sys.stderr.write(f"ERROR: Dara binary not found at {BIN_PATH}. Run `make` first.\n")
        sys.exit(1)
    # Honor corporate managed policy `disable_web_playground = true`
    _, pol_out, _, _ = run_dara(["policy", "show", "--json"])
    try:
        pol = json.loads(pol_out)
        if pol.get("disable_web_playground"):
            org = pol.get("org_name") or "organization policy"
            sys.stderr.write(f"ERROR: Dara web playground is disabled by {org} ({pol.get('source_path')}).\n")
            sys.exit(126)
    except Exception:
        pass
    ensure_initialized()
    server = ThreadingHTTPServer(("127.0.0.1", PORT), DaraHandler)
    print(f"Dara Web Terminal running at http://127.0.0.1:{PORT}/?token={SERVER_TOKEN}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
