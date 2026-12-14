#!/usr/bin/env python3
"""Agent Lockdown audit: a READ-ONLY security check for a self-hosted AI agent.

It looks at three things and prints a PASS / WARN / FAIL report:

  1. Listening TCP ports: is anything bound to every interface (0.0.0.0, ::, *)
     instead of loopback (127.0.0.1, ::1)?
  2. Permissions in your agent home: are secret-looking files (.env, *token*,
     *.pem, auth.json, ...) readable or writable by other users?
     Only file metadata is read here. File contents are never opened.
  3. Secret-looking strings in config files: reports file:line and the pattern
     name only. The value is always masked; the matching line is never printed.

It never writes, chmods, deletes, kills or restarts anything. Python stdlib only.

Exit code: 0 = all pass, 1 = warnings, 2 = at least one failure, 3 = bad usage.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple

VERSION = "0.1.0"

PASS, WARN, FAIL, INFO = "PASS", "WARN", "FAIL", "INFO"
_RANK = {INFO: 0, PASS: 0, WARN: 1, FAIL: 2}


@dataclass
class Finding:
    check: str      # "ports" | "perms" | "secrets"
    level: str      # PASS | WARN | FAIL | INFO
    target: str     # what was checked (port, path, path:line)
    message: str    # human explanation; never contains a secret value
    fix: str = ""   # suggested manual fix (the tool never applies it)


@dataclass
class Report:
    findings: List[Finding] = field(default_factory=list)

    def add(self, *args, **kwargs) -> None:
        self.findings.append(Finding(*args, **kwargs))

    def worst(self) -> str:
        worst = PASS
        for f in self.findings:
            if _RANK[f.level] > _RANK[worst]:
                worst = f.level
        return worst

    def counts(self) -> dict:
        out = {PASS: 0, WARN: 0, FAIL: 0, INFO: 0}
        for f in self.findings:
            out[f.level] += 1
        return out


# ---------------------------------------------------------------------------
# 1. Listening ports
# ---------------------------------------------------------------------------

@dataclass
class Listener:
    host: str
    port: int
    process: str = "?"
    pid: str = ""


DEFAULT_AGENT_PROC = (r"(?i)(gateway|agent|hermes|claude|ollama|llama|vllm|litellm|"
                      r"open-?webui|comfy|jupyter|mcp|n8n|lmstudio)")


def split_host_port(addr: str, dot_port: bool = False) -> Optional[Tuple[str, int]]:
    """'127.0.0.1:8080' / '[::1]:8080' / '*:80' / ':::22' / '127.0.0.1.631' (BSD netstat)."""
    addr = addr.strip()
    if not addr:
        return None
    if addr.startswith("["):
        m = re.match(r"^\[(.*)\]:(\d+)$", addr)
        return (m.group(1), int(m.group(2))) if m else None
    sep = "." if dot_port else ":"
    if sep not in addr:
        return None
    host, _, port = addr.rpartition(sep)
    if not port.isdigit():
        return None
    host = host or "*"
    if host.endswith("%lo0") or "%" in host:
        host = host.split("%", 1)[0]
    return host, int(port)


def classify_host(host: str) -> str:
    """Return 'loopback', 'all' or 'specific'."""
    h = host.strip("[]").lower()
    if h.startswith("::ffff:"):
        h = h[len("::ffff:"):]
    if h in ("localhost", "::1") or h.startswith("127."):
        return "loopback"
    if h in ("*", "0.0.0.0", "::", "", "0:0:0:0:0:0:0:0"):
        return "all"
    return "specific"


def parse_lsof(text: str) -> List[Listener]:
    """Parse `lsof -nP -iTCP -sTCP:LISTEN` output."""
    out = []
    for line in text.splitlines():
        if not line.strip() or line.startswith("COMMAND"):
            continue
        if "(LISTEN)" not in line:
            continue
        parts = line.split()
        try:
            name = parts[parts.index("(LISTEN)") - 1]
        except (ValueError, IndexError):
            continue
        hp = split_host_port(name)
        if hp:
            out.append(Listener(hp[0], hp[1], parts[0].replace("\\x20", " "),
                                parts[1] if len(parts) > 1 else ""))
    return out


def parse_ss(text: str) -> List[Listener]:
    """Parse `ss -ltnp` output (Linux)."""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] != "LISTEN":
            continue
        hp = split_host_port(parts[3])
        if not hp:
            continue
        proc, pid = "?", ""
        m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
        if m:
            proc, pid = m.group(1), m.group(2)
        out.append(Listener(hp[0], hp[1], proc, pid))
    return out


def parse_netstat(text: str) -> List[Listener]:
    """Parse `netstat -an` output (macOS/BSD dot ports, Linux colon ports)."""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 6 or not parts[0].lower().startswith("tcp"):
            continue
        if "LISTEN" not in parts[5:]:
            continue
        local = parts[3]
        # Linux: 0.0.0.0:22 / :::22   macOS/BSD: 127.0.0.1.631 / *.22 / ::1.631
        hp = split_host_port(local, dot_port=not re.search(r":\d+$", local))
        if hp:
            out.append(Listener(hp[0], hp[1]))
    return out


def _run(cmd: Sequence[str]) -> Optional[str]:
    if not shutil.which(cmd[0]):
        return None
    try:
        res = subprocess.run(list(cmd), capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None
    return res.stdout if res.stdout.strip() else None


def collect_listeners() -> Tuple[str, List[Listener]]:
    """Try lsof, then ss, then netstat. Returns (tool used, listeners)."""
    attempts = [
        ("lsof", ["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], parse_lsof),
        ("ss", ["ss", "-ltnp"], parse_ss),
        ("netstat", ["netstat", "-an"], parse_netstat),
    ]
    for name, cmd, parser in attempts:
        text = _run(cmd)
        if text is None:
            continue
        got = parser(text)
        if got or name == "netstat":
            return name, got
    return "", []


def check_ports(report: Report, listeners: Iterable[Listener], tool: str = "",
                gateway_ports: Iterable[int] = (), allow_ports: Iterable[int] = (),
                agent_proc_regex: str = DEFAULT_AGENT_PROC) -> None:
    gateway_ports, allow_ports = set(gateway_ports), set(allow_ports)
    agent_re = re.compile(agent_proc_regex) if agent_proc_regex else None
    seen = set()
    listeners = list(listeners)
    if not tool and not listeners:
        report.add("ports", WARN, "listeners", "could not list ports (no lsof, ss or netstat found)",
                   "run `lsof -nP -iTCP -sTCP:LISTEN` or `ss -ltnp` by hand")
        return
    for l in sorted(listeners, key=lambda x: (x.port, x.host, x.process)):
        key = (l.host, l.port, l.process)
        if key in seen:
            continue
        seen.add(key)
        scope = classify_host(l.host)
        who = f"{l.process}" + (f" pid {l.pid}" if l.pid else "")
        target = f"{l.host}:{l.port} ({who})"
        if scope == "loopback":
            if l.port in gateway_ports:
                report.add("ports", PASS, target, "gateway port is loopback-only")
            continue  # loopback listeners are fine; summarised below
        if l.port in allow_ports:
            report.add("ports", PASS, target, f"bound to {scope} interfaces, allowed by --allow-port")
            continue
        agentish = l.port in gateway_ports or bool(agent_re and agent_re.search(l.process or ""))
        where = "every interface" if scope == "all" else "a non-loopback address"
        if agentish:
            report.add("ports", FAIL, target,
                       f"agent/gateway-like listener bound to {where}; anyone on your network can reach it",
                       "bind it to 127.0.0.1 (host: 127.0.0.1 / --host 127.0.0.1) and use an SSH tunnel "
                       "or authenticated reverse proxy for remote access")
        else:
            report.add("ports", WARN, target,
                       f"bound to {where}; confirm this service is meant to be reachable from the network",
                       "if not needed on the LAN, bind to 127.0.0.1 or stop it; otherwise add --allow-port")
    loop = sum(1 for (h, _p, _n) in seen if classify_host(h) == "loopback")
    exposed = sum(1 for (h, _p, _n) in seen if classify_host(h) != "loopback")
    report.add("ports", PASS if exposed == 0 else INFO, "summary",
               f"{len(seen)} listening TCP sockets via {tool or 'n/a'}: {loop} loopback-only, {exposed} exposed")


# ---------------------------------------------------------------------------
# 2. Permissions in the agent home (metadata only, never contents)
# ---------------------------------------------------------------------------

SENSITIVE_NAME = re.compile(
    r"(?i)(^\.env$|^\.env\..+|\.env$|token|secret|credential|passw|apikey|api_key|"
    r"\.pem$|\.key$|\.p12$|\.pfx$|\.kdbx$|^id_(rsa|ed25519|ecdsa|dsa)$|^auth\.json$|"
    r"^\.netrc$|^\.pgpass$|^\.npmrc$|^\.pypirc$|keystore|wallet|oauth|session.*\.json$|cookies)")
NOT_SENSITIVE = re.compile(r"(?i)(\.pub$|\.example$|\.sample$|\.template$|\.md$|\.py$|\.js$|\.ts$|\.lock$)")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "site-packages",
             ".cache", "cache", "dist", "build", ".tox", ".mypy_cache"}


def is_sensitive_name(name: str) -> bool:
    return bool(SENSITIVE_NAME.search(name)) and not NOT_SENSITIVE.search(name)


def mode_str(mode: int) -> str:
    return oct(stat.S_IMODE(mode))[2:].zfill(3)


def check_perms(report: Report, home: Path, max_files: int = 50000) -> None:
    try:
        st = home.lstat()
    except OSError as e:
        report.add("perms", FAIL, str(home), f"cannot stat agent home: {e.strerror}")
        return
    hm = st.st_mode
    if hm & stat.S_IWOTH:
        report.add("perms", FAIL, f"{home} (mode {mode_str(hm)})", "agent home is world-writable",
                   f"chmod 700 '{home}'")
    elif hm & (stat.S_IROTH | stat.S_IXOTH):
        report.add("perms", WARN, f"{home} (mode {mode_str(hm)})", "other users can list or enter the agent home",
                   f"chmod 700 '{home}'")
    else:
        report.add("perms", PASS, f"{home} (mode {mode_str(hm)})", "agent home is private")

    uid = os.getuid() if hasattr(os, "getuid") else None
    scanned = flagged = sensitive = 0
    truncated = False
    for root, dirs, files in os.walk(home, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            scanned += 1
            if scanned > max_files:
                truncated = True
                break
            if not is_sensitive_name(name):
                continue
            p = Path(root) / name
            try:
                fst = p.lstat()  # never follows symlinks, never opens the file
            except OSError:
                continue
            if stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
                continue
            sensitive += 1
            m = fst.st_mode
            rel = str(p)
            tag = f"{rel} (mode {mode_str(m)})"
            if m & (stat.S_IROTH | stat.S_IWOTH):
                what = "readable" if m & stat.S_IROTH else "writable"
                if m & stat.S_IROTH and m & stat.S_IWOTH:
                    what = "readable and writable"
                report.add("perms", FAIL, tag, f"secret-looking file is world-{what}", f"chmod 600 '{rel}'")
                flagged += 1
            elif m & (stat.S_IRGRP | stat.S_IWGRP):
                report.add("perms", WARN, tag, "secret-looking file is group-accessible", f"chmod 600 '{rel}'")
                flagged += 1
            elif uid is not None and fst.st_uid != uid:
                report.add("perms", WARN, tag, "secret-looking file is owned by a different user",
                           "check who created it; agent secrets should belong to the agent's user")
                flagged += 1
        if truncated:
            break
    if truncated:
        report.add("perms", WARN, str(home), f"stopped after {max_files} files; raise --max-files to scan everything")
    report.add("perms", PASS if flagged == 0 else INFO, "summary",
               f"{sensitive} secret-looking files checked (of {min(scanned, max_files)} scanned), {flagged} with loose permissions")


# ---------------------------------------------------------------------------
# 3. Secret-looking strings in config files (masked)
# ---------------------------------------------------------------------------

SECRET_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("private key block", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----()")),
    ("Anthropic API key", re.compile(r"\b(sk-ant-[A-Za-z0-9_\-]{20,})")),
    ("OpenRouter API key", re.compile(r"\b(sk-or-v1-[A-Za-z0-9]{20,})")),
    ("OpenAI-style API key", re.compile(r"\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,})")),
    ("GitHub token", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("Slack token", re.compile(r"\b(xox[abposr]-[A-Za-z0-9\-]{10,})")),
    ("AWS access key id", re.compile(r"\b((?:AKIA|ASIA)[A-Z0-9]{16})\b")),
    ("Google API key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})")),
    ("Stripe secret key", re.compile(r"\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})")),
    ("Hugging Face token", re.compile(r"\b(hf_[A-Za-z0-9]{30,})")),
    ("Telegram bot token", re.compile(r"\b(\d{8,10}:[A-Za-z0-9_\-]{35})\b")),
    ("Discord bot token", re.compile(r"\b([MN][A-Za-z\d]{23,25}\.[\w\-]{6}\.[\w\-]{27,})")),
    ("JSON Web Token", re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})")),
    ("URL with embedded password", re.compile(r"[a-z][a-z0-9+.\-]*://[^\s:/@]+:([^\s@/]{6,})@")),
    ("generic secret assignment", re.compile(
        r"(?i)[\"']?[A-Za-z0-9_.\-]*(?:api[_\-]?key|secret|token|passw(?:or)?d|passwd|auth[_\-]?key|"
        r"private[_\-]?key|access[_\-]?key|bearer)[A-Za-z0-9_.\-]*[\"']?\s*[:=]\s*[\"']?([^\s\"',#}]{12,})")),
]

PLACEHOLDER = re.compile(
    r"(?i)^(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|<[^>]*>|\{\{.*\}\}|x{6,}|\*{4,}|\.{3,}|"
    r".*(your|example|changeme|change_me|placeholder|dummy|redacted|replace|insert|todo|xxxx|fake|sample).*|"
    r"env:.*|os\.environ.*|null|none|true|false)$")


def mask(value: str) -> str:
    """Never reveals any character of the secret; only its length."""
    return f"[masked, {len(value)} chars]"


def looks_like_placeholder(value: str) -> bool:
    v = value.strip().strip("\"'")
    if PLACEHOLDER.match(v):
        return True
    return len(set(v)) <= 3  # aaaaaaaaaaaa, 000000000000


def scan_text_for_secrets(text: str) -> List[Tuple[int, str, str]]:
    """Return (line number, pattern name, masked value). Never returns the raw value."""
    hits = []
    for lineno, line in enumerate(text.splitlines(), 1):
        taken: List[Tuple[int, int]] = []
        for pname, rx in SECRET_PATTERNS:
            for m in rx.finditer(line):
                start, end = m.span(1)
                value = m.group(1)
                if pname == "private key block":
                    value, start, end = "PRIVATE KEY", m.start(), m.end()
                if any(start < e and s < end for s, e in taken):
                    continue  # already reported by a more specific pattern
                if pname in ("generic secret assignment", "URL with embedded password") and looks_like_placeholder(value):
                    continue
                taken.append((start, end))
                hits.append((lineno, pname, mask(value)))
    return hits


CONFIG_GLOBS = ("config.yaml", "config.yml", "config.json", "config.toml", "settings.json",
                "settings.yaml", ".env", "*.env", ".env.*", "*.ini", "*.conf", "*.cfg")


def default_config_files(home: Path) -> List[Path]:
    found = []
    for pattern in CONFIG_GLOBS:
        for p in sorted(home.glob(pattern)):
            if p.is_file() and not p.is_symlink() and p not in found:
                found.append(p)
    return found


def check_secrets(report: Report, files: Sequence[Path], max_bytes: int = 2_000_000) -> None:
    if not files:
        report.add("secrets", INFO, "summary", "no config files given or found; pass --config FILE to scan one")
        return
    total = 0
    for path in files:
        try:
            st = path.stat()
        except OSError as e:
            report.add("secrets", WARN, str(path), f"cannot read: {e.strerror}")
            continue
        if not stat.S_ISREG(st.st_mode):
            report.add("secrets", WARN, str(path), "not a regular file, skipped")
            continue
        if st.st_size > max_bytes:
            report.add("secrets", WARN, str(path), f"larger than {max_bytes} bytes, skipped (raise --max-bytes)")
            continue
        try:
            with open(path, "rb") as fh:  # read-only
                raw = fh.read()
        except OSError as e:
            report.add("secrets", WARN, str(path), f"cannot read: {e.strerror}")
            continue
        if b"\x00" in raw[:8192]:
            report.add("secrets", INFO, str(path), "binary file, skipped")
            continue
        text = raw.decode("utf-8", errors="replace")
        del raw
        world = bool(st.st_mode & stat.S_IROTH)
        hits = scan_text_for_secrets(text)
        del text
        total += len(hits)
        if not hits:
            report.add("secrets", PASS, str(path), "no secret-looking values found")
        for lineno, pname, masked in hits:
            level = FAIL if world else WARN
            why = "plaintext secret in a world-readable file" if world else "plaintext secret in a config file"
            report.add("secrets", level, f"{path}:{lineno}", f"{pname} {masked}: {why}",
                       "keep it only in a chmod-600 .env or the OS keychain; rotate it if this file was ever "
                       "shared, committed, pasted or synced")
    report.add("secrets", PASS if total == 0 else INFO, "summary",
               f"{len(files)} config files scanned, {total} secret-looking values (all masked)")


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

SECTION_TITLES = {"ports": "1. Listening ports", "perms": "2. File permissions in agent home",
                  "secrets": "3. Secrets in config files"}


def render_text(report: Report, home: Path, color: bool = False) -> str:
    paint = {PASS: "32", WARN: "33", FAIL: "31", INFO: "36"}

    def tag(level: str) -> str:
        t = f"[{level}]"
        return f"\033[{paint[level]}m{t}\033[0m" if color else t

    lines = [f"Agent Lockdown audit v{VERSION} (read-only)", f"agent home: {home}", ""]
    for check in ("ports", "perms", "secrets"):
        items = [f for f in report.findings if f.check == check]
        if not items:
            continue
        lines.append(SECTION_TITLES[check])
        for f in items:
            lines.append(f"  {tag(f.level)} {f.target}: {f.message}")
            if f.fix and f.level in (WARN, FAIL):
                lines.append(f"         fix: {f.fix}")
        lines.append("")
    c = report.counts()
    verdict = report.worst()
    lines.append(f"Result: {tag(verdict)}  {c[PASS]} pass, {c[WARN]} warn, {c[FAIL]} fail")
    lines.append("Nothing was changed. Fixes above are suggestions; apply them yourself.")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="audit.py",
        description="Read-only security audit for a self-hosted AI agent. Never modifies anything.")
    p.add_argument("--home", required=True, help="agent home directory to check (e.g. the folder holding .env/config)")
    p.add_argument("--config", action="append", default=[], metavar="FILE",
                   help="config file to scan for secrets (repeatable). Default: config.*/.env files at the top of --home")
    p.add_argument("--gateway-port", action="append", type=int, default=[], metavar="N",
                   help="your agent gateway port(s): FAIL if exposed beyond loopback (repeatable)")
    p.add_argument("--allow-port", action="append", type=int, default=[], metavar="N",
                   help="port you intentionally expose to the network: reported as PASS (repeatable)")
    p.add_argument("--skip-ports", action="store_true", help="skip the listening-port check")
    p.add_argument("--skip-perms", action="store_true", help="skip the file-permission check")
    p.add_argument("--skip-secrets", action="store_true", help="skip the config secret scan")
    p.add_argument("--max-files", type=int, default=50000, help="stop the permission walk after N files")
    p.add_argument("--max-bytes", type=int, default=2_000_000, help="skip config files larger than this")
    p.add_argument("--json", action="store_true", help="machine-readable output for agents")
    p.add_argument("--color", action="store_true", help="colored terminal output")
    p.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return p


def run(argv: Optional[Sequence[str]] = None) -> Tuple[int, Report, Path]:
    args = build_parser().parse_args(argv)
    home = Path(os.path.expanduser(args.home)).absolute()
    report = Report()
    if not home.is_dir():
        report.add("perms", FAIL, str(home), "agent home does not exist or is not a directory")
        return 3, report, home
    if not args.skip_ports:
        tool, listeners = collect_listeners()
        check_ports(report, listeners, tool, args.gateway_port, args.allow_port)
    if not args.skip_perms:
        check_perms(report, home, args.max_files)
    if not args.skip_secrets:
        files = [Path(os.path.expanduser(c)).absolute() for c in args.config] or default_config_files(home)
        check_secrets(report, files, args.max_bytes)
    code = {PASS: 0, INFO: 0, WARN: 1, FAIL: 2}[report.worst()]
    return code, report, home


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    code, report, home = run(argv)
    if args.json:
        c = report.counts()
        print(json.dumps({"version": VERSION, "home": str(home), "result": report.worst(),
                          "counts": {"pass": c[PASS], "warn": c[WARN], "fail": c[FAIL], "info": c[INFO]},
                          "findings": [asdict(f) for f in report.findings]}, indent=2))
    else:
        print(render_text(report, home, color=args.color and sys.stdout.isatty()))
    return code


if __name__ == "__main__":
    sys.exit(main())
