"""Agent Lockdown audit tests.

Everything runs against throwaway temp dirs filled with FAKE secrets that are
assembled at runtime (so this file itself never contains a real-looking token).
No test points the audit at a real agent home.
"""

from __future__ import annotations

import builtins
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

KIT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KIT))

import audit  # noqa: E402

# Fake secrets, built from pieces. None of these are real credentials.
FAKE_ANTHROPIC = "sk-" + "ant-" + "api03-" + "FAKEfakeFAKEfake1234567890abcdef"
FAKE_OPENAI = "sk-" + "proj-" + "FAKE0000fake1111FAKE2222fake"
FAKE_GITHUB = "gh" + "p_" + "FAKEfakeFAKEfakeFAKEfakeFAKEfake1234"
FAKE_TELEGRAM = "1234567890" + ":" + "AA" + "Fake" * 8 + "1"  # 35 chars after the colon
FAKE_AWS = "AK" + "IA" + "FAKEFAKEFAKE1234"
FAKE_GENERIC = "s3cr3t-" + "Value-9f8e7d6c5b4a"
FAKE_DB_PASS = "hunter2" + "hunter2"
ALL_FAKES = [FAKE_ANTHROPIC, FAKE_OPENAI, FAKE_GITHUB, FAKE_TELEGRAM, FAKE_AWS, FAKE_GENERIC, FAKE_DB_PASS]


def snapshot(root: Path) -> dict:
    """mode + size + mtime + sha1 of every file and dir under root."""
    out = {}
    for p in sorted(root.rglob("*")) + [root]:
        st = p.lstat()
        digest = hashlib.sha1(p.read_bytes()).hexdigest() if p.is_file() and not p.is_symlink() else ""
        out[str(p)] = (stat.S_IMODE(st.st_mode), st.st_size, st.st_mtime_ns, digest)
    return out


class TempHome(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="agent-lockdown-test-")
        self.home = Path(self._tmp.name) / "agent-home"
        self.home.mkdir(mode=0o700)
        os.chmod(self.home, 0o700)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel: str, text: str, mode: int = 0o600) -> Path:
        p = self.home / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        os.chmod(p, mode)
        return p


# ---------------------------------------------------------------------------
class TestPortParsing(unittest.TestCase):
    LSOF = (
        "COMMAND     PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
        "python3   111 me    3u  IPv4 0x1      0t0  TCP 127.0.0.1:8642 (LISTEN)\n"
        "node      222 me   20u  IPv4 0x2      0t0  TCP *:18789 (LISTEN)\n"
        "node      222 me   21u  IPv6 0x3      0t0  TCP [::1]:18789 (LISTEN)\n"
        "ollama    333 me    5u  IPv4 0x4      0t0  TCP 0.0.0.0:11434 (LISTEN)\n"
        "rapportd  444 me    9u  IPv6 0x5      0t0  TCP *:49152 (LISTEN)\n"
        "nginx     555 me    9u  IPv4 0x6      0t0  TCP 192.168.1.5:80 (LISTEN)\n"
    )
    SS = (
        "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        'LISTEN 0      128    127.0.0.1:8642     0.0.0.0:*     users:(("python3",pid=111,fd=3))\n'
        'LISTEN 0      128    0.0.0.0:11434      0.0.0.0:*     users:(("ollama",pid=333,fd=5))\n'
        'LISTEN 0      128    [::]:22            [::]:*        users:(("sshd",pid=9,fd=4))\n'
    )
    NETSTAT_BSD = (
        "Active Internet connections (including servers)\n"
        "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n"
        "tcp4       0      0  127.0.0.1.8642         *.*                    LISTEN\n"
        "tcp46      0      0  *.11434                *.*                    LISTEN\n"
        "tcp6       0      0  ::1.631                *.*                    LISTEN\n"
        "tcp4       0      0  10.1.1.1.5000          10.1.1.2.6000          ESTABLISHED\n"
    )
    NETSTAT_LINUX = (
        "Proto Recv-Q Send-Q Local Address           Foreign Address         State\n"
        "tcp        0      0 127.0.0.1:8642          0.0.0.0:*               LISTEN\n"
        "tcp6       0      0 :::22                   :::*                    LISTEN\n"
    )

    def test_lsof(self):
        got = [(l.host, l.port, l.process) for l in audit.parse_lsof(self.LSOF)]
        self.assertIn(("127.0.0.1", 8642, "python3"), got)
        self.assertIn(("*", 18789, "node"), got)
        self.assertIn(("::1", 18789, "node"), got)
        self.assertIn(("0.0.0.0", 11434, "ollama"), got)
        self.assertEqual(len(got), 6)

    def test_ss(self):
        got = [(l.host, l.port, l.process, l.pid) for l in audit.parse_ss(self.SS)]
        self.assertEqual(got, [("127.0.0.1", 8642, "python3", "111"), ("0.0.0.0", 11434, "ollama", "333"),
                               ("::", 22, "sshd", "9")])

    def test_netstat_bsd(self):
        got = [(l.host, l.port) for l in audit.parse_netstat(self.NETSTAT_BSD)]
        self.assertEqual(got, [("127.0.0.1", 8642), ("*", 11434), ("::1", 631)])

    def test_netstat_linux(self):
        got = [(l.host, l.port) for l in audit.parse_netstat(self.NETSTAT_LINUX)]
        self.assertEqual(got, [("127.0.0.1", 8642), ("::", 22)])

    def test_classify(self):
        for h in ("127.0.0.1", "127.0.1.1", "::1", "localhost", "::ffff:127.0.0.1"):
            self.assertEqual(audit.classify_host(h), "loopback", h)
        for h in ("0.0.0.0", "*", "::", "[::]"):
            self.assertEqual(audit.classify_host(h), "all", h)
        self.assertEqual(audit.classify_host("192.168.1.5"), "specific")

    def test_port_levels(self):
        r = audit.Report()
        audit.check_ports(r, audit.parse_lsof(self.LSOF), "lsof", gateway_ports=[8642], allow_ports=[80])
        by = {(f.target.split(" ")[0]): f.level for f in r.findings if f.target != "summary"}
        self.assertEqual(by["127.0.0.1:8642"], "PASS")   # gateway on loopback
        self.assertEqual(by["*:18789"], "WARN")          # generic process name, exposed
        self.assertEqual(by["0.0.0.0:11434"], "FAIL")    # ollama on all interfaces
        self.assertEqual(by["*:49152"], "WARN")          # unknown service, exposed
        self.assertEqual(by["192.168.1.5:80"], "PASS")   # allow-listed
        self.assertNotIn("[::1]:18789", by)              # loopback non-gateway: summarised only
        self.assertEqual(r.worst(), "FAIL")

    def test_gateway_port_flag_forces_fail(self):
        r = audit.Report()
        ls = [audit.Listener("0.0.0.0", 9999, "mystery")]
        audit.check_ports(r, ls, "lsof")
        self.assertEqual(r.findings[0].level, "WARN")
        r = audit.Report()
        audit.check_ports(r, ls, "lsof", gateway_ports=[9999])
        self.assertEqual(r.findings[0].level, "FAIL")

    def test_all_loopback_passes(self):
        r = audit.Report()
        audit.check_ports(r, [audit.Listener("127.0.0.1", 8642, "hermes")], "lsof")
        self.assertEqual(r.worst(), "PASS")

    def test_no_tool(self):
        r = audit.Report()
        audit.check_ports(r, [], "")
        self.assertEqual(r.worst(), "WARN")


# ---------------------------------------------------------------------------
class TestPerms(TempHome):
    def test_sensitive_names(self):
        for n in (".env", "prod.env", ".env.local", "bot_token", "token.txt", "auth.json", "id_ed25519",
                  "server.pem", "client_secret.json", ".netrc", "credentials"):
            self.assertTrue(audit.is_sensitive_name(n), n)
        for n in ("README.md", "id_ed25519.pub", ".env.example", "notes.txt", "token_utils.py", "config.yaml"):
            self.assertFalse(audit.is_sensitive_name(n), n)

    def test_levels(self):
        self.write(".env", "X=1\n", 0o644)                  # world-readable -> FAIL
        self.write("secrets/bot_token", "x\n", 0o640)       # group-readable -> WARN
        self.write("auth.json", "{}\n", 0o600)              # private -> no finding
        self.write("notes.txt", "x\n", 0o644)               # not sensitive -> ignored
        self.write("prod.env", "x\n", 0o666)                # world-writable too -> FAIL
        r = audit.Report()
        audit.check_perms(r, self.home)
        levels = {Path(f.target.split(" (")[0]).name: f.level for f in r.findings if f.target != "summary"}
        self.assertEqual(levels[".env"], "FAIL")
        self.assertEqual(levels["bot_token"], "WARN")
        self.assertEqual(levels["prod.env"], "FAIL")
        self.assertNotIn("auth.json", levels)
        self.assertNotIn("notes.txt", levels)
        self.assertEqual(levels["agent-home"], "PASS")
        summary = [f for f in r.findings if f.target == "summary"][0]
        self.assertIn("4 secret-looking files", summary.message)
        self.assertIn("3 with loose permissions", summary.message)

    def test_home_world_readable(self):
        os.chmod(self.home, 0o755)
        r = audit.Report()
        audit.check_perms(r, self.home)
        self.assertEqual(r.findings[0].level, "WARN")
        os.chmod(self.home, 0o777)
        r = audit.Report()
        audit.check_perms(r, self.home)
        self.assertEqual(r.findings[0].level, "FAIL")
        os.chmod(self.home, 0o700)

    def test_never_opens_files(self):
        self.write(".env", "TOKEN=" + FAKE_GENERIC + "\n", 0o644)
        self.write("bot_token", FAKE_TELEGRAM, 0o644)
        real_open = builtins.open

        def guarded(path, *a, **k):
            if str(self.home) in str(path):
                raise AssertionError(f"permission check opened {path}")
            return real_open(path, *a, **k)

        with mock.patch("builtins.open", guarded), mock.patch("io.open", guarded):
            r = audit.Report()
            audit.check_perms(r, self.home)
        self.assertEqual(r.worst(), "FAIL")

    def test_symlinks_not_followed(self):
        outside = Path(self._tmp.name) / "outside.env"
        outside.write_text("x")
        os.chmod(outside, 0o644)
        (self.home / "link.env").symlink_to(outside)
        r = audit.Report()
        audit.check_perms(r, self.home)
        self.assertEqual(r.worst(), "PASS")

    def test_skips_noise_dirs(self):
        self.write("node_modules/pkg/.env", "x", 0o644)
        r = audit.Report()
        audit.check_perms(r, self.home)
        self.assertEqual(r.worst(), "PASS")

    def test_missing_home(self):
        r = audit.Report()
        audit.check_perms(r, self.home / "nope")
        self.assertEqual(r.worst(), "FAIL")


# ---------------------------------------------------------------------------
class TestSecrets(TempHome):
    CONFIG = "\n".join([
        "# agent config",                                   # 1
        "model: some-model",                                # 2
        f"anthropic_api_key: {FAKE_ANTHROPIC}",             # 3
        f"OPENAI_API_KEY={FAKE_OPENAI}",                    # 4
        f'  "github": "{FAKE_GITHUB}",',                    # 5
        f"telegram_bot_token: '{FAKE_TELEGRAM}'",           # 6
        f"aws_access_key_id = {FAKE_AWS}",                  # 7
        f"webhook_secret: {FAKE_GENERIC}",                  # 8
        f"database_url: postgres://app:{FAKE_DB_PASS}@db.local:5432/app",  # 9
        "api_key: ${OPENAI_API_KEY}",                       # 10 placeholder
        "token: <your-token-here>",                         # 11 placeholder
        "password: changeme-please-now",                    # 12 placeholder
        "max_tokens: 4096",                                 # 13 not a secret
        "-----BEGIN " + "OPENSSH PRIVATE KEY-----",         # 14
    ]) + "\n"

    def test_detects_and_masks(self):
        hits = audit.scan_text_for_secrets(self.CONFIG)
        lines = {ln: name for ln, name, _ in hits}
        self.assertEqual(lines.get(3), "Anthropic API key")
        self.assertEqual(lines.get(4), "OpenAI-style API key")
        self.assertEqual(lines.get(5), "GitHub token")
        self.assertEqual(lines.get(6), "Telegram bot token")
        self.assertEqual(lines.get(7), "AWS access key id")
        self.assertEqual(lines.get(8), "generic secret assignment")
        self.assertEqual(lines.get(9), "URL with embedded password")
        self.assertEqual(lines.get(14), "private key block")
        for ln in (1, 2, 10, 11, 12, 13):
            self.assertNotIn(ln, lines, f"false positive on line {ln}")
        self.assertEqual(len(hits), 8, hits)  # one finding per secret, no double counting
        blob = json.dumps(hits)
        for fake in ALL_FAKES:
            self.assertNotIn(fake, blob)
            self.assertNotIn(fake[-6:], blob)  # not even a suffix leaks

    def test_mask_reveals_nothing(self):
        m = audit.mask(FAKE_ANTHROPIC)
        self.assertEqual(m, f"[masked, {len(FAKE_ANTHROPIC)} chars]")
        self.assertNotIn("FAKE", m)
        self.assertNotIn("sk-", m)
        self.assertNotIn("abcdef", m)

    def test_levels_depend_on_file_mode(self):
        private = self.write("config.yaml", self.CONFIG, 0o600)
        public = self.write("shared.yaml", self.CONFIG, 0o644)
        clean = self.write("clean.yaml", "model: x\napi_key: ${KEY}\n", 0o644)
        r = audit.Report()
        audit.check_secrets(r, [private, public, clean])
        lv = {}
        for f in r.findings:
            lv.setdefault(f.target.rsplit(":", 1)[0] if ":" in f.target else f.target, set()).add(f.level)
        self.assertEqual(lv[str(private)], {"WARN"})
        self.assertEqual(lv[str(public)], {"FAIL"})
        self.assertEqual(lv[str(clean)], {"PASS"})
        self.assertIn(f"{private}:3", [f.target for f in r.findings])

    def test_default_config_discovery(self):
        self.write("config.yaml", "a: 1\n")
        self.write(".env", "a=1\n")
        self.write("deep/config.yaml", "a: 1\n")
        found = {p.name for p in audit.default_config_files(self.home)}
        self.assertEqual(found, {"config.yaml", ".env"})

    def test_binary_and_missing(self):
        b = self.home / "blob.bin"
        b.write_bytes(b"\x00\x01" + FAKE_GITHUB.encode())
        r = audit.Report()
        audit.check_secrets(r, [b, self.home / "missing.yaml"])
        levels = [f.level for f in r.findings if f.target != "summary"]
        self.assertEqual(levels, ["INFO", "WARN"])


# ---------------------------------------------------------------------------
class TestEndToEnd(TempHome):
    def make_messy_home(self):
        self.write(".env", f"ANTHROPIC_API_KEY={FAKE_ANTHROPIC}\nTELEGRAM_BOT_TOKEN={FAKE_TELEGRAM}\n", 0o644)
        self.write("config.yaml", f"model: x\ngithub_token: {FAKE_GITHUB}\n", 0o600)
        self.write("auth/session_token", FAKE_GENERIC, 0o640)
        self.write("README.md", "hello\n", 0o644)

    def test_read_only_and_no_leaks(self):
        self.make_messy_home()
        before = snapshot(self.home)
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = audit.main(["--home", str(self.home), "--skip-ports"])
        after = snapshot(self.home)
        self.assertEqual(before, after, "audit modified the agent home")
        out = buf.getvalue()
        self.assertEqual(code, 2)
        self.assertIn("[FAIL]", out)
        self.assertIn(".env:1", out)
        self.assertIn("Anthropic API key [masked,", out)
        self.assertIn("chmod 600", out)
        for fake in ALL_FAKES:
            self.assertNotIn(fake, out)

    def test_json_output(self):
        self.make_messy_home()
        buf = io.StringIO()
        with redirect_stdout(buf):
            audit.main(["--home", str(self.home), "--skip-ports", "--json"])
        data = json.loads(buf.getvalue())
        self.assertEqual(data["result"], "FAIL")
        self.assertGreaterEqual(data["counts"]["fail"], 1)
        self.assertEqual({f["check"] for f in data["findings"]}, {"perms", "secrets"})
        for fake in ALL_FAKES:
            self.assertNotIn(fake, buf.getvalue())

    def test_clean_home_passes(self):
        self.write(".env", "KEY=${FROM_KEYCHAIN}\n", 0o600)
        self.write("config.yaml", "model: x\napi_key: ${KEY}\n", 0o600)
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = audit.main(["--home", str(self.home), "--skip-ports"])
        self.assertEqual(code, 0, buf.getvalue())
        self.assertIn("Result: [PASS]", buf.getvalue())

    def test_explicit_config_flag(self):
        cfg = Path(self._tmp.name) / "elsewhere.toml"
        cfg.write_text(f'token = "{FAKE_GENERIC}"\n')
        os.chmod(cfg, 0o600)
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = audit.main(["--home", str(self.home), "--skip-ports", "--skip-perms", "--config", str(cfg)])
        self.assertEqual(code, 1)
        self.assertIn("elsewhere.toml:1", buf.getvalue())
        self.assertNotIn(FAKE_GENERIC, buf.getvalue())

    def test_bad_home(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = audit.main(["--home", str(self.home / "does-not-exist"), "--skip-ports"])
        self.assertEqual(code, 3)

    def test_home_is_required(self):
        with self.assertRaises(SystemExit), redirect_stdout(io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            audit.main([])

    def test_cli_subprocess_with_port_check(self):
        """Full CLI run, port check included (lsof/ss/netstat are read-only listings)."""
        self.make_messy_home()
        before = snapshot(self.home)
        res = subprocess.run([sys.executable, str(KIT / "audit.py"), "--home", str(self.home), "--json"],
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(snapshot(self.home), before)
        self.assertEqual(res.returncode, 2, res.stderr)
        data = json.loads(res.stdout)
        self.assertIn("ports", {f["check"] for f in data["findings"]})
        for fake in ALL_FAKES:
            self.assertNotIn(fake, res.stdout + res.stderr)

    def test_source_has_no_write_calls(self):
        """Static guard: audit.py contains no file-mutating calls."""
        src = (KIT / "audit.py").read_text()
        for bad in ("os.chmod", "os.remove", "os.unlink", "os.rename", "shutil.rmtree", "shutil.move",
                    ".write_text(", ".write_bytes(", ".unlink(", ".chmod(", "os.kill", "'w'", '"w"', "'a'", '"a"',
                    "'wb'", '"wb"', "os.replace", ".rmdir(", ".mkdir("):
            self.assertNotIn(bad, src, f"audit.py contains {bad}")


if __name__ == "__main__":
    unittest.main()
