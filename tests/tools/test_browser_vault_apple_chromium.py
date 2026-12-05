"""Real Chromium test: local fixtures impersonate the two origins in an isolated browser only."""
import base64
import hashlib
import json
import logging
import os
import ssl
import subprocess
import threading
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from websockets.sync.client import connect

from tools import browser_vault_tool as vault
from tools.browser_supervisor import CDPSupervisor

TOP_HOST = "account.apple.com"
FRAME_HOST = "idmsa.apple.com"
SYNTHETIC = "024681"


class FixtureSite(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        pages = {
            (TOP_HOST, "/sign-in"): f'<iframe title="Apple sign-in" src="https://{FRAME_HOST}/challenge"></iframe>',
            (TOP_HOST, "/opaque"): (f'<iframe sandbox="allow-scripts" title="Opaque" '
                                    f'src="https://{FRAME_HOST}/challenge"></iframe>'),
            (FRAME_HOST, "/challenge"): (
                '<h1>Two-factor authentication</h1>' + ''.join(
                    f'<input type="tel" autocomplete="off" aria-label="Verification Code Digit {i}">'
                    for i in range(1, 7)
                ) + f'''<script>
                window.addEventListener('input', () => {{
                  const digits = Array.from(document.querySelectorAll('input'), e => e.value).join('');
                  if (digits === {json.dumps(SYNTHETIC)}) document.body.dataset.accepted = 'true';
                }});
                </script>'''
            ),
        }
        self.server.fixture_requests.append((self.headers.get("Host"), self.path))
        text = pages.get((self.headers.get("Host"), self.path))
        data = (("<!doctype html><meta charset=utf-8><body>" + text) if text else "").encode()
        self.send_response(200 if text else 404)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def fixture_tls(directory):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Hermes test fixture")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().issuer_name(name).subject_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(TOP_HOST), x509.DNSName(FRAME_HOST)]),
                           critical=False).sign(key, hashes.SHA256()))
    private, public = directory / "fixture-key.pem", directory / "fixture-cert.pem"
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    public.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    pin = base64.b64encode(hashlib.sha256(spki).digest()).decode()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(public, private)
    return ctx, pin


def test_masked_prompt_fills_apple_iframe_in_real_chromium(tmp_path, caplog):
    caplog.set_level(logging.DEBUG, logger="websockets.client")
    executable = os.environ.get("HERMES_TEST_CHROME")
    if not executable or not Path(executable).is_file():
        pytest.skip("set HERMES_TEST_CHROME to a local Chromium executable")
    ctx, pin = fixture_tls(tmp_path)
    server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureSite)
    server.fixture_requests = []
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_port
    profile = tmp_path / "chrome"
    proc = subprocess.Popen([
        executable, "--headless=new", "--no-first-run", "--no-proxy-server", "--disable-background-networking",
        "--disable-component-update", "--remote-debugging-port=0", f"--user-data-dir={profile}",
        f"--ignore-certificate-errors-spki-list={pin}",
        f"--host-resolver-rules=MAP {TOP_HOST} 127.0.0.1:{port}, MAP {FRAME_HOST} 127.0.0.1:{port}, MAP * ~NOTFOUND",
        "about:blank",
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    supervisor = None
    endpoint = None
    try:
        deadline = time.monotonic() + 15
        ap = profile / "DevToolsActivePort"
        while not ap.exists() and proc.poll() is None and time.monotonic() < deadline:
            time.sleep(.1)
        local_port = int(ap.read_text().splitlines()[0])
        with urllib.request.urlopen(f"http://127.0.0.1:{local_port}/json/version", timeout=4) as res:
            endpoint = json.load(res)["webSocketDebuggerUrl"]
        supervisor = CDPSupervisor("apple-otp-fixture", endpoint)
        supervisor.start()
        session = supervisor.current_page_session()
        supervisor.evaluate_runtime(f'location.assign("https://{TOP_HOST}/sign-in")', session_id=session)
        while time.monotonic() < deadline:
            frame = supervisor.isolated_child_context(session_id=session, top_origin=f"https://{TOP_HOST}",
                                                      child_origin=f"https://{FRAME_HOST}")
            if frame is not None:
                ready = supervisor.evaluate_runtime("document.querySelectorAll('input').length", session_id=session,
                                                    context_id=frame)
                if ready.get("result") == 6:
                    break
            time.sleep(.1)
        else:
            pytest.fail(f"Local challenge did not load: {server.fixture_requests}; "
                        f"{supervisor.evaluate_runtime('({href:location.href,title:document.title})')}; "
                        f"{supervisor.snapshot().frame_tree}")
        from scripts.apple_otp_prompt import apply_apple_code
        prompts = []
        result = apply_apple_code(profile, lambda site, _: prompts.append(site) or SYNTHETIC,
                                  verify_timeout=0)
        assert SYNTHETIC not in json.dumps(result)
        assert result["filled_fields"] == 6, result
        assert prompts == [FRAME_HOST]
        assert not any('Runtime.evaluate' in rec.getMessage() for rec in caplog.records)
        readback = supervisor.evaluate_runtime(
            "({accepted:document.body.dataset.accepted==='true', "
            "stamped:[...document.querySelectorAll('input')].some(e=>e.getAttributeNames().some(n=>n.startsWith('data-hermes-vault-slot-')))})",
            session_id=session, context_id=frame)
        assert readback.get("result") == {"accepted": True, "stamped": False}, readback
        assert not supervisor.focus_page(f"https://{TOP_HOST}", target_id="missing-target")["ok"]
        before = server.fixture_requests.count((FRAME_HOST, "/challenge"))
        supervisor.evaluate_runtime(f'location.assign("https://{TOP_HOST}/opaque")', session_id=session)
        deadline = time.monotonic() + 6
        while server.fixture_requests.count((FRAME_HOST, "/challenge")) == before and time.monotonic() < deadline:
            time.sleep(.1)
        assert server.fixture_requests.count((FRAME_HOST, "/challenge")) > before
        assert supervisor.isolated_child_context(session_id=session, top_origin=f"https://{TOP_HOST}",
                                                 child_origin=f"https://{FRAME_HOST}") is None
    finally:
        if supervisor is not None:
            supervisor.stop()
        if endpoint:
            try:
                with connect(endpoint, open_timeout=2) as ws:
                    ws.send(json.dumps({"id": 1, "method": "Browser.close"}))
                proc.wait(timeout=4)
            except (OSError, subprocess.TimeoutExpired):
                pass
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=4)
        server.shutdown()
        server.server_close()
