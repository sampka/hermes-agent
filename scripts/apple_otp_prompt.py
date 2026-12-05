"""Local masked handoff for an already-open Apple Account challenge.

Run from the source checkout with ``python -m scripts.apple_otp_prompt``.
No code is accepted on stdin, the command line, or through chat. The prompt
runs on the Windows desktop and the patched vault tool submits it in memory.
"""
from __future__ import annotations

import argparse
import json
import re
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, build_opener

from agent.vault_backends import unlock
from tools import browser_vault_tool as vault
from tools.browser_supervisor import SUPERVISOR_REGISTRY


def _apple_tab(url: str) -> bool:
    site = urlsplit(url)
    return (site.scheme, site.netloc, site.path) == ("https", "account.apple.com", "/sign-in")


def _existing_browser(profile: Path) -> tuple[str, str]:
    lines = (profile / "DevToolsActivePort").read_text(encoding="utf-8").splitlines()
    port = int(lines[0])
    if not 1 <= port <= 65535 or len(lines) != 2 or not re.fullmatch(r"/devtools/browser/[a-fA-F0-9-]+", lines[1]):
        raise ValueError("The browser's local debugging endpoint is invalid.")
    address = f"127.0.0.1:{port}"
    expected = f"ws://{address}{lines[1]}"
    opener = build_opener(ProxyHandler({}))
    with opener.open(f"http://{address}/json/version", timeout=3) as res:
        if json.load(res).get("webSocketDebuggerUrl") != expected:
            raise ValueError("The running browser does not match the selected profile.")
    with opener.open(f"http://{address}/json/list", timeout=3) as res:
        targets = [t["id"] for t in json.load(res) if t.get("type") == "page" and _apple_tab(t.get("url", ""))]
    if len(targets) != 1:
        raise ValueError("Expected exactly one open Apple Account sign-in tab in this browser.")
    return expected, targets[0]


def apply_apple_code(profile: Path, prompt: unlock.CodePrompt, *, verify_timeout: float = 15.0) -> dict:
    """Send the response to a trusted, private prompt through the origin-pinned vault."""
    endpoint, target = _existing_browser(profile)
    task_id = f"private-apple-otp-{uuid.uuid4().hex}"
    supervisor = SUPERVISOR_REGISTRY.get_or_start(task_id, endpoint)
    prior = unlock.get_code_prompt_callback()

    def only_apple(site, hint):
        return prompt(site, hint) if site == "idmsa.apple.com" else ""

    try:
        focused = supervisor.focus_page("https://account.apple.com", target_id=target)
        session = focused.get("session_id")
        if not focused.get("ok") or not session or not _apple_tab(focused.get("url", "")):
            return {"success": False, "verified": False, "error_type": "apple_tab_moved"}
        unlock.set_code_prompt_callback(only_apple)
        outcome = json.loads(vault.enter_apple_code_on_pinned_tab(task_id, session_id=session))
        outcome["verified"] = False
        if outcome.get("success"):
            deadline = time.monotonic() + max(0, verify_timeout)
            while time.monotonic() < deadline and supervisor.current_page_session() == session:
                state = supervisor.evaluate_runtime(
                    'window.origin === "https://account.apple.com" && '
                    '/sign out/i.test(document.body?.innerText || "") && '
                    '/sign-in and security|personal information/i.test(document.body?.innerText || "")',
                    session_id=session, await_promise=False,
                )
                if state.get("result") is True:
                    outcome["verified"] = True
                    break
                time.sleep(.4)
        return outcome
    finally:
        unlock.set_code_prompt_callback(prior)
        SUPERVISOR_REGISTRY.stop(task_id)


def _prompt(site: str, _hint: str) -> str:
    import tkinter as tk
    from tkinter import simpledialog

    root = tk.Tk()
    root.withdraw()
    try:
        return simpledialog.askstring("Apple Account verification",
                                      f"Enter the fresh six-digit code from your trusted Apple device.\n"
                                      f"It will be sent only to {site}, not to chat or saved storage.",
                                      parent=root, show="*") or ""
    finally:
        root.destroy()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser-profile", required=True, type=Path, help="Dedicated Chromium profile directory")
    args = parser.parse_args()
    try:
        out = apply_apple_code(args.browser_profile, _prompt)
    except (OSError, RuntimeError, ValueError) as exc:
        print(json.dumps({"success": False, "verified": False, "error_type": type(exc).__name__,
                          "error": "No usable Apple verification session in the selected browser profile."}))
        return 1
    print(json.dumps({k: v for k, v in out.items()
                      if k in ("success", "verified", "filled_fields", "origin", "error_type")}))
    return 0 if out.get("verified") else 1


if __name__ == "__main__":
    raise SystemExit(main())
