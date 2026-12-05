"""The local Apple handoff must not follow a different tab or document."""
import json
from pathlib import Path

from scripts import apple_otp_prompt as helper


class Supervisor:
    def __init__(self, missing=False):
        self.missing = missing
        self.verification_sessions = []
        self.current = "original-session"

    def set_driven_target(self, target):
        self.driven = target

    def focus_page(self, origin, *, target_id=None):
        if self.missing and target_id == "original-target":
            return {"ok": False}
        return {"ok": True, "session_id": "original-session", "url": "https://account.apple.com/sign-in"}

    def current_page_session(self):
        return self.current

    def evaluate_runtime(self, expression, *, session_id, **kwargs):
        self.verification_sessions.append(session_id)
        return {"ok": True, "result": session_id == "different-session"}


def bind(monkeypatch, sup):
    monkeypatch.setattr(helper, "_existing_browser", lambda _: ("ws://127.0.0.1/devtools/browser/abcd", "original-target"))
    monkeypatch.setattr(helper.SUPERVISOR_REGISTRY, "get_or_start", lambda *_: sup)
    monkeypatch.setattr(helper.SUPERVISOR_REGISTRY, "stop", lambda *_: None)


def test_missing_target_cannot_fall_back_to_another_apple_tab(monkeypatch):
    sup = Supervisor(missing=True)
    bind(monkeypatch, sup)
    writes = []
    monkeypatch.setattr(helper.vault, "browser_vault_enter_code", lambda **_: writes.append(True) or '{"success": true}')
    result = helper.apply_apple_code(Path("ignored"), lambda *_: "", verify_timeout=0)
    assert result["error_type"] == "apple_tab_moved"
    assert not writes


def test_verify_never_claims_success_from_another_tab(monkeypatch):
    sup = Supervisor()
    bind(monkeypatch, sup)

    def moved(*_, **__):
        sup.current = "different-session"
        return json.dumps({"success": True, "filled_fields": 6})

    monkeypatch.setattr(helper.vault, "browser_vault_enter_code", moved)
    monkeypatch.setattr(helper.vault, "enter_apple_code_on_pinned_tab", moved, raising=False)
    result = helper.apply_apple_code(Path("ignored"), lambda *_: "", verify_timeout=.1)
    assert not result["verified"]
    assert "different-session" not in sup.verification_sessions
