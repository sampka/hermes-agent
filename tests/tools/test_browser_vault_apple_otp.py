"""Regression coverage for private Apple verification through browser_vault."""
import json
import re

import pytest

from tools import browser_vault_tool as vault


APPLE = "https://account.apple.com"
APPLE_AUTH = "https://idmsa.apple.com"
TEST_CODE = "014827"


class Browser:
    def __init__(self, origin=APPLE, context=17, digits=range(1, 7)):
        self.origin = origin
        self.context = context
        self.session = "checked-tab"
        self.frames = []
        self.writes = []
        self.cleaned = []
        self.controls = [
            {"index": i, "type": "tel", "autocomplete": "off", "maxLength": None,
             "label": f"Verification Code Digit {digit}"}
            for i, digit in enumerate(digits)
        ]

    def current_page_session(self):
        return self.session

    def isolated_child_context(self, *, session_id, top_origin, child_origin):
        self.frames.append((session_id, top_origin, child_origin))
        return self.context

    def evaluate_runtime(self, expression, *, session_id=None, context_id=None, **kwargs):
        if session_id is not None and session_id != self.session:
            return {"ok": False, "code": "session_changed", "error": "supervisor session changed"}
        if 'setAttribute("data-hermes-vault-slot-' in expression:
            return {"ok": True, "result": json.dumps(self.controls if context_id == 17 else [])}
        if "filled }" in expression:
            self.writes.append((session_id, context_id, expression))
            return {"ok": True, "result": {"filled": 6}}
        if "unstamped" in expression:
            self.cleaned.append(context_id)
            return {"ok": True, "result": {"unstamped": True}}
        return {"ok": True, "result": self.origin}


def run(monkeypatch, browser, *, answer=TEST_CODE, move=False, handle=""):
    asked = []

    def prompt(site, hint):
        asked.append((site, hint))
        if move:
            browser.session = "new-tab"
        return answer

    monkeypatch.setattr(vault, "_ensure_supervisor", lambda _: browser)
    monkeypatch.setattr(vault, "_page_backend", lambda _: None)
    monkeypatch.setattr(vault, "_focus_bound_origin", lambda *_: None)
    monkeypatch.setattr(vault, "_bot_desktop_browser_session", lambda _: False)
    monkeypatch.setattr("agent.vault_backends.unlock.get_code_prompt_callback", lambda: prompt)
    monkeypatch.setattr("agent.vault_backends.unlock.can_prompt_here", lambda *_: True)
    if handle:
        monkeypatch.setattr(vault, "_saved_login", lambda _: (object(), object()))
        monkeypatch.setattr(vault, "_bound_page_origin",
                            lambda *_: vault._CheckedPage(APPLE, session=browser.session))
    raw = vault.browser_vault_enter_code(handle, task_id="test")
    assert TEST_CODE not in raw
    return json.loads(raw), asked


def test_private_code_reaches_six_numbered_apple_iframe_inputs(monkeypatch):
    browser = Browser()
    result, asked = run(monkeypatch, browser)
    assert result["success"] and result["filled_fields"] == 6
    assert result["origin"] == APPLE_AUTH and result["source"] == "user"
    assert browser.frames == [("checked-tab", APPLE, APPLE_AUTH)]
    assert len(asked) == 1 and asked[0][0] == "idmsa.apple.com"
    sid, context, js = browser.writes[0]
    assert (sid, context) == ("checked-tab", 17)
    assert APPLE_AUTH in js
    assert re.findall(r'"value": "(\d)"', js) == list(TEST_CODE)
    assert 17 in browser.cleaned


@pytest.mark.parametrize("digits", [(1, 2, 3, 4, 5), (1, 2, 3, 4, 5, 5)])
def test_incomplete_or_ambiguous_apple_challenge_never_prompts(monkeypatch, digits):
    browser = Browser(digits=digits)
    result, asked = run(monkeypatch, browser)
    assert result["error_type"] == "no_code_field"
    assert not asked and not browser.writes


def test_unrelated_top_origin_never_probes_or_prompts_for_apple(monkeypatch):
    browser = Browser(origin="https://account.apple.com.example.test")
    result, asked = run(monkeypatch, browser)
    assert result["error_type"] == "no_code_field"
    assert not browser.frames and not asked and not browser.writes


def test_pinned_session_refuses_if_tab_changes_during_private_prompt(monkeypatch):
    browser = Browser()
    result, asked = run(monkeypatch, browser, move=True)
    assert asked and not result["success"] and not browser.writes


def test_saved_login_handle_does_not_reroute_otp_to_a_child_origin(monkeypatch):
    browser = Browser()
    result, asked = run(monkeypatch, browser, handle="saved-login")
    assert result["error_type"] == "no_code_field"
    assert not asked and not browser.frames and not browser.writes


def test_wrong_length_code_is_not_partially_written(monkeypatch):
    browser = Browser()
    result, asked = run(monkeypatch, browser, answer="12345")
    assert result["error_type"] == "invalid_code_format"
    assert asked and not browser.writes
