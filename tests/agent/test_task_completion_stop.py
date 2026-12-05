from types import SimpleNamespace

from agent.inline_tool_executors import _RAW_INLINE_TOOL_EXECUTORS
from agent.turn_context import _PER_TURN_RESET_STATE
from agent.turn_stop_gates import apply_stop_gates
from tools.todo_tool import TodoStore


def test_read_only_work_with_live_todos_does_not_accept_a_progress_report(monkeypatch):
    monkeypatch.setenv('HERMES_VERIFY_ON_STOP', '0')
    store = TodoStore()
    store.write([{'id': '1', 'content': 'Audit the rest of the accounts', 'status': 'in_progress'}])
    agent = SimpleNamespace(
        _task_completion_guard=True, _completion_todo_active=True, _todo_store=store,
        _emit_interim_assistant_message=lambda msg: None,
        _flush_messages_to_session_db=lambda *args: None,
        _interim_content_was_streamed=lambda text: False,
    )
    candidate = {'role': 'assistant', 'content': 'I verified two accounts.'}
    messages = []
    result = apply_stop_gates(agent, candidate, final_response=candidate['content'],
                              messages=messages, conversation_history=[],
                              pending_verification_response=None,
                              pending_verification_response_previewed=False)
    assert result.continue_turn
    assert 'Audit the rest of the accounts' in messages[-1]['content']
    assert 'paused' in result.pending_verification_response.lower()


def test_only_a_successful_write_arms_the_guard_for_this_turn():
    store = TodoStore()
    store.write([{'id': 'old', 'content': 'Old task', 'status': 'pending'}])
    agent = SimpleNamespace(_task_completion_guard=True, _todo_store=store)
    executor = _RAW_INLINE_TOOL_EXECUTORS['todo_list']
    executor(agent, {}, None)
    assert not getattr(agent, '_completion_todo_active', False)
    executor(agent, {'todos': [{'id': 'new', 'content': '', 'status': 'pending'}]}, None)
    assert not getattr(agent, '_completion_todo_active', False)
    executor(agent, {'todos': [{'id': 'new', 'content': 'New task', 'status': 'pending'}]}, None)
    assert agent._completion_todo_active
    assert dict(_PER_TURN_RESET_STATE)['_completion_todo_active'] is False
    assert dict(_PER_TURN_RESET_STATE)['_completion_seen'] == ()


def test_same_open_work_pauses_after_one_nudge_and_preserves_todos(monkeypatch):
    monkeypatch.setenv('HERMES_VERIFY_ON_STOP', '0')
    store = TodoStore()
    store.write([{'id': '1', 'content': 'Verify the audit', 'status': 'pending'}])
    agent = SimpleNamespace(_task_completion_guard=True, _completion_todo_active=True,
                            _todo_store=store, _interim_content_was_streamed=lambda _: False)
    messages = []

    def stop():
        return apply_stop_gates(agent, {'role': 'assistant', 'content': 'Done'},
                                final_response='Done', messages=messages, conversation_history=[],
                                pending_verification_response=None,
                                pending_verification_response_previewed=False)

    assert stop().continue_turn
    verdict = stop()
    assert not verdict.continue_turn
    assert verdict.final_response.startswith('Task paused:')
    assert store.read()[0]['status'] == 'pending'
    agent._interrupt_requested = True
    assert stop().final_response == 'Done'
    agent._interrupt_requested = False
    store.write([{'id': '1', 'status': 'completed'}], merge=True)
    assert stop().final_response == 'Done'
