"""Regression tests for API edge cases fixed in the incident-triage routes."""

import pytest
from fastapi import HTTPException

from src import api


def test_health_reports_not_ready_when_store_fails(monkeypatch):
    class BrokenStore:
        def get_statistics(self):
            raise RuntimeError("store unavailable")

    monkeypatch.setattr(api, "get_store", lambda: BrokenStore())

    with pytest.raises(HTTPException) as exc:
        api.health()

    assert exc.value.status_code == 503
    assert exc.value.detail == "Service is running but not ready"


def test_ask_uses_explicit_incident_id(monkeypatch):
    captured = {}
    def fake_handle_ask(question):
        captured["question"] = question
        return {"answer": "ok"}

    monkeypatch.setattr(api, "handle_ask", fake_handle_ask)

    result = api.ask_netsentry(
        api.AskRequest(question="What should I check first?", incident_id="INC-0042")
    )

    assert "INC-0042" in captured["question"]
    assert "What should I check first?" in captured["question"]


def test_ask_rejects_whitespace_question():
    with pytest.raises(HTTPException) as exc:
        api.ask_netsentry(api.AskRequest(question="   "))

    assert exc.value.status_code == 400


def test_incident_scenario_filter_does_not_silently_switch_state(monkeypatch):
    class Store:
        scenario = "all"

    monkeypatch.setattr(api, "get_store", lambda: Store())

    with pytest.raises(HTTPException) as exc:
        api.get_incidents(scenario="cascade_failure")

    assert exc.value.status_code == 409
