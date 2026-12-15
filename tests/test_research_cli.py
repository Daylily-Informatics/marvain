"""Offline public contract for the human research commands."""

from __future__ import annotations

import json
from unittest.mock import Mock, patch

import httpx
import pytest
from cli_core_yo.conformance import assert_exit_code, invoke, json_output
from click import ClickException

from marvain_cli import cli
from marvain_cli.research import ResearchHub

AGENT = "11111111-1111-4111-8111-111111111111"
SOURCE = "22222222-2222-4222-8222-222222222222"
POSITION = "33333333-3333-4333-8333-333333333333"
OPERATION = "44444444-4444-4444-8444-444444444444"
BRIEF = "55555555-5555-4555-8555-555555555555"
PATH = f"/v1/research/{AGENT}/sources"


def _invoke(command: str, *args: str, stdin: str = "", dry_run: bool = False):
    flags = ["--json", "--dry-run"] if dry_run else ["--json"]
    return invoke(
        cli.build_app(), [*flags, "research", command, "--agent-id", AGENT, *args],
        input=stdin, prog_name="marvain",
    )


def _coverage(lanes):
    return {"sources": [{"source_id": SOURCE, "collect": True, "archive": True, "lanes": lanes}]}


@pytest.mark.parametrize("lane,position", [("history", None), ("history", POSITION), ("changes", POSITION)])
def test_import_resumes_exactly_one_lane_page(lane, position):
    lanes = {lane: {"position": position}} if position else {}
    receipt = {"pages": 3, "at_end": False, "gaps": ["partial attachment coverage"]}
    hub = Mock()
    hub.request.side_effect = [_coverage(lanes), receipt]
    with patch.object(ResearchHub, "selected", return_value=hub):
        result = _invoke("sync", "--source-id", SOURCE, "--lane", lane)
    assert_exit_code(result, 0)
    assert json_output(result) == receipt
    assert [call.args for call in hub.request.call_args_list] == [
        (PATH,), (f"{PATH}/{SOURCE}/sync", {"lane": lane, "position": position}),
    ]


def test_changes_cannot_initialize_history_or_guess_a_cursor():
    hub = Mock()
    hub.request.return_value = _coverage({})
    with patch.object(ResearchHub, "selected", return_value=hub):
        result = _invoke("sync", "--source-id", SOURCE, "--lane", "changes")
    assert result.exit_code != 0
    hub.request.assert_called_once_with(PATH)


def test_dry_run_does_not_load_hub_or_read_private_input():
    with patch.object(ResearchHub, "selected") as selected, patch("marvain_cli.research._question") as read:
        result = _invoke("ask", "--save", "--operation-id", OPERATION, dry_run=True)
    assert_exit_code(result, 0)
    selected.assert_not_called()
    read.assert_not_called()
    assert json_output(result)["save"] is True


def test_saved_answer_reuses_operation_and_does_not_echo_question():
    question = "Which note covers the rehearsal?"
    hub = Mock()
    hub.request.return_value = {"title": question, "body": "Rehearsal notes", "brief_id": BRIEF}
    with patch.object(ResearchHub, "selected", return_value=hub):
        result = _invoke("ask", "--save", "--operation-id", OPERATION, "--source-id", SOURCE, stdin=question)
    assert_exit_code(result, 0)
    assert question not in result.output
    assert json_output(result)["brief_id"] == BRIEF
    hub.request.assert_called_once_with(f"/v1/research/{AGENT}/answers", {
        "operation_id": OPERATION, "question": question, "mode": "excerpts", "audience": "private",
        "source_ids": [SOURCE], "per_source": 3, "history": True, "save": True,
    })


def test_non_archival_read_and_private_inbox_are_distinct():
    hub = Mock()
    hub.request.side_effect = [
        {"matches": [], "more": True, "retained": False},
        {"items": [], "next_before": None},
        {"brief": {"title": "private title", "body": "approved evidence"}},
    ]
    with patch.object(ResearchHub, "selected", return_value=hub):
        read = _invoke("read", "--source-id", SOURCE, stdin="private input")
        briefs = _invoke("briefs", "--before", BRIEF)
        opened = _invoke("open", "--brief-id", BRIEF)
    for result in (read, briefs, opened):
        assert_exit_code(result, 0)
        assert "private input" not in result.output
        assert "private title" not in result.output
    assert [call.args for call in hub.request.call_args_list] == [
        (f"{PATH}/{SOURCE}/read", {"question": "private input"}),
        (f"/v1/briefs/{AGENT}?size=10&before={BRIEF}",),
        (f"/v1/briefs/{AGENT}/{BRIEF}",),
    ]


def test_hub_validation_error_never_logs_request_or_bearer(capsys):
    hub = ResearchHub("https://hub.example.test", "offline-secret")
    body = {"question": "private question"}
    response = httpx.Response(422, text=json.dumps({"detail": [{"input": body}]}))
    with patch("marvain_cli.research.httpx.request", return_value=response) as send:
        with pytest.raises(ClickException, match="HTTP 422") as error:
            hub.request(f"{PATH}/{SOURCE}/read", body)
    assert send.call_args.kwargs["follow_redirects"] is False
    captured = capsys.readouterr()
    visible = str(error.value) + repr(hub) + captured.out + captured.err
    assert "private question" not in visible
    assert hub.token not in visible


@pytest.mark.parametrize("interrupted", [False, True])
def test_upgrade_uses_one_transaction_for_both_projections(interrupted):
    from marvain_cli.deployment import migrate_research

    ctx = Mock()
    ctx.env.stack_name = "example-stack"
    data = Mock()
    data.begin_transaction.return_value = {"transactionId": "example"}
    data.commit_transaction.return_value = {"transactionStatus": "Transaction Committed"}

    def apply(**kwargs):
        if interrupted and "CREATE TABLE public.brief_preferences" in kwargs["sql"]:
            raise RuntimeError("brief tables unavailable")

    data.execute_statement.side_effect = apply
    with (
        patch("marvain_cli.deployment._require_operator"),
        patch("marvain_cli.ops._db_outputs", return_value=("resource", "owner", "database")),
        patch("marvain_cli.deployment.boto3.Session") as aws,
    ):
        aws.return_value.client.return_value = data
        if interrupted:
            with pytest.raises(RuntimeError, match="brief tables unavailable"):
                migrate_research(ctx=ctx)
            data.rollback_transaction.assert_called_once_with(
                resourceArn="resource", secretArn="owner", transactionId="example"
            )
            data.commit_transaction.assert_not_called()
            return
        result = migrate_research(ctx=ctx)
    assert result["transaction_status"] == "Transaction Committed"
    assert len(result["migrations"]) == 2
    assert all(call.kwargs["transactionId"] == "example" for call in data.execute_statement.call_args_list)
    data.rollback_transaction.assert_not_called()
