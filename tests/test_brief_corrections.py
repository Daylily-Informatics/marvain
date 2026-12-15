"""Recipient corrections using only in-memory records and mocked persistence."""

from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from agent_hub.research.authority import Conflict, Denied
from agent_hub.research.corrections import Correction, correct, current_corrections
from agent_hub.research.service import Research
from agent_hub.semantic_tapdb import TEMPLATE_CODES


@pytest.fixture
def sample():
    work = Research(Mock(), Mock(), Mock(), "private-bucket", str(uuid4()), "recipient")
    brief_id = str(uuid4())
    command = Correction(operation_id=uuid4(), claim_number=1, correction="The change is proposed.")
    work.db.query.return_value = [{"semantic_id": "original-brief"}]
    work.open = Mock(return_value={"corrections": []})
    work.write = Mock(return_value="private-version")
    work.commit = Mock()
    claim = SimpleNamespace(semantic_id="original-claim", template_code=TEMPLATE_CODES["research_claim"],
                            properties={"statement_index": 0})
    principal = SimpleNamespace(semantic_id=work.principal)
    links = {
        ("original-brief", "ASSERTS", False): [claim],
        ("original-claim", "CITES", False): [SimpleNamespace(semantic_id="source-revision")],
        ("annotation", "CORRECTS", False): [claim],
        ("annotation", "RESEARCH_FOR", False): [principal],
        ("annotation", "AUTHENTICATED_BY", False): [principal],
    }
    view = Mock()
    view.get_object.return_value = SimpleNamespace(properties={"brief_id": brief_id})
    view.linked_objects.side_effect = lambda key, *, relationship_type, incoming=False: links.get(
        (key, relationship_type, incoming), []
    )
    work.store.read_view.return_value = nullcontext(view)
    return work, brief_id, command, links


def test_private_correction_has_distinct_authorship_original_and_cited_claim(sample):
    work, brief_id, command, links = sample
    receipt = correct(work, brief_id, command)
    work.open.assert_called_once_with(brief_id)
    _, primary, edges, related = work.commit.call_args.args
    assert primary.properties["attribution"] == "recipient_correction"
    assert command.correction not in repr(primary)
    assert {(x.relationship_type, x.child.semantic_id) for x in edges if x.child.semantic_id} == {
        ("ANNOTATES", "original-brief"), ("CORRECTS", "original-claim"), ("AUTHENTICATED_BY", work.principal),
    }
    links["original-brief", "ANNOTATES", True] = [SimpleNamespace(
        semantic_id="annotation", properties=primary.properties, template_code=primary.template_code,
    )]
    links["annotation", "has_external_reference", False] = related
    work.read = Mock(return_value={"correction": command.correction})
    saved = current_corrections(work, "original-brief")
    assert saved == [{k: v for k, v in receipt.items() if k != "brief_id"} | {"correction": command.correction}]
    work.read.assert_called_once_with(work.write.call_args.args[0], "private-version")
    work.open.return_value = {"corrections": saved}
    assert correct(work, brief_id, command) == receipt
    with pytest.raises(Conflict):
        correct(work, brief_id, command.model_copy(update={"correction": "Changed text"}))
    work.write.assert_called_once()
    work.commit.assert_called_once()


def test_denied_or_uncited_brief_cannot_be_corrected(sample):
    work, brief_id, command, links = sample
    work.open.side_effect = Denied()
    with pytest.raises(Denied):
        correct(work, brief_id, command)
    work.open.side_effect = None
    with pytest.raises(Denied):
        correct(work, brief_id, command.model_copy(update={"claim_number": 2}))
    links["original-claim", "CITES", False] = []
    with pytest.raises(Denied):
        correct(work, brief_id, command)
    work.write.assert_not_called()
    work.commit.assert_not_called()
