"""Authenticated operations shared by the private workspace and non-browser clients."""
from __future__ import annotations

import logging
import os
from contextlib import contextmanager
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from agent_hub.research import initiative
from agent_hub.research.authority import Conflict, Denied
from agent_hub.research.corrections import Correction, correct
from agent_hub.research.service import Question, Research
from agent_hub.research.session import import_session
from agent_hub.research_sources import SourceError
from agent_hub.semantic_tapdb import DaylilyTapdbSemanticStore
from agent_hub.v4_runtime import resolve_human

logger = logging.getLogger(__name__)


class Advance(BaseModel):
    model_config = ConfigDict(extra="forbid")
    lane: Literal["history", "changes"]
    position: UUID | None


class Transient(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    question: str = Field(min_length=1, max_length=2000)


@contextmanager
def translate():
    try:
        yield
    except HTTPException:
        raise
    except Denied:
        raise HTTPException(404, "Research unavailable for this audience or grant") from None
    except Conflict:
        raise HTTPException(409, "Conflicting operation or source position. Reload the source state.") from None
    except SourceError:
        raise HTTPException(502, "Source unavailable. The import position was not advanced.") from None
    except Exception as exc:
        # Exception text may contain a private prompt, provider URL, database parameter or body.
        logger.error("Research operation failed (%s)", type(exc).__name__)
        raise HTTPException(503, "Research unavailable. Check the source, archive and processing configuration.") from None


def build_research_router(*, get_db, get_s3, get_user, require_agent_role, is_agent_disabled, config, scene_for_session):
    from brief_routes import build_brief_router

    router = APIRouter()
    prefix = "/v1/research/{agent_id}"

    def authorize(request: Request, agent_id: str) -> str:
        user = get_user(request)
        require_agent_role(user=user, agent_id=agent_id, required_role="member")
        if is_agent_disabled(get_db(), agent_id):
            raise HTTPException(403, "Agent disabled")
        request.state.research_user = user
        with translate():
            try:
                _, principal = resolve_human(store=DaylilyTapdbSemanticStore.from_environment(),
                                             user_id=str(user.user_id), subject=user.cognito_sub)
            except (KeyError, ValueError):
                raise HTTPException(403, "A linked active human principal is required") from None
            return principal

    def service(db, agent_id, principal):
        return Research(db, DaylilyTapdbSemanticStore.from_environment(), get_s3(),
                        os.environ["MARVAIN_RESEARCH_BUCKET"], agent_id, principal, scene_for_session=scene_for_session)

    def caller(request: Request, response: Response, agent_id: UUID) -> Research:
        response.headers["Cache-Control"] = "private, no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        with translate():
            return service(get_db(), str(agent_id), authorize(request, str(agent_id)))

    def open_brief(db, agent_id: str, principal: str, brief_id: str):
        with translate():
            return service(db, agent_id, principal).open(brief_id)

    @router.get(prefix + "/sources", tags=["Research"])
    def list_sources(work: Research = Depends(caller)):
        """Current grant coverage for the signed-in principal. Provider cursors stay in the Hub."""
        with translate():
            return {"sources": work.inventory()}

    @router.post(prefix + "/sources/{source_id}/import-session", tags=["Research"])
    def import_private_session(
        request: Request,
        source_id: UUID,
        check_id: str | None = Header(None, alias="X-Marvain-Identity-Check"),
        work: Research = Depends(caller),
    ):
        """Explicit admin import of the selected private session after a one-use export check."""
        from recognition_browser import require_identity_check

        user = request.state.research_user
        require_agent_role(user=user, agent_id=work.agent_id, required_role="admin")

        def challenge(session_id: str) -> None:
            require_identity_check(
                work.db, request=request, user=user, agent_id=work.agent_id,
                purpose="private_memory_export", target_id=session_id, check_id=check_id,
            )

        with translate():
            return import_session(work, str(source_id), check_identity=challenge)

    @router.post(prefix + "/sources/{source_id}/sync", tags=["Research"])
    def advance(source_id: UUID, command: Advance, work: Research = Depends(caller)):
        """Advance one authorized page of history or changes from a recorded position."""
        with translate():
            result = work.sync(str(source_id), command.lane, str(command.position) if command.position else None)
        if command.lane == "changes":
            try:
                result["follow_up"] = initiative.reconsider(work, str(source_id), result, config.openai_secret_arn)
            except Exception as exc:
                logger.error("Private follow-up failed (%s)", type(exc).__name__)
                result["follow_up"] = "unavailable"
        result.pop("changed_revisions", None)
        return result

    @router.get(prefix + "/topic", tags=["Research"])
    def topic_status(work: Research = Depends(caller)):
        with translate():
            return initiative.status(work)

    @router.post(prefix + "/topic", tags=["Research"])
    def authorize_topic(command: initiative.Instruction, work: Research = Depends(caller)):
        """Authorize a private inbox comparison on selected change imports until the stated expiry."""
        with translate():
            return initiative.authorize(work, command)

    @router.post(prefix + "/topic/{operation_id}/stop", tags=["Research"])
    def stop_topic(operation_id: UUID, work: Research = Depends(caller)):
        """Withdraw further preparation. No scheduled import or delivery is created by this feature."""
        with translate():
            return initiative.stop(work, str(operation_id))

    @router.post(prefix + "/sources/{source_id}/read", tags=["Research"])
    def read_once(source_id: UUID, command: Transient, work: Research = Depends(caller)):
        """Read the first page of a non-archivable source privately without retaining its body."""
        with translate():
            return work.transient(str(source_id), command.question)

    @router.post(prefix + "/answers", tags=["Research"])
    def answer(command: Question, work: Research = Depends(caller)):
        """Compare eligible evidence for one audience. Only private results may enter the recipient inbox."""
        with translate():
            return work.answer(command, config.openai_secret_arn)

    @router.post(prefix + "/briefs/{brief_id}/corrections", tags=["Research"])
    def correct_claim(brief_id: UUID, command: Correction, work: Research = Depends(caller)):
        """Append a private recipient correction to one numbered, cited claim."""
        with translate():
            return correct(work, str(brief_id), command)

    router.include_router(build_brief_router(get_db=get_db, authorize=authorize, open_brief=open_brief))
    return router
