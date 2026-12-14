"""Marvain-owned transport and session SQL. Never borrow the TapDB login."""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import URL, create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from agent_hub.secrets import get_secret_json


@contextmanager
def operational_session() -> Iterator[Session]:
    secret = get_secret_json(os.environ["DB_SECRET_ARN"])
    user = secret["username"]
    if not user or user in {os.environ["TAPDB_DB_USERNAME"], "agenthub"} or not secret["password"]:
        raise ValueError("Provide a distinct Marvain operational database login")
    url = URL.create(
        "postgresql+psycopg2", username=user, password=secret["password"],
        host=os.environ["TAPDB_DB_HOST"], port=int(os.environ["TAPDB_DB_PORT"]),
        database=os.environ["TAPDB_DB_NAME"],
        query={"sslmode": "verify-full", "sslrootcert": os.environ["TAPDB_SSLROOTCERT"],
               "options": "-csearch_path=pg_catalog,public"},
    )
    engine = create_engine(url, poolclass=NullPool, hide_parameters=True)
    try:
        with Session(engine) as session, session.begin():
            yield session
    finally:
        engine.dispose()
