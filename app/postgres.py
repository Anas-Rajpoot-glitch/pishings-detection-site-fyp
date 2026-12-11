"""Postgres connection for the same repository queries used by local SQLite."""
import sqlite3
from contextlib import contextmanager
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import psycopg


class Record(dict):
    def __getitem__(self, key):
        if isinstance(key, int):
            return tuple(self.values())[key]
        return super().__getitem__(key)


def records(cursor):
    names = [col.name for col in cursor.description or ()]
    return lambda values: Record(zip(names, values))


class Connection:
    def __init__(self, raw):
        self.raw = raw

    def execute(self, sql, params=()):
        # Only application-owned SQL templates are accepted here.
        if sql == "BEGIN IMMEDIATE":
            sql = "LOCK TABLE releases IN EXCLUSIVE MODE"
        try:
            return self.raw.execute(sql.replace("?", "%s"), params or None)
        except psycopg.errors.UniqueViolation as exc:
            raise sqlite3.IntegrityError("Duplicate record") from exc

    def executescript(self, sql):
        for statement in sql.split(";"):
            if statement.strip():
                self.execute(statement)


@contextmanager
def connect(url):
    parts = urlsplit(url)
    # Supabase Marketplace can include this Prisma-specific option.
    query = dict(parse_qsl(parts.query))
    query.pop("pgbouncer", None)
    query.pop("supa", None)  # Marketplace client attribution, unsupported by libpq.
    if parts.hostname not in {"localhost", "127.0.0.1", "::1"}:
        if query.get("sslmode") not in {"verify-ca", "verify-full"}:
            query["sslmode"] = "require"
    dsn = urlunsplit(parts._replace(query=urlencode(query)))
    with psycopg.connect(dsn, connect_timeout=8, prepare_threshold=None, row_factory=records) as raw:
        raw.execute("SET LOCAL search_path TO linksentry, pg_catalog")
        yield Connection(raw)
