"""Shared test fixtures.

Most tests run on in-memory SQLite (``TestConfig``). Tests that need
PostgreSQL behaviour (audit triggers, advisory locks, migrations) use the
``pg_url`` / ``migrated_pg_url`` / ``pg_app`` fixtures, which create a fresh
database per test on the server named by ``TEST_DATABASE_URL`` (empty for
``pg_url``; a copy of a database migrated once per session for
``migrated_pg_url`` and ``pg_app``) and are skipped when it is unset. ``docker-compose.test.yml`` provides that server.
"""

import os
import uuid

import pytest
from flask import Flask
from flask.testing import FlaskClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from werkzeug.datastructures import Headers

from app.auth import SESSION_FINGERPRINT_KEY, SESSION_MEMBER_KEY
from app.security import CSRF_HEADER, CSRF_SESSION_KEY, UNSAFE_METHODS

TEST_CSRF_TOKEN = "test-csrf-token"


class CsrfTestClient(FlaskClient):
    """Test client that behaves like the portal's own pages: every
    state-changing request made without an API-key header carries the
    session's CSRF token (as a browser page would via the meta tag).

    Tests that exercise CSRF rejection use ``raw_client(app)`` instead.
    """

    def open(self, *args, **kwargs):
        method = str(kwargs.get("method") or "GET").upper()
        headers = Headers(kwargs.get("headers") or {})
        uses_key = headers.get("X-API-Key") or headers.get("Authorization", "").startswith("Bearer ")
        if method in UNSAFE_METHODS and not uses_key and CSRF_HEADER not in headers \
                and (not args or isinstance(args[0], str)):
            with self.session_transaction() as sess:
                token = sess.setdefault(CSRF_SESSION_KEY, TEST_CSRF_TOKEN)
            headers[CSRF_HEADER] = token
            kwargs["headers"] = headers
        return super().open(*args, **kwargs)


def raw_client(app):
    """A plain Flask test client (no automatic CSRF token)."""
    return FlaskClient(app, app.response_class, use_cookies=True)


@pytest.fixture(autouse=True)
def _clear_orientation_render_cache():
    from app.services import people_orientation

    people_orientation.clear_render_cache()
    yield
    people_orientation.clear_render_cache()


@pytest.fixture(autouse=True)
def _csrf_aware_test_client(monkeypatch):
    monkeypatch.setattr(Flask, "test_client_class", CsrfTestClient)


def login(client, member, csrf_token=TEST_CSRF_TOKEN):
    """Log ``member`` into ``client``'s browser session; returns the CSRF token."""
    with client.session_transaction() as sess:
        sess[SESSION_MEMBER_KEY] = member.id
        sess[SESSION_FINGERPRINT_KEY] = member.key_fingerprint
        sess[CSRF_SESSION_KEY] = csrf_token
    return csrf_token


def set_csrf(client, csrf_token=TEST_CSRF_TOKEN):
    """Give an anonymous browser session a known CSRF token."""
    with client.session_transaction() as sess:
        sess[CSRF_SESSION_KEY] = csrf_token
    return csrf_token


def reset_database():
    """Delete every row of every table (children before parents), so a test starts empty."""
    from app.models import db

    db.session.remove()
    for table in reversed(db.metadata.sorted_tables):
        db.session.execute(table.delete())
    db.session.commit()


@pytest.fixture(scope="module")
def shared_app():
    """One application on in-memory SQLite, with its schema, shared by the tests of a module.

    A test's own fixture opens an application context on it and calls
    ``reset_database()`` so the test starts from an empty database.
    """
    from app import create_app
    from app.config import TestConfig
    from app.models import db

    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
    yield app
    with app.app_context():
        db.session.remove()
        db.drop_all()
        db.engine.dispose()


@pytest.fixture(autouse=True)
def _restore_shared_app_config(request):
    """Give every test of a module the configuration its shared application started with."""
    if "shared_app" not in request.fixturenames:
        yield
        return
    app = request.getfixturevalue("shared_app")
    snapshot = dict(app.config)
    yield
    app.config.clear()
    app.config.update(snapshot)


def _admin_url():
    return os.environ.get("TEST_DATABASE_URL")


def _admin_engine():
    return create_engine(_admin_url(), isolation_level="AUTOCOMMIT")


def drop_database_and_roles(name, owner):
    """Drop a test database, the roles its owner created, and the owner."""
    admin = _admin_engine()
    try:
        with admin.connect() as conn:
            conn.execute(text(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = :n AND pid <> pg_backend_pid()"), {"n": name})
            conn.execute(text(f'DROP DATABASE IF EXISTS "{name}"'))
            created = conn.execute(text(
                "SELECT r.rolname FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid "
                "JOIN pg_roles o ON o.oid = m.member WHERE o.rolname = :o"), {"o": owner}).scalars().all()
            extra = conn.execute(text(
                "SELECT rolname FROM pg_roles WHERE rolname LIKE 'tpa\\_%\\_own' ESCAPE '\\' "
                "AND NOT EXISTS (SELECT 1 FROM pg_database d WHERE d.datdba = pg_roles.oid)")).scalars().all()
            for role in created + extra + [owner]:
                conn.execute(text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = :r"), {"r": role})
                conn.execute(text(f'DROP ROLE IF EXISTS "{role}"'))
    finally:
        admin.dispose()


def _create_owner_and_database(template=None):
    """Create a login role and a database it owns; returns (name, owner, password).

    With ``template`` the database is a copy of that database (``CREATE DATABASE ...
    TEMPLATE``) and the objects in it, owned by the template's owner role, are
    reassigned to the new owner, so the copy looks exactly as if the new owner had
    created it.
    """
    suffix = uuid.uuid4().hex[:12]
    name, owner, password = f"tp_{suffix}", f"tpo_{suffix}", uuid.uuid4().hex
    admin = _admin_engine()
    try:
        with admin.connect() as conn:
            conn.execute(text(f'CREATE ROLE "{owner}" LOGIN CREATEROLE PASSWORD \'{password}\''))
            if template is None:
                conn.execute(text(f'CREATE DATABASE "{name}" OWNER "{owner}"'))
            else:
                conn.execute(text(f'CREATE DATABASE "{name}" OWNER "{owner}" TEMPLATE "{template[0]}"'))
        if template is not None:
            inside = create_engine(make_url(_admin_url()).set(database=name), isolation_level="AUTOCOMMIT")
            try:
                with inside.connect() as conn:
                    conn.execute(text(f'REASSIGN OWNED BY "{template[1]}" TO "{owner}"'))
            finally:
                inside.dispose()
    finally:
        admin.dispose()
    return name, owner, password


@pytest.fixture(scope="session")
def _migrated_template():
    """(database, owner) of a database migrated to the Alembic head once per test session.

    Tests that need a migrated database get a copy of it, so the whole migration
    chain runs once per session. The template belongs to the server's own user,
    which keeps role reassignment in the copies away from it; it is dropped with
    its owner role when the session ends.
    """
    if not _admin_url():
        pytest.skip("TEST_DATABASE_URL not set (PostgreSQL tests run via docker-compose.test.yml)")
    from cli.db_cmd import run_migrations

    name, owner, password = _create_owner_and_database()
    url = make_url(_admin_url()).set(database=name, username=owner, password=password)
    run_migrations(url.render_as_string(hide_password=False))
    admin = _admin_engine()
    try:
        with admin.connect() as conn:
            conn.execute(text(f'ALTER DATABASE "{name}" OWNER TO "{make_url(_admin_url()).username}"'))
            conn.execute(text(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = :n AND pid <> pg_backend_pid()"), {"n": name})
    finally:
        admin.dispose()
    yield name, owner
    drop_database_and_roles(name, owner)


@pytest.fixture
def pg_url(request):
    """URL of a brand-new PostgreSQL database, connecting as its owner.

    The database is empty, or already upgraded to the Alembic head when the test
    also uses ``migrated_pg_url`` (a copy of the session's migrated template).
    The owner is NOT a superuser: like a managed database's master user it has
    LOGIN and CREATEROLE and owns the database, so security tests exercise the
    privileges a real deployment has.
    """
    if not _admin_url():
        pytest.skip("TEST_DATABASE_URL not set (PostgreSQL tests run via docker-compose.test.yml)")
    template = request.getfixturevalue("_migrated_template") if "migrated_pg_url" in request.fixturenames else None
    name, owner, password = _create_owner_and_database(template)
    url = make_url(_admin_url()).set(database=name, username=owner, password=password)
    try:
        yield url.render_as_string(hide_password=False)
    finally:
        drop_database_and_roles(name, owner)


@pytest.fixture
def migrated_pg_url(pg_url):
    """A PostgreSQL database upgraded to the Alembic head (a copy of the session's migrated template)."""
    return pg_url


@pytest.fixture
def pg_app(migrated_pg_url):
    """Flask app bound to a migrated PostgreSQL database."""
    from app import create_app
    from app.config import TestConfig
    from app.models import db

    class PgConfig(TestConfig):
        SQLALCHEMY_DATABASE_URI = migrated_pg_url
        SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True}

    app = create_app(PgConfig)
    with app.app_context():
        yield app
        db.session.remove()
        db.engine.dispose()
