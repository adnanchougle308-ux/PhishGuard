from io import BytesIO
import os

import qrcode
from fastapi.testclient import TestClient
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.auth import Principal, get_principal, _role_for
from backend.db import Base, get_db
from backend.main import app
from backend.models import User


engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
TestingSession = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
Base.metadata.create_all(engine)
test_user = User(id="test-user", clerk_user_id="user_test", role="User")
test_analyst = User(id="test-analyst", clerk_user_id="user_analyst", role="Analyst")
test_admin = User(id="test-admin", clerk_user_id="user_admin", role="Admin")
with TestingSession() as session:
    session.add_all([test_user, test_analyst, test_admin])
    session.commit()

current_user = test_user


def override_db():
    session = TestingSession()
    try:
        yield session
    finally:
        session.close()


def override_principal():
    with TestingSession() as session:
        user = session.get(User, current_user.id)
        return Principal(user=user, clerk_user_id=user.clerk_user_id)


app.dependency_overrides[get_db] = override_db
app.dependency_overrides[get_principal] = override_principal
client = TestClient(app)


def test_url_and_sms_endpoints_persist_real_structured_results(tmp_path, monkeypatch):
    monkeypatch.setenv("STORAGE_DIR", str(tmp_path))
    url = client.post("/api/analyze/url", json={"url": "https://example.com"})
    assert url.status_code == 200
    assert url.json()["type"] == "URL"
    assert url.json()["reliability"]["confidence"] is None
    sms = client.post("/api/analyze/sms", json={"text": "Your account will be blocked. Visit https://login.example.xyz"})
    assert sms.status_code == 200
    assert sms.json()["verdict"] == "Suspicious"
    history = client.get("/api/history")
    assert history.status_code == 200
    assert len(history.json()["items"]) == 2


def test_email_upload_is_parsed_and_stored_privately(tmp_path, monkeypatch):
    monkeypatch.setenv("STORAGE_DIR", str(tmp_path))
    body = b"From: help@example.com\r\nSubject: Help\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nVisit https://login.example.xyz"
    response = client.post("/api/analyze/email", files={"file": ("message.eml", body, "message/rfc822")})
    assert response.status_code == 200
    assert response.json()["type"] == "EMAIL"
    assert response.json()["evidence"]["headers"]["Subject"] == "Help"
    assert len(list(tmp_path.iterdir())) == 1


def test_qr_endpoint_decodes_payload_and_persists_private_upload(tmp_path, monkeypatch):
    monkeypatch.setenv("STORAGE_DIR", str(tmp_path))
    image = qrcode.make("https://secure.example.xyz/login")
    output = BytesIO()
    image.save(output, format="PNG")
    response = client.post("/api/analyze/qr", files={"file": ("code.png", output.getvalue(), "image/png")})
    assert response.status_code == 200
    assert response.json()["type"] == "QR"
    assert response.json()["evidence"]["decoded_url"] == "https://secure.example.xyz/[path redacted]"
    assert len(list(tmp_path.iterdir())) == 1


def test_qr_endpoint_rejects_non_image_upload(tmp_path, monkeypatch):
    monkeypatch.setenv("STORAGE_DIR", str(tmp_path))
    response = client.post("/api/analyze/qr", files={"file": ("code.png", b"not an image", "image/png")})
    assert response.status_code == 415


def test_campaign_access_is_server_role_protected():
    global current_user
    current_user = test_user
    assert client.get("/api/campaigns").status_code == 403
    current_user = test_analyst
    assert client.get("/api/campaigns").status_code == 200


def test_admin_overview_requires_admin():
    global current_user
    current_user = test_analyst
    assert client.get("/api/admin/overview").status_code == 403
    current_user = test_admin
    assert client.get("/api/admin/overview").status_code == 200
    current_user = test_user


def test_auth_fails_closed_and_privileged_roles_come_from_server_configuration(monkeypatch):
    monkeypatch.delenv("CLERK_JWKS_URL", raising=False)
    monkeypatch.delenv("CLERK_ISSUER", raising=False)
    with TestingSession() as session:
        try:
            get_principal(credentials=None, db=session)
        except HTTPException as error:
            assert error.status_code == 503
        else:
            raise AssertionError("Auth must fail closed when Clerk is not configured")

    monkeypatch.setenv("CLERK_JWKS_URL", "https://clerk.example/.well-known/jwks.json")
    monkeypatch.setenv("CLERK_ISSUER", "https://clerk.example")
    with TestingSession() as session:
        try:
            get_principal(credentials=None, db=session)
        except HTTPException as error:
            assert error.status_code == 401
        else:
            raise AssertionError("Auth must require a Clerk Bearer token")

    monkeypatch.setenv("ADMIN_CLERK_USER_IDS", "user_admin")
    monkeypatch.setenv("ANALYST_CLERK_USER_IDS", "user_analyst")
    assert _role_for("user_admin") == "Admin"
    assert _role_for("user_analyst") == "Analyst"
    assert _role_for("user_unprivileged") == "User"
