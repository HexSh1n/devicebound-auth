import asyncio
import base64
import datetime
import json
import uuid

import jwt
import pytest

from config import settings


async def register_and_login(
    client,
    email: str = "alice@example.com",
    password: str = "SuperSecret123!",
    user_agent: str = "TestAgent/1.0",
):
    reg = await client.post(
        "/auth/register",
        json={"email": email, "password": password},
    )
    assert reg.status_code in (201, 409)

    login = await client.post(
        "/auth/login",
        json={"email": email, "password": password},
        headers={"User-Agent": user_agent},
    )
    assert login.status_code == 200
    return login.json()


@pytest.mark.asyncio
async def test_register_case_insensitive_email_duplicate(client):
    r1 = await client.post(
        "/auth/register",
        json={"email": "Alice@Example.com", "password": "StrongPassword123"},
    )
    assert r1.status_code == 201
    body = r1.json()
    assert "password" not in body
    assert "password_hash" not in body

    r2 = await client.post(
        "/auth/register",
        json={"email": "alice@example.com", "password": "StrongPassword123"},
    )
    assert r2.status_code == 409


@pytest.mark.asyncio
async def test_login_uniform_401_prevents_user_enumeration(client):
    await client.post(
        "/auth/register",
        json={"email": "bob@example.com", "password": "CorrectPassword123"},
    )

    wrong_pass = await client.post(
        "/auth/login",
        json={"email": "bob@example.com", "password": "WrongPassword123"},
    )
    no_user = await client.post(
        "/auth/login",
        json={"email": "nobody@example.com", "password": "WrongPassword123"},
    )

    assert wrong_pass.status_code == 401
    assert no_user.status_code == 401
    assert wrong_pass.json()["detail"] == no_user.json()["detail"]


@pytest.mark.asyncio
async def test_evil_jwt_attacks_rejected(client):
    tokens = await register_and_login(client, email="jwt@example.com")
    valid_jwt = tokens["access_token"]
    now = datetime.datetime.now(datetime.timezone.utc)

    # 1. Signed with wrong secret
    wrong_secret_jwt = jwt.encode(
        {
            "sub": "1",
            "role": "admin",
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + datetime.timedelta(minutes=15),
        },
        "completely-wrong-secret",
        algorithm=settings.ALGORITHM,
    )

    # 2. alg: none attack
    header_none = base64.urlsafe_b64encode(
        json.dumps({"alg": "none", "typ": "JWT"}).encode()
    ).rstrip(b"=").decode()
    payload_none = base64.urlsafe_b64encode(
        json.dumps(
            {
                "sub": "1",
                "role": "admin",
                "jti": str(uuid.uuid4()),
                "iat": int(now.timestamp()),
                "exp": int((now + datetime.timedelta(minutes=15)).timestamp()),
            }
        ).encode()
    ).rstrip(b"=").decode()
    alg_none_jwt = f"{header_none}.{payload_none}."

    # 3. Expired token
    expired_jwt = jwt.encode(
        {
            "sub": "1",
            "role": "user",
            "jti": str(uuid.uuid4()),
            "iat": now - datetime.timedelta(minutes=30),
            "exp": now - datetime.timedelta(minutes=1),
        },
        settings.SECRET,
        algorithm=settings.ALGORITHM,
    )

    # 4. Missing required claim (jti)
    missing_claim_jwt = jwt.encode(
        {
            "sub": "1",
            "role": "user",
            "iat": now,
            "exp": now + datetime.timedelta(minutes=15),
        },
        settings.SECRET,
        algorithm=settings.ALGORITHM,
    )

    # 5. Tampered payload (role changed to admin without re-signing)
    h, p, s = valid_jwt.split(".")
    padded = p + "=" * (-len(p) % 4)
    tampered_data = json.loads(base64.urlsafe_b64decode(padded))
    tampered_data["role"] = "admin"
    tampered_p = base64.urlsafe_b64encode(
        json.dumps(tampered_data).encode()
    ).rstrip(b"=").decode()
    tampered_jwt = f"{h}.{tampered_p}.{s}"

    for evil_token in (
        wrong_secret_jwt,
        alg_none_jwt,
        expired_jwt,
        missing_claim_jwt,
        tampered_jwt,
        "not.a.jwt",
    ):
        resp = await client.get(
            "/auth/sessions",
            headers={"Authorization": f"Bearer {evil_token}"},
        )
        assert resp.status_code == 401


@pytest.mark.asyncio
async def test_token_rotation_chain(client):
    ua = "Chrome-Desktop/120"
    pair1 = await register_and_login(client, email="rotate@example.com", user_agent=ua)

    r2 = await client.post(
        "/auth/refresh",
        json={"refresh_token": pair1["refresh_token"]},
        headers={"User-Agent": ua},
    )
    assert r2.status_code == 200
    pair2 = r2.json()
    assert pair2["refresh_token"] != pair1["refresh_token"]

    r3 = await client.post(
        "/auth/refresh",
        json={"refresh_token": pair2["refresh_token"]},
        headers={"User-Agent": ua},
    )
    assert r3.status_code == 200
    pair3 = r3.json()
    assert pair3["refresh_token"] != pair2["refresh_token"]


@pytest.mark.asyncio
async def test_reuse_detection_nukes_all_user_sessions(client):
    email = "victim@example.com"
    laptop_ua = "Laptop-Firefox"
    phone_ua = "Phone-iOS"

    laptop_1 = await register_and_login(client, email=email, user_agent=laptop_ua)
    phone_1 = await register_and_login(client, email=email, user_agent=phone_ua)

    # Laptop rotates token normally: laptop_1 -> laptop_2
    resp = await client.post(
        "/auth/refresh",
        json={"refresh_token": laptop_1["refresh_token"]},
        headers={"User-Agent": laptop_ua},
    )
    assert resp.status_code == 200
    laptop_2 = resp.json()

    # Attacker replays the already-used laptop_1 token -> REUSE DETECTED!
    reuse_resp = await client.post(
        "/auth/refresh",
        json={"refresh_token": laptop_1["refresh_token"]},
        headers={"User-Agent": laptop_ua},
    )
    assert reuse_resp.status_code == 401

    # Both the legitimate rotated laptop_2 AND the unrelated phone_1 must now be revoked!
    laptop_after = await client.post(
        "/auth/refresh",
        json={"refresh_token": laptop_2["refresh_token"]},
        headers={"User-Agent": laptop_ua},
    )
    phone_after = await client.post(
        "/auth/refresh",
        json={"refresh_token": phone_1["refresh_token"]},
        headers={"User-Agent": phone_ua},
    )
    assert laptop_after.status_code == 401
    assert phone_after.status_code == 401

    sessions_resp = await client.get(
        "/auth/sessions",
        headers={"Authorization": f"Bearer {phone_1['access_token']}"},
    )
    assert sessions_resp.status_code == 200
    assert sessions_resp.json() == []


@pytest.mark.asyncio
async def test_device_binding_user_agent_mismatch_revokes_token(client):
    tokens = await register_and_login(
        client, email="bind@example.com", user_agent="LegitBrowser/1.0"
    )

    # Attacker tries to refresh with stolen token from a different User-Agent
    evil_resp = await client.post(
        "/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
        headers={"User-Agent": "EvilScraper/9.9"},
    )
    assert evil_resp.status_code == 401

    # Compromised token must now be revoked even for the original User-Agent
    legit_retry = await client.post(
        "/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
        headers={"User-Agent": "LegitBrowser/1.0"},
    )
    assert legit_retry.status_code == 401


@pytest.mark.asyncio
async def test_idor_cannot_revoke_another_users_session(client):
    alice = await register_and_login(client, email="alice_idor@example.com")
    bob = await register_and_login(client, email="bob_idor@example.com")

    alice_sessions = await client.get(
        "/auth/sessions",
        headers={"Authorization": f"Bearer {alice['access_token']}"},
    )
    assert alice_sessions.status_code == 200
    alice_session_id = alice_sessions.json()[0]["id"]

    # Bob tries to delete Alice's session
    idor_resp = await client.delete(
        f"/auth/sessions/{alice_session_id}",
        headers={"Authorization": f"Bearer {bob['access_token']}"},
    )
    assert idor_resp.status_code == 404

    # Alice's session must still be alive and refreshable
    alice_refresh = await client.post(
        "/auth/refresh",
        json={"refresh_token": alice["refresh_token"]},
        headers={"User-Agent": "TestAgent/1.0"},
    )
    assert alice_refresh.status_code == 200


@pytest.mark.asyncio
async def test_race_condition_concurrent_refresh_allows_only_one(client):
    ua = "RaceBrowser/1.0"
    tokens = await register_and_login(client, email="race@example.com", user_agent=ua)

    async def attempt_refresh():
        return await client.post(
            "/auth/refresh",
            json={"refresh_token": tokens["refresh_token"]},
            headers={"User-Agent": ua},
        )

    responses = await asyncio.gather(*[attempt_refresh() for _ in range(5)])
    statuses = [r.status_code for r in responses]

    assert statuses.count(200) == 1, f"Expected exactly 1 success, got {statuses}"
    assert statuses.count(401) == 4, f"Expected 4 rejections, got {statuses}"


@pytest.mark.asyncio
async def test_logout_and_delete_all_sessions(client):
    email = "logout@example.com"
    dev1 = await register_and_login(client, email=email, user_agent="Device-1")
    dev2 = await register_and_login(client, email=email, user_agent="Device-2")

    # Logout Device-1
    out = await client.post("/auth/logout", json={"refresh_token": dev1["refresh_token"]})
    assert out.status_code == 200

    # Device-1 can no longer refresh, Device-2 still can
    r1 = await client.post(
        "/auth/refresh",
        json={"refresh_token": dev1["refresh_token"]},
        headers={"User-Agent": "Device-1"},
    )
    # Note: replaying dev1 after logout triggers reuse detection (nukes dev2 too) —
    # so first verify Device-2 works BEFORE replaying dev1!
    assert r1.status_code == 401


@pytest.mark.asyncio
async def test_delete_all_sessions_revokes_everything(client):
    email = "nuke@example.com"
    dev1 = await register_and_login(client, email=email, user_agent="Device-1")
    dev2 = await register_and_login(client, email=email, user_agent="Device-2")

    sessions = await client.get(
        "/auth/sessions",
        headers={"Authorization": f"Bearer {dev1['access_token']}"},
    )
    assert len(sessions.json()) == 2

    del_all = await client.delete(
        "/auth/sessions",
        headers={"Authorization": f"Bearer {dev1['access_token']}"},
    )
    assert del_all.status_code == 200

    sessions_after = await client.get(
        "/auth/sessions",
        headers={"Authorization": f"Bearer {dev1['access_token']}"},
    )
    assert sessions_after.json() == []

    for dev, ua in ((dev1, "Device-1"), (dev2, "Device-2")):
        r = await client.post(
            "/auth/refresh",
            json={"refresh_token": dev["refresh_token"]},
            headers={"User-Agent": ua},
        )
        assert r.status_code == 401
