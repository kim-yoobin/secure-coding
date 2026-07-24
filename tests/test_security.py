"""보안 테스트 케이스.

체크리스트의 각 항목이 실제 코드에서 지켜지는지 자동으로 검증한다.
실행:  python -m pytest -q
"""
import os
import re
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app                      # noqa: E402
from config import Config                       # noqa: E402
from db import query_one                        # noqa: E402
from security import _buckets                   # noqa: E402

GOOD_PW = "Str0ng!Passw0rd"
GOOD_PW2 = "An0ther!Passw0rd"


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-secret-key"
    WTF_CSRF_ENABLED = True
    LOGIN_MAX_FAILURES = 3
    LOGIN_LOCK_SECONDS = 60


@pytest.fixture()
def app():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    updir = tempfile.mkdtemp()
    TestConfig.DATABASE = path
    TestConfig.UPLOAD_DIR = updir
    # 속도 제한기는 프로세스 전역 상태이므로 테스트 간 초기화한다.
    _buckets.clear()
    application = create_app(TestConfig)
    yield application
    for suffix in ("", "-wal", "-shm"):
        try:
            os.remove(path + suffix)
        except OSError:
            pass


@pytest.fixture()
def client(app):
    return app.test_client()


# ----------------------------------------------------------------------
# 헬퍼
# ----------------------------------------------------------------------
def csrf_of(client, url):
    html = client.get(url).get_data(as_text=True)
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    return m.group(1) if m else ""


def register(client, username, password=GOOD_PW):
    token = csrf_of(client, "/auth/register")
    return client.post("/auth/register", data={
        "csrf_token": token, "username": username,
        "password": password, "password2": password,
    }, follow_redirects=True)


def login(client, username, password=GOOD_PW):
    token = csrf_of(client, "/auth/login")
    return client.post("/auth/login", data={
        "csrf_token": token, "username": username, "password": password,
    }, follow_redirects=True)


def signup_and_login(client, username, password=GOOD_PW):
    register(client, username, password)
    return login(client, username, password)


# ----------------------------------------------------------------------
# 1. 인증 / 계정
# ----------------------------------------------------------------------
def test_password_is_not_stored_in_plaintext(app, client):
    register(client, "alice01")
    with app.app_context():
        row = query_one("SELECT password_hash FROM users WHERE username_lower='alice01'")
    assert GOOD_PW not in row["password_hash"]
    assert row["password_hash"].startswith("$2b$")     # bcrypt 해시 형식


def test_weak_password_rejected(client):
    token = csrf_of(client, "/auth/register")
    res = client.post("/auth/register", data={
        "csrf_token": token, "username": "weakuser",
        "password": "12345678", "password2": "12345678",
    })
    assert res.status_code == 400


def test_duplicate_username_case_insensitive(client):
    register(client, "bob00001")
    res = register(client, "BOB00001")
    assert "이미 사용 중인 아이디" in res.get_data(as_text=True)


def test_account_lockout_after_failures(app, client):
    register(client, "carol001")
    for _ in range(TestConfig.LOGIN_MAX_FAILURES):
        login(client, "carol001", "WrongPass!123")
    res = login(client, "carol001", GOOD_PW)          # 올바른 비밀번호라도 잠금 중
    assert "환영합니다" not in res.get_data(as_text=True)


def test_login_error_message_does_not_leak_account_existence(client):
    register(client, "dave0001")
    a = login(client, "dave0001", "WrongPass!123").get_data(as_text=True)
    b = login(client, "no_such_user", "WrongPass!123").get_data(as_text=True)
    marker = "아이디 또는 비밀번호가 올바르지 않거나"
    assert marker in a and marker in b


# ----------------------------------------------------------------------
# 2. CSRF / 세션
# ----------------------------------------------------------------------
def test_post_without_csrf_token_is_rejected(client):
    signup_and_login(client, "erin0001")
    res = client.post("/users/me", data={"bio": "csrf 없이 수정"})
    assert res.status_code == 400


def test_session_cookie_flags(client):
    signup_and_login(client, "frank001")
    cookie = "; ".join(h for k, h in client.get("/").headers if k == "Set-Cookie")
    assert "HttpOnly" in cookie or client.application.config["SESSION_COOKIE_HTTPONLY"]
    assert client.application.config["SESSION_COOKIE_SAMESITE"] == "Lax"


def test_password_change_requires_current_password(client):
    signup_and_login(client, "grace001")
    token = csrf_of(client, "/users/me")
    res = client.post("/users/me/password", data={
        "csrf_token": token, "current_password": "WrongPass!123",
        "new_password": GOOD_PW2, "new_password2": GOOD_PW2,
    }, follow_redirects=True)
    assert "현재 비밀번호가 올바르지 않습니다" in res.get_data(as_text=True)


# ----------------------------------------------------------------------
# 3. 인젝션 / XSS
# ----------------------------------------------------------------------
def test_sql_injection_in_search_is_neutralized(client):
    signup_and_login(client, "henry001")
    res = client.get("/?q=' OR '1'='1' --")
    assert res.status_code == 200
    with client.application.app_context():
        assert query_one("SELECT COUNT(*) c FROM users")["c"] >= 1   # 테이블이 살아 있음


def test_sql_injection_in_login_does_not_authenticate(client):
    register(client, "ivy00001")
    res = login(client, "ivy00001' --", "anything")
    assert "환영합니다" not in res.get_data(as_text=True)


def test_stored_xss_is_escaped(client):
    signup_and_login(client, "jack0001")
    payload = "<script>alert(document.cookie)</script>"
    token = csrf_of(client, "/users/me")
    client.post("/users/me", data={"csrf_token": token, "bio": payload},
                follow_redirects=True)
    html = client.get("/users/me").get_data(as_text=True)
    assert payload not in html
    assert "&lt;script&gt;" in html


# ----------------------------------------------------------------------
# 4. 접근 제어 (IDOR / 권한)
# ----------------------------------------------------------------------
def _create_product(client, title="테스트상품"):
    token = csrf_of(client, "/products/new")
    res = client.post("/products/new", data={
        "csrf_token": token, "title": title, "price": "10000",
        "description": "테스트용 상품 설명입니다.",
    }, follow_redirects=True)
    with client.application.app_context():
        row = query_one("SELECT id FROM products WHERE title = ?", (title,))
    assert row is not None, res.get_data(as_text=True)[:400]
    return row["id"]


def test_other_user_cannot_edit_or_delete_product(app):
    owner = app.test_client()
    signup_and_login(owner, "kate0001")
    pid = _create_product(owner, "케이트상품")

    attacker = app.test_client()
    signup_and_login(attacker, "mallory1")
    assert attacker.get(f"/products/{pid}/edit").status_code == 403

    token = csrf_of(attacker, "/")
    res = attacker.post(f"/products/{pid}/delete", data={"csrf_token": token})
    assert res.status_code == 403
    with app.app_context():
        assert query_one("SELECT 1 FROM products WHERE id = ?", (pid,)) is not None


def test_admin_pages_hidden_from_normal_user(client):
    signup_and_login(client, "nina0001")
    assert client.get("/admin/").status_code == 404


def test_login_required_redirects_anonymous(client):
    res = client.get("/wallet/", follow_redirects=False)
    assert res.status_code == 302 and "/auth/login" in res.headers["Location"]


# ----------------------------------------------------------------------
# 5. 송금 (원자성 / 검증 / 재인증)
# ----------------------------------------------------------------------
def _transfer(client, to_user, amount, password=GOOD_PW):
    html = client.get("/wallet/").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
    key = re.search(r'name="request_key" value="([^"]+)"', html).group(1)
    return client.post("/wallet/transfer", data={
        "csrf_token": token, "request_key": key, "to_username": to_user,
        "amount": str(amount), "memo": "test", "password": password,
    }, follow_redirects=True)


def test_transfer_requires_password(app):
    a = app.test_client(); signup_and_login(a, "olive001")
    b = app.test_client(); signup_and_login(b, "peter001")
    res = _transfer(a, "peter001", 1000, password="WrongPass!123")
    assert "비밀번호가 올바르지 않습니다" in res.get_data(as_text=True)


def test_transfer_rejects_negative_and_overlimit_amount(app):
    a = app.test_client(); signup_and_login(a, "quinn001")
    b = app.test_client(); signup_and_login(b, "rose0001")
    assert "송금액은" in _transfer(a, "rose0001", -5000).get_data(as_text=True)
    assert "송금액은" in _transfer(a, "rose0001", 10 ** 9).get_data(as_text=True)


def test_transfer_cannot_exceed_balance(app):
    a = app.test_client(); signup_and_login(a, "sam00001")
    b = app.test_client(); signup_and_login(b, "tina0001")
    res = _transfer(a, "tina0001", TestConfig.INITIAL_BALANCE + 1)
    assert "잔액이 부족합니다" in res.get_data(as_text=True)
    with app.app_context():
        assert query_one("SELECT balance FROM users WHERE username_lower='sam00001'")["balance"] \
            == TestConfig.INITIAL_BALANCE


def test_transfer_is_idempotent(app):
    a = app.test_client(); signup_and_login(a, "uma00001")
    b = app.test_client(); signup_and_login(b, "vera0001")

    html = a.get("/wallet/").get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
    key = re.search(r'name="request_key" value="([^"]+)"', html).group(1)
    payload = {"csrf_token": token, "request_key": key, "to_username": "vera0001",
               "amount": "5000", "memo": "dup", "password": GOOD_PW}
    a.post("/wallet/transfer", data=payload, follow_redirects=True)
    a.post("/wallet/transfer", data=payload, follow_redirects=True)   # 재전송

    with app.app_context():
        sent = query_one(
            "SELECT COUNT(*) c FROM transfers t JOIN users u ON u.id=t.sender_id"
            " WHERE u.username_lower='uma00001'")["c"]
        bal = query_one("SELECT balance FROM users WHERE username_lower='vera0001'")["balance"]
    assert sent == 1
    assert bal == TestConfig.INITIAL_BALANCE + 5000


def test_self_transfer_blocked(app):
    a = app.test_client(); signup_and_login(a, "wendy001")
    assert "자기 자신에게는" in _transfer(a, "wendy001", 1000).get_data(as_text=True)


# ----------------------------------------------------------------------
# 6. 신고 / 자동 제재
# ----------------------------------------------------------------------
def test_duplicate_report_blocked_and_threshold_blocks_product(app):
    owner = app.test_client(); signup_and_login(owner, "xavier01")
    pid = _create_product(owner, "신고대상상품")

    for i in range(TestConfig.PRODUCT_REPORT_THRESHOLD):
        c = app.test_client()
        signup_and_login(c, f"reporter{i}")
        url = f"/reports/new?target_type=product&target_id={pid}"
        token = csrf_of(c, url)
        data = {"csrf_token": token, "target_type": "product",
                "target_id": pid, "reason": "허위 매물입니다."}
        c.post("/reports/new", data=data, follow_redirects=True)
        again = c.post("/reports/new", data=data, follow_redirects=True)   # 중복 신고
        assert "이미 신고한 대상입니다" in again.get_data(as_text=True)

    with app.app_context():
        assert query_one("SELECT status FROM products WHERE id=?", (pid,))["status"] == "blocked"


def test_blocked_product_hidden_from_list(app):
    owner = app.test_client(); signup_and_login(owner, "yuna0001")
    pid = _create_product(owner, "차단될상품")
    with app.app_context():
        from db import execute, get_db
        get_db().execute("UPDATE products SET status='blocked' WHERE id=?", (pid,))
    viewer = app.test_client(); signup_and_login(viewer, "zack0001")
    assert "차단될상품" not in viewer.get("/").get_data(as_text=True)
    assert viewer.get(f"/products/{pid}").status_code == 404


# ----------------------------------------------------------------------
# 7. 보안 헤더 / 오류 처리
# ----------------------------------------------------------------------
def test_security_headers_present(client):
    h = client.get("/").headers
    assert "Content-Security-Policy" in h
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["X-Frame-Options"] == "DENY"


def test_error_page_does_not_leak_stack_trace(client):
    res = client.get("/products/not-a-uuid")
    assert res.status_code == 404
    body = res.get_data(as_text=True)
    assert "Traceback" not in body and "sqlite3" not in body


def test_open_redirect_blocked(client):
    register(client, "aaron001")
    token = csrf_of(client, "/auth/login")
    res = client.post("/auth/login", data={
        "csrf_token": token, "username": "aaron001",
        "password": GOOD_PW, "next": "https://evil.example.com/",
    })
    assert "evil.example.com" not in res.headers.get("Location", "")


def test_upload_rejects_non_image(client):
    import io as _io
    signup_and_login(client, "bella001")
    token = csrf_of(client, "/products/new")
    res = client.post("/products/new", data={
        "csrf_token": token, "title": "가짜이미지", "price": "1000",
        "description": "웹쉘 업로드 시도 테스트",
        "image": (_io.BytesIO(b"<?php system($_GET['c']); ?>"), "shell.php.jpg"),
    }, content_type="multipart/form-data")
    assert res.status_code == 400
    assert "이미지" in res.get_data(as_text=True)
