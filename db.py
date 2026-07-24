"""SQLite 접근 계층.

모든 쿼리는 반드시 파라미터 바인딩(`?`)을 사용한다.
문자열 포맷팅으로 SQL을 만드는 코드는 이 파일에 존재하지 않으며,
정렬 컬럼처럼 바인딩이 불가능한 부분은 화이트리스트로만 처리한다.
"""
import sqlite3
from datetime import datetime, timezone

from flask import current_app, g

SCHEMA = """
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS users (
    id                TEXT PRIMARY KEY,
    username          TEXT NOT NULL,
    username_lower    TEXT NOT NULL UNIQUE,      -- 대소문자 구분 없는 중복 방지
    password_hash     TEXT NOT NULL,
    bio               TEXT NOT NULL DEFAULT '',
    role              TEXT NOT NULL DEFAULT 'user'    CHECK (role IN ('user','admin')),
    status            TEXT NOT NULL DEFAULT 'active'  CHECK (status IN ('active','dormant','banned')),
    balance           INTEGER NOT NULL DEFAULT 0      CHECK (balance >= 0),
    failed_logins     INTEGER NOT NULL DEFAULT 0,
    locked_until      TEXT,
    session_epoch     INTEGER NOT NULL DEFAULT 0,     -- 비밀번호 변경 시 기존 세션 무효화용
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS products (
    id           TEXT PRIMARY KEY,
    title        TEXT NOT NULL,
    description  TEXT NOT NULL,
    price        INTEGER NOT NULL CHECK (price >= 0),
    seller_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    image_name   TEXT,
    status       TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','sold','blocked')),
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_products_seller ON products(seller_id);
CREATE INDEX IF NOT EXISTS idx_products_status ON products(status);

CREATE TABLE IF NOT EXISTS reports (
    id           TEXT PRIMARY KEY,
    reporter_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_type  TEXT NOT NULL CHECK (target_type IN ('user','product')),
    target_id    TEXT NOT NULL,
    reason       TEXT NOT NULL,
    handled      INTEGER NOT NULL DEFAULT 0,
    created_at   TEXT NOT NULL,
    UNIQUE (reporter_id, target_type, target_id)   -- 동일 대상 중복 신고 차단
);

CREATE TABLE IF NOT EXISTS messages (
    id           TEXT PRIMARY KEY,
    room         TEXT NOT NULL,
    sender_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    content      TEXT NOT NULL,
    created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_room ON messages(room, created_at);

CREATE TABLE IF NOT EXISTS transfers (
    id            TEXT PRIMARY KEY,
    sender_id     TEXT NOT NULL REFERENCES users(id),
    receiver_id   TEXT NOT NULL REFERENCES users(id),
    amount        INTEGER NOT NULL CHECK (amount > 0),
    memo          TEXT NOT NULL DEFAULT '',
    request_key   TEXT NOT NULL UNIQUE,   -- 중복 전송(새로고침/이중 클릭) 방지
    created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_transfers_sender ON transfers(sender_id, created_at);

CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT NOT NULL,
    actor_id    TEXT,
    action      TEXT NOT NULL,
    target      TEXT,
    ip          TEXT,
    detail      TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        conn = sqlite3.connect(
            current_app.config["DATABASE"],
            timeout=10,
            isolation_level=None,          # 트랜잭션을 명시적으로 제어
            detect_types=sqlite3.PARSE_DECLTYPES,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")   # 참조 무결성 강제
        conn.execute("PRAGMA busy_timeout = 5000")
        g.db = conn
    return g.db


def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def query_one(sql: str, params: tuple = ()):
    return get_db().execute(sql, params).fetchone()


def query_all(sql: str, params: tuple = ()):
    return get_db().execute(sql, params).fetchall()


def execute(sql: str, params: tuple = ()):
    return get_db().execute(sql, params)


def audit(action: str, target: str = None, detail: str = "", actor_id: str = None):
    """감사 로그. 비밀번호/토큰 등 민감정보는 절대 기록하지 않는다."""
    from flask import request, session
    execute(
        "INSERT INTO audit_log (created_at, actor_id, action, target, ip, detail)"
        " VALUES (?,?,?,?,?,?)",
        (
            now_iso(),
            actor_id or session.get("user_id"),
            action,
            target,
            request.remote_addr,
            detail[:500],
        ),
    )


def init_db():
    get_db().executescript(SCHEMA)


def init_app(app):
    app.teardown_appcontext(close_db)
