"""보안 공통 모듈.

- 비밀번호 해싱(bcrypt)
- CSRF 토큰 발급/검증
- 접근제어 데코레이터
- 입력값 검증기
- 요청 속도 제한
- 보안 헤더
- 업로드 파일 검증
"""
import functools
import hmac
import io
import os
import re
import secrets
import time
import uuid
from collections import defaultdict, deque
from urllib.parse import urlparse, urljoin

import bcrypt
from flask import (
    abort, current_app, flash, redirect, request, session, url_for, g
)

# ----------------------------------------------------------------------
# 1. 비밀번호
# ----------------------------------------------------------------------
# bcrypt: 사용자마다 고유한 salt 를 내장하고, cost 값으로 연산량을 조절해
# 무차별 대입/레인보우 테이블 공격을 어렵게 만든다. (MD5/SHA-1 평문 저장 금지)
BCRYPT_ROUNDS = 12
# 존재하지 않는 계정 로그인 시에도 동일한 시간을 소모시키기 위한 더미 해시
_DUMMY_HASH = bcrypt.hashpw(b"dummy-password-for-timing", bcrypt.gensalt(BCRYPT_ROUNDS))


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(BCRYPT_ROUNDS)).decode()


def verify_password(password: str, stored_hash: str | None) -> bool:
    """계정 존재 여부와 무관하게 항상 bcrypt 검증을 1회 수행 → 타이밍 기반 계정 열거 방지."""
    pw = password.encode("utf-8")
    if not stored_hash:
        bcrypt.checkpw(pw, _DUMMY_HASH)
        return False
    try:
        return bcrypt.checkpw(pw, stored_hash.encode("utf-8"))
    except ValueError:
        return False


PASSWORD_RULES = [
    (re.compile(r"[a-z]"), "영문 소문자"),
    (re.compile(r"[A-Z]"), "영문 대문자"),
    (re.compile(r"[0-9]"), "숫자"),
    (re.compile(r"[^A-Za-z0-9]"), "특수문자"),
]

COMMON_PASSWORDS = {
    "password1234", "qwerty123456", "administrator", "1q2w3e4r5t6y",
    "asdf1234!@#$", "P@ssw0rd1234",
}


def validate_password(password: str, username: str = "") -> list[str]:
    cfg = current_app.config
    errors = []
    if not (cfg["PASSWORD_MIN_LENGTH"] <= len(password) <= cfg["PASSWORD_MAX_LENGTH"]):
        errors.append(f"비밀번호는 {cfg['PASSWORD_MIN_LENGTH']}~{cfg['PASSWORD_MAX_LENGTH']}자여야 합니다.")
    missing = [label for rx, label in PASSWORD_RULES if not rx.search(password)]
    if len(missing) > 1:
        errors.append("영문 대/소문자, 숫자, 특수문자 중 3종류 이상을 포함해야 합니다.")
    if username and username.lower() in password.lower():
        errors.append("비밀번호에 아이디를 포함할 수 없습니다.")
    if password.lower() in COMMON_PASSWORDS:
        errors.append("너무 흔한 비밀번호입니다.")
    return errors


# ----------------------------------------------------------------------
# 2. CSRF
# ----------------------------------------------------------------------
def csrf_token() -> str:
    """세션당 하나의 랜덤 토큰. 템플릿에서 hidden input 으로 삽입한다."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


SAFE_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE"}


def csrf_protect():
    """상태를 변경하는 모든 요청(POST/PUT/PATCH/DELETE)에 대해 토큰을 검증."""
    if request.method in SAFE_METHODS:
        return
    if request.endpoint == "static":
        return
    sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
    expected = session.get("csrf_token", "")
    # hmac.compare_digest: 문자열 비교 시간 차이를 이용한 토큰 추측 방지
    if not expected or not hmac.compare_digest(str(sent), str(expected)):
        current_app.logger.warning("CSRF 검증 실패 path=%s ip=%s", request.path, request.remote_addr)
        abort(400, description="잘못된 요청입니다. 페이지를 새로고침한 뒤 다시 시도해 주세요.")


# ----------------------------------------------------------------------
# 3. 접근 제어
# ----------------------------------------------------------------------
def current_user():
    from db import query_one
    uid = session.get("user_id")
    if not uid:
        return None
    if getattr(g, "_user_cache", None) is not None:
        return g._user_cache
    user = query_one(
        "SELECT id, username, bio, role, status, balance, session_epoch FROM users WHERE id = ?",
        (uid,),
    )
    # 비밀번호 변경/강제 로그아웃 시 기존 세션 무효화
    if user is None or user["session_epoch"] != session.get("epoch"):
        session.clear()
        return None
    g._user_cache = user
    return user


def login_required(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        user = current_user()
        if user is None:
            flash("로그인이 필요합니다.", "warning")
            # next 파라미터는 오픈 리다이렉트 방지를 위해 경로만 전달
            return redirect(url_for("auth.login", next=safe_next(request.full_path)))
        if user["status"] != "active":
            session.clear()
            flash("이용이 제한된 계정입니다. 관리자에게 문의하세요.", "danger")
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @functools.wraps(view)
    @login_required
    def wrapper(*args, **kwargs):
        if current_user()["role"] != "admin":
            # 관리자 페이지의 존재 자체를 노출하지 않도록 404 로 응답
            abort(404)
        return view(*args, **kwargs)
    return wrapper


# ----------------------------------------------------------------------
# 4. 입력값 검증
# ----------------------------------------------------------------------
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{4,20}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean_text(value, max_len: int, allow_newline: bool = False) -> str:
    """제어문자 제거 + 길이 제한. 출력 이스케이프는 Jinja2 자동 이스케이프가 담당."""
    if value is None:
        return ""
    text = str(value).replace("\r\n", "\n")
    text = CONTROL_CHARS.sub("", text)
    if not allow_newline:
        text = text.replace("\n", " ")
    return text.strip()[:max_len]


def validate_username(username: str) -> str | None:
    if not USERNAME_RE.match(username or ""):
        return "아이디는 영문/숫자/밑줄 4~20자만 사용할 수 있습니다."
    return None


def parse_int(value, minimum: int, maximum: int):
    """숫자 필드 검증: 형식 → 범위 순으로 확인하고 실패 시 None."""
    try:
        n = int(str(value).strip().replace(",", ""))
    except (TypeError, ValueError):
        return None
    if n < minimum or n > maximum:
        return None
    return n


def valid_uuid(value: str) -> bool:
    return bool(UUID_RE.match(str(value or "")))


def like_escape(term: str) -> str:
    """LIKE 와일드카드(%, _)를 사용자 입력으로부터 무력화 (ESCAPE '\\' 와 함께 사용)."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def safe_next(target: str | None) -> str:
    """오픈 리다이렉트 방지: 같은 호스트의 상대 경로만 허용."""
    if not target:
        return ""
    target = target.strip()
    if target.startswith("//") or "\\" in target:
        return ""
    ref = urlparse(request.host_url)
    test = urlparse(urljoin(request.host_url, target))
    if test.scheme in ("http", "https") and ref.netloc == test.netloc:
        return test.path + (("?" + test.query) if test.query else "")
    return ""


# ----------------------------------------------------------------------
# 5. 요청 속도 제한 (단일 프로세스용 인메모리 구현)
# ----------------------------------------------------------------------
_buckets: dict[str, deque] = defaultdict(deque)


def rate_limit(key: str, limit: int, window: int) -> bool:
    """True 면 허용, False 면 초과. 운영 환경에서는 Redis 등 공유 저장소 권장."""
    now = time.monotonic()
    bucket = _buckets[key]
    while bucket and now - bucket[0] > window:
        bucket.popleft()
    if len(bucket) >= limit:
        return False
    bucket.append(now)
    return True


def rate_limited(limit: int, window: int, scope: str = ""):
    def deco(view):
        @functools.wraps(view)
        def wrapper(*args, **kwargs):
            key = f"{scope or view.__name__}:{session.get('user_id') or request.remote_addr}"
            if not rate_limit(key, limit, window):
                abort(429, description="요청이 너무 많습니다. 잠시 후 다시 시도해 주세요.")
            return view(*args, **kwargs)
        return wrapper
    return deco


# ----------------------------------------------------------------------
# 6. 보안 헤더
# ----------------------------------------------------------------------
def apply_security_headers(response):
    csp = (
        "default-src 'self'; "
        "script-src 'self'; "          # 인라인 스크립트 금지 → XSS 영향 최소화
        "style-src 'self'; "
        "img-src 'self' data:; "
        "connect-src 'self' ws: wss:; "
        "form-action 'self'; "
        "base-uri 'none'; "
        "object-src 'none'; "
        "frame-ancestors 'none'"       # 클릭재킹 방어
    )
    response.headers.setdefault("Content-Security-Policy", csp)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    response.headers.setdefault("Cache-Control", "no-store" if session.get("user_id") else "no-cache")
    if request.is_secure:
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


# ----------------------------------------------------------------------
# 7. 업로드 파일 검증
# ----------------------------------------------------------------------
MAGIC_SIGNATURES = {
    b"\x89PNG\r\n\x1a\n": "png",
    b"\xff\xd8\xff": "jpg",
    b"GIF87a": "gif",
    b"GIF89a": "gif",
}


def save_image(file_storage) -> tuple[str | None, str | None]:
    """이미지 저장. 성공 시 (저장파일명, None), 실패 시 (None, 오류메시지).

    방어 포인트
      1) 확장자 화이트리스트
      2) 매직 바이트 확인 (Content-Type 헤더는 신뢰하지 않음)
      3) Pillow 로 재인코딩 → 이미지에 삽입된 스크립트/EXIF 페이로드 제거
      4) 파일명을 서버가 생성한 UUID 로 대체 → 경로 조작/덮어쓰기 방지
      5) 정적 디렉터리 밖에 저장하고 전용 라우트로만 제공
    """
    from PIL import Image

    if not file_storage or not file_storage.filename:
        return None, None

    cfg = current_app.config
    ext = file_storage.filename.rsplit(".", 1)[-1].lower() if "." in file_storage.filename else ""
    if ext not in cfg["ALLOWED_IMAGE_EXT"]:
        return None, "허용되지 않은 이미지 형식입니다. (png/jpg/gif/webp)"

    data = file_storage.read(cfg["MAX_CONTENT_LENGTH"] + 1)
    if len(data) > cfg["MAX_CONTENT_LENGTH"]:
        return None, "이미지 용량이 너무 큽니다."
    if not any(data.startswith(sig) for sig in MAGIC_SIGNATURES) and not data.startswith(b"RIFF"):
        return None, "이미지 파일이 아닙니다."

    try:
        Image.MAX_IMAGE_PIXELS = cfg["IMAGE_MAX_PIXELS"]
        img = Image.open(io.BytesIO(data))
        img.verify()                                  # 구조 검증
        img = Image.open(io.BytesIO(data))            # verify 후에는 재오픈 필요
        img = img.convert("RGB")
        img.thumbnail((1280, 1280))
    except Exception:
        return None, "이미지를 처리할 수 없습니다."

    name = f"{uuid.uuid4().hex}.jpg"
    os.makedirs(cfg["UPLOAD_DIR"], exist_ok=True)
    path = os.path.join(cfg["UPLOAD_DIR"], name)
    img.save(path, format="JPEG", quality=85)         # 항상 JPEG 로 재인코딩
    os.chmod(path, 0o644)
    return name, None
