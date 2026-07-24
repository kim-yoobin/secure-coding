"""애플리케이션 설정.

보안 관련 설정값은 모두 이 파일에 모아 두고, 민감한 값은 소스코드에
하드코딩하지 않고 환경변수(.env)에서 읽어온다.
"""
import os
import secrets
from datetime import timedelta

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def _bool_env(name: str, default: bool = False) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


class Config:
    # ------------------------------------------------------------------
    # 세션 / 비밀키
    # ------------------------------------------------------------------
    # SECRET_KEY 를 소스에 하드코딩하면 세션 쿠키 위조가 가능해진다.
    # 환경변수가 없으면 실행 시마다 랜덤 생성(=재시작 시 전체 로그아웃).
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

    SESSION_COOKIE_HTTPONLY = True          # JS(document.cookie) 접근 차단 → XSS 시 세션 탈취 방어
    SESSION_COOKIE_SAMESITE = "Lax"         # 크로스 사이트 요청에 쿠키 미전송 → CSRF 완화
    SESSION_COOKIE_SECURE = _bool_env("SESSION_COOKIE_SECURE", False)  # HTTPS 배포 시 True
    SESSION_COOKIE_NAME = "tsp_session"
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)  # 절대 만료
    IDLE_TIMEOUT_SECONDS = 15 * 60                      # 유휴 만료(마지막 요청 기준)

    # ------------------------------------------------------------------
    # 데이터베이스 / 업로드
    # ------------------------------------------------------------------
    DATABASE = os.environ.get("DATABASE_PATH", os.path.join(BASE_DIR, "market.db"))
    UPLOAD_DIR = os.environ.get("UPLOAD_DIR", os.path.join(BASE_DIR, "uploads"))

    MAX_CONTENT_LENGTH = 5 * 1024 * 1024   # 요청 본문 5MB 제한 (DoS 완화)
    ALLOWED_IMAGE_EXT = {"png", "jpg", "jpeg", "gif", "webp"}
    IMAGE_MAX_PIXELS = 4000 * 4000         # 디컴프레션 폭탄 방어

    # ------------------------------------------------------------------
    # 정책값
    # ------------------------------------------------------------------
    PASSWORD_MIN_LENGTH = 10
    PASSWORD_MAX_LENGTH = 128              # bcrypt 72바이트 이슈 + DoS 방어
    LOGIN_MAX_FAILURES = 5                 # 5회 실패 시 계정 잠금
    LOGIN_LOCK_SECONDS = 300               # 5분
    USER_REPORT_THRESHOLD = 5              # 서로 다른 신고자 5명 → 휴면 전환
    PRODUCT_REPORT_THRESHOLD = 3           # 서로 다른 신고자 3명 → 상품 차단
    INITIAL_BALANCE = 100_000              # 실습용 초기 잔액
    TRANSFER_MAX = 1_000_000               # 1회 송금 한도

    CHAT_MESSAGE_MAX_LENGTH = 500
    CHAT_RATE_LIMIT = (5, 3)               # 3초에 5건

    TEMPLATES_AUTO_RELOAD = False
    JSON_SORT_KEYS = False
    PREFERRED_URL_SCHEME = "https"
