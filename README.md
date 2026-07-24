# Tiny Second-hand Shopping Platform

WhiteHat School `Secure Coding` 과제로 개발한 **중고거래 플랫폼**입니다.
Flask + Flask-SocketIO + SQLite 로 구현했으며, 모든 기능에 시큐어 코딩 원칙을 적용했습니다.

| 항목 | 내용 |
|---|---|
| 언어 / 프레임워크 | Python 3.10+, Flask 3.x, Flask-SocketIO |
| 데이터베이스 | SQLite 3 (파라미터 바인딩 전용) |
| 인증 | 세션 기반 + bcrypt 비밀번호 해싱 |
| 실시간 통신 | WebSocket (Socket.IO) |

---

## 1. 주요 기능

### 유저 관리
- 회원 가입 / 로그인 / 로그아웃
- 사용자 목록 및 검색, 프로필 조회
- 마이페이지: 소개글 수정, 비밀번호 변경

### 상품 관리
- 상품 등록(이미지 업로드 포함), 수정, 삭제
- 상품 목록·검색·정렬, 상품 상세 페이지
- 내가 등록한 상품 관리

### 유저 소통
- 실시간 전체 채팅
- 사용자 간 1:1 채팅 (대화 내역 저장)

### 악성 유저·상품 필터링
- 사용자 / 상품 신고 (사유 필수, 중복 신고 차단)
- 누적 신고 임계값 초과 시 상품 자동 차단, 사용자 자동 휴면 전환

### 송금
- 사용자 간 금액 이체, 거래 내역 조회
- 비밀번호 재확인, 잔액 검증, 중복 전송 방지

### 관리자
- 대시보드(통계 + 감사 로그), 사용자 상태 관리, 상품 상태 관리, 신고 처리

---

## 2. 환경 설정

### 2.1 필수 준비물
- Ubuntu 22.04 이상 (WSL / VMware / VirtualBox)
- Python 3.10 이상, git
- (외부 공개 시) ngrok

### 2.2 설치

```bash
git clone https://github.com/<YOUR_ID>/secure-coding.git
cd secure-coding

# miniconda 사용 시
conda create -n secure-coding python=3.11 -y
conda activate secure-coding

# 또는 venv 사용 시
python3 -m venv .venv && source .venv/bin/activate

pip install -r requirements.txt
```

### 2.3 환경 변수 설정

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_hex(32))"   # 출력값을 SECRET_KEY 에 붙여넣기
```

| 변수 | 설명 | 기본값 |
|---|---|---|
| `SECRET_KEY` | 세션 서명 키. **운영 시 반드시 랜덤 값으로 설정** | 미설정 시 실행마다 랜덤 생성 |
| `SESSION_COOKIE_SECURE` | HTTPS 로 서비스할 때 `1` | `0` |
| `DATABASE_PATH` | SQLite 파일 경로 | `./market.db` |
| `UPLOAD_DIR` | 업로드 이미지 저장 경로 | `./uploads` |
| `PORT` | 서비스 포트 | `5000` |

> `.env` 는 `.gitignore` 에 포함되어 있으며, 저장소에 커밋하지 않습니다.

### 2.4 관리자 계정 생성

```bash
export $(grep -v '^#' .env | xargs)     # 환경 변수 적용
FLASK_APP=app flask create-admin        # 아이디/비밀번호를 입력받아 관리자 계정 생성
```

---

## 3. 실행 방법

```bash
python3 app.py
# http://127.0.0.1:5000 접속
```

외부 공개(ngrok):

```bash
# HTTPS 로 노출되므로 .env 에서 SESSION_COOKIE_SECURE=1 로 변경 후 실행
ngrok http 5000
```

---

## 4. 테스트

```bash
pip install pytest
python3 -m pytest -q
```

`tests/test_security.py` 는 SQL 인젝션, XSS, CSRF, 접근제어(IDOR), 계정 잠금,
송금 원자성·멱등성, 업로드 검증, 보안 헤더 등 **25개 보안 테스트 케이스**를 포함합니다.

---

## 5. 프로젝트 구조

```
secure-coding/
├── app.py                  # 앱 팩토리, 공통 훅, 메인/검색, 에러 핸들러, CLI
├── config.py               # 설정(세션·쿠키·정책값)
├── db.py                   # SQLite 스키마 및 접근 계층
├── security.py             # 해싱/CSRF/접근제어/검증/속도제한/헤더/업로드 검증
├── extensions.py           # SocketIO 인스턴스
├── blueprints/
│   ├── auth.py             # 회원가입·로그인·로그아웃
│   ├── users.py            # 사용자 조회·프로필·마이페이지
│   ├── products.py         # 상품 CRUD
│   ├── reports.py          # 신고 및 자동 제재
│   ├── wallet.py           # 송금
│   ├── chat.py             # 채팅 화면
│   ├── socket_events.py    # Socket.IO 이벤트 핸들러
│   └── admin.py            # 관리자 기능
├── templates/              # Jinja2 템플릿(자동 이스케이프)
├── static/                 # CSS, JS, socket.io 클라이언트(로컬 번들)
├── uploads/                # 업로드 이미지(정적 디렉터리 외부)
├── tests/test_security.py  # 보안 테스트 케이스
└── docs/                   # 보고서 및 보안 체크리스트
```

---

## 6. 적용한 보안 대책 요약

| 위협 | 대응 |
|---|---|
| SQL 인젝션 | 전 구간 파라미터 바인딩, 정렬 컬럼 화이트리스트, LIKE 와일드카드 이스케이프 |
| XSS | Jinja2 자동 이스케이프, `innerHTML` 미사용, CSP(`script-src 'self'`) |
| CSRF | 세션 기반 토큰 + `hmac.compare_digest` 검증, `SameSite=Lax` |
| 인증 | bcrypt(cost 12), 비밀번호 정책, 계정 잠금, 계정 열거 방지 |
| 세션 | HttpOnly/SameSite/Secure, 로그인 시 재발급, 유휴·절대 만료, epoch 기반 강제 무효화 |
| 접근제어 | `login_required` / `admin_required`, 소유자 검증(IDOR), 소켓 방 서버 계산 |
| 파일 업로드 | 확장자·매직바이트 검증, 재인코딩, UUID 파일명, 정적 경로 외부 저장 |
| 금전 처리 | `BEGIN IMMEDIATE` 트랜잭션, 조건부 UPDATE, 1회용 키(멱등성), 비밀번호 재인증 |
| 남용 방지 | 로그인·가입·채팅·신고·송금 속도 제한, 중복 신고 차단 |
| 정보 노출 | 공통 오류 페이지(스택 트레이스 비노출), 보안 헤더, 감사 로그에 민감정보 제외 |

자세한 내용은 `docs/` 의 보고서와 보안 체크리스트를 참고하세요.
