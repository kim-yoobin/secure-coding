# Tiny Second-hand Shopping Platform 개발 보고서

**과목** WhiteHat School — Secure Coding
**과제** 안전한 중고거래 플랫폼 개발 및 개발 전 과정 보고
**제출자** 26반 / 김유빈 (연락처 뒷자리 7150)
**저장소** https://github.com/kim-yoobin/secure-coding


---

## 1. 개요

### 1.1 목표

"중고거래가 가능한 플랫폼"을 소프트웨어 개발 주기(요구사항 도출 → 시스템 설계 → 구현 →
체크리스트 작성 및 테스트 → 유지보수)에 따라 개발하되, **각 단계마다 보안을 함께 고려**하는 것을
목표로 했다. 즉 완성된 코드에 사후적으로 취약점을 패치하는 방식이 아니라, 요구사항 단계에서부터
보안 요구사항을 함께 도출하고 설계·구현·테스트 단계로 이어지도록 진행했다.

### 1.2 개발 환경

| 구분 | 내용 |
|---|---|
| OS | Ubuntu 22.04 (WSL2) |
| 언어 | Python 3.11 |
| 프레임워크 | Flask 3.1, Flask-SocketIO 5.5 |
| DB | SQLite 3 |
| 주요 라이브러리 | bcrypt 4.3, Pillow 11.3 |
| 테스트 | pytest (보안 테스트 25건) |
| 외부 공개 | ngrok |

### 1.3 개발 방법론

기능 범위가 명확하고 기간이 짧아 **Waterfall 을 기본 골격**으로 하되, 테스트 단계에서 발견한
보안 약점을 설계·구현 단계로 되돌려 반영하는 **반복(iterative) 사이클**을 2회 수행했다.

- 1차 사이클: 기능 우선 구현 → 체크리스트 점검 → 취약점 16건 식별
- 2차 사이클: 취약점 조치 및 보안 요구사항 반영 → 재점검 → 테스트 자동화

---

## 2. 요구사항 도출

### 2.1 기능 요구사항

강의에서 제시된 요구사항을 기준으로, 구현 단위까지 구체화했다.

| ID | 요구사항 | 세부 기능 |
|---|---|---|
| FR-1 | 사람들이 플랫폼에 가입할 수 있어야 함 | 회원가입, 로그인/로그아웃, 사용자 조회, 마이페이지(소개글·비밀번호 수정), 아이디 중복 방지 |
| FR-2 | 상품들을 올리고 볼 수 있어야 함 | 상품 등록(이미지 포함), 내 상품 관리(수정/삭제/판매완료), 상품 목록, 상품 상세 페이지 |
| FR-3 | 사용자들끼리 소통이 가능해야 함 | 실시간 전체 채팅, 1:1 채팅, 대화 내역 저장 |
| FR-4 | 악성 유저나 상품을 차단해야 함 | 사용자·상품 신고(사유 필수), 누적 신고 시 상품 차단, 사용자 휴면 전환 |
| FR-5 | 유저들 간의 송금이 가능해야 함 | 잔액 조회, 아이디 지정 송금, 거래 내역 조회 |
| FR-6 | 상품을 검색할 수 있어야 함 | 상품명·설명 키워드 검색, 가격/등록일 정렬, 사용자 아이디 검색 |
| FR-7 | 관리자가 모든 요소를 관리할 수 있어야 함 | 관리자 대시보드, 사용자 상태 관리, 상품 상태 관리, 신고 처리, 감사 로그 조회 |

FR-5 ~ FR-7 은 예시 코드에 포함되지 않은 항목으로, 요구사항 분석부터 새로 진행했다.

### 2.2 비기능 요구사항

| ID | 항목 | 내용 |
|---|---|---|
| NFR-1 | 보안 | 아래 2.3 의 보안 요구사항을 모두 충족 |
| NFR-2 | 사용성 | 로그인 없이 상품 목록 열람 가능, 모바일 화면 대응 |
| NFR-3 | 성능 | 조회 쿼리에 인덱스 적용, 목록 조회 결과 수 제한(LIMIT) |
| NFR-4 | 운영성 | 주요 행위를 감사 로그로 남겨 사후 추적 가능 |

### 2.3 보안 요구사항 (요구사항 단계에서 함께 도출)

기능 요구사항 각각에 대해 "이 기능이 악용되면 무엇이 문제인가"를 질문하며 보안 요구사항을 도출했다.

| ID | 대응 기능 | 보안 요구사항 |
|---|---|---|
| SR-1 | FR-1 | 비밀번호는 복원 불가능한 형태로 저장하고, 무차별 대입에 견뎌야 한다 |
| SR-2 | FR-1 | 세션은 탈취·고정 공격에 견디고, 일정 시간 후 만료되어야 한다 |
| SR-3 | FR-2, FR-3 | 사용자 입력이 다른 사용자의 브라우저에서 스크립트로 실행되면 안 된다 |
| SR-4 | 전체 | 사용자 입력이 SQL 구문으로 해석되면 안 된다 |
| SR-5 | 전체 | 다른 사용자의 요청을 위조해 상태를 변경할 수 없어야 한다 (CSRF) |
| SR-6 | FR-2, FR-5 | 자신의 자원만 수정·삭제할 수 있어야 한다 (권한 상승/IDOR 방지) |
| SR-7 | FR-2 | 업로드 파일이 서버에서 실행되거나 악성 콘텐츠로 제공되면 안 된다 |
| SR-8 | FR-5 | 금액은 어떤 동시성 상황에서도 생성·복제되면 안 된다 |
| SR-9 | FR-3, FR-4 | 자동화된 반복 요청(스팸·신고 남용)을 제한해야 한다 |
| SR-10 | FR-7 | 관리자 기능은 권한 없는 사용자에게 노출·실행되면 안 된다 |
| SR-11 | 전체 | 오류·응답을 통해 내부 구조나 계정 존재 여부가 노출되면 안 된다 |

---

## 3. 시스템 설계

### 3.1 전체 구조

```
[브라우저]
   │ HTTPS (ngrok TLS 종단)
   ▼
[Flask 애플리케이션]
   ├─ before_request : 세션 만료 검사 → CSRF 검증
   ├─ Blueprint      : auth / users / products / reports / wallet / chat / admin
   ├─ Socket.IO      : 이벤트별 세션 인증 · 방 권한 · 속도 제한
   ├─ security.py    : 해싱 · CSRF · 접근제어 · 입력검증 · 속도제한 · 업로드검증
   ├─ after_request  : 보안 헤더 부여
   ▼
[SQLite]  users / products / reports / messages / transfers / audit_log
[파일시스템] uploads/ (정적 경로 외부, 전용 라우트로만 제공)
```

설계 원칙은 다음 세 가지로 정했다.

1. **보안 로직의 단일 지점화** — CSRF 검증, 보안 헤더, 세션 만료는 개별 라우트가 아니라
   `before_request` / `after_request` 에서 전역 처리한다. 라우트를 추가할 때 개발자가
   "깜빡해서" 보안이 빠지는 상황을 구조적으로 막기 위함이다.
2. **검증은 서버에서 한 번 더** — HTML 의 `pattern`, `maxlength` 는 사용자 편의를 위한 것이고,
   동일한 규칙을 서버에서 반드시 재검증한다.
3. **거부 기본(default deny)** — 상태 변경 요청은 CSRF 토큰이 있어야 통과하고,
   관리자 라우트는 명시적으로 권한이 확인되어야 응답한다.

### 3.2 웹페이지 설계

| 경로 | 설명 | 접근 권한 |
|---|---|---|
| `/` | 상품 목록·검색·정렬 | 누구나 |
| `/auth/register`, `/auth/login`, `/auth/logout` | 가입·로그인·로그아웃 | 누구나 / 로그아웃은 로그인 사용자 |
| `/users/`, `/users/<id>` | 사용자 목록·검색, 프로필 | 로그인 사용자 |
| `/users/me`, `/users/me/password` | 마이페이지, 비밀번호 변경 | 본인 |
| `/products/new`, `/products/<id>`, `/products/<id>/edit`, `/products/<id>/delete` | 상품 등록·상세·수정·삭제 | 상세는 누구나 / 수정·삭제는 소유자 또는 관리자 |
| `/chat/`, `/chat/dm/<peer_id>` | 전체 채팅, 1:1 채팅 | 로그인 사용자 |
| `/wallet/`, `/wallet/transfer` | 잔액·거래 내역, 송금 | 본인 |
| `/reports/new` | 신고 | 로그인 사용자 |
| `/admin/...` | 관리자 기능 | 관리자 |
| `/uploads/<name>` | 업로드 이미지 제공 | 누구나(이미지 한정) |

### 3.3 데이터베이스 설계

| 테이블 | 컬럼 | 비고 |
|---|---|---|
| `users` | id, username, **username_lower(UNIQUE)**, password_hash, bio, role, status, balance, failed_logins, locked_until, **session_epoch**, created_at, updated_at | 상태값 CHECK 제약, 잔액 `>= 0` 제약 |
| `products` | id, title, description, price, seller_id(FK), image_name, status, created_at, updated_at | seller_id·status 인덱스 |
| `reports` | id, reporter_id(FK), target_type, target_id, reason, handled, created_at | **UNIQUE(reporter_id, target_type, target_id)** |
| `messages` | id, room, sender_id(FK), content, created_at | (room, created_at) 인덱스 |
| `transfers` | id, sender_id(FK), receiver_id(FK), amount, memo, **request_key(UNIQUE)**, created_at | 금액 `> 0` 제약 |
| `audit_log` | id, created_at, actor_id, action, target, ip, detail | 민감정보 미기록 |

굵게 표시한 컬럼은 **보안 목적으로 추가한 설계**다.

- `username_lower` : `Admin` / `admin` 같은 대소문자 변형 계정 사칭 방지
- `session_epoch` : 비밀번호 변경·계정 제재 시 값을 증가시켜 기존 세션 전체를 즉시 무효화
- `reports` 의 복합 UNIQUE : 한 사용자의 반복 신고로 자동 제재를 유발하는 남용 차단
- `transfers.request_key` UNIQUE : 동일 송금 요청의 중복 처리(멱등성) 차단

### 3.4 위협 모델링 (STRIDE 요약)

| 위협 | 시나리오 | 설계 대응 |
|---|---|---|
| Spoofing | 세션 쿠키 위조·고정, 계정 사칭 | 랜덤 `SECRET_KEY`, 로그인 시 세션 재발급, `username_lower` UNIQUE |
| Tampering | 요청 위조로 타인 자원 변경 | 전역 CSRF 검증, 소유자 확인, 서버측 값 화이트리스트 |
| Repudiation | 제재·송금 사실 부인 | `audit_log` + `transfers` 이력 |
| Information Disclosure | 스택 트레이스·계정 존재 여부·타인 잔액 노출 | 공통 오류 페이지, 통합 실패 메시지, 조회 컬럼 최소화 |
| Denial of Service | 로그인·채팅·업로드 폭주 | 속도 제한, 본문 크기 제한, 이미지 픽셀 상한 |
| Elevation of Privilege | 일반 사용자의 관리자 기능 접근 | `admin_required`(404 응답), 관리자 대상 변경 제한 |

---

## 4. 시스템 구현

### 4.1 모듈 구성

| 파일 | 역할 |
|---|---|
| `app.py` | 앱 팩토리, 전역 훅, 메인/검색, 업로드 제공, 오류 처리, CLI |
| `config.py` | 세션·쿠키·정책값 설정 (민감값은 환경변수) |
| `db.py` | 스키마 정의, 커넥션 관리, 감사 로그 |
| `security.py` | 해싱·CSRF·접근제어·입력검증·속도제한·보안헤더·업로드검증 |
| `blueprints/*.py` | 기능별 라우트 및 Socket.IO 이벤트 |

### 4.2 주요 화면

![상품 목록 및 검색](img/01_index.png)
*그림 1. 상품 목록 · 검색 · 정렬*

![상품 상세](img/02_detail.png)
*그림 2. 상품 상세 페이지 (판매자 채팅 / 송금 / 신고 진입점)*

![마이페이지](img/03_mypage.png)
*그림 3. 마이페이지 — 소개글에 입력한 `<script>` 태그가 실행되지 않고 문자열로 표시된다*

![채팅](img/04_chat.png)
*그림 4. 실시간 채팅 — `<img src=x onerror=...>` 페이로드도 텍스트로만 렌더링된다*

![지갑](img/05_wallet.png)
*그림 5. 송금 및 거래 내역*

![관리자](img/06_admin.png)
*그림 6. 관리자 대시보드 및 감사 로그*

### 4.3 구현상 특징적인 부분

**(1) 전역 CSRF 검증**

라우트마다 데코레이터를 붙이는 대신 `before_request` 에서 일괄 검증한다.
누락 가능성을 없애고, 신규 라우트도 자동으로 보호된다.

```python
@app.before_request
def _security_before():
    ...
    csrf_protect()          # 안전한 메서드(GET 등)는 내부에서 통과 처리
```

**(2) 세션 무효화 메커니즘**

`users.session_epoch` 와 세션에 저장된 `epoch` 를 매 요청 비교한다.
비밀번호 변경, 관리자 제재, 자동 휴면 전환 시 DB 값을 올리면 해당 사용자의
모든 기기 세션이 다음 요청에서 즉시 끊긴다.

**(3) 소켓 방 이름의 서버측 계산**

1:1 채팅방 이름을 클라이언트가 지정하면 임의의 방에 입장할 수 있으므로,
방 이름은 항상 두 사용자 ID 로부터 서버가 계산한다.

```python
def dm_room(user_a: str, user_b: str) -> str:
    low, high = sorted([user_a, user_b])
    return "dm:" + hashlib.sha256(f"{low}|{high}".encode()).hexdigest()[:32]
```

**(4) 정렬 파라미터 처리**

`ORDER BY` 는 파라미터 바인딩이 불가능하므로 화이트리스트 매핑만 허용한다.

```python
order = {"new": "created_at DESC",
         "cheap": "price ASC",
         "expensive": "price DESC"}.get(sort, "created_at DESC")
```

---

## 5. 체크리스트 작성 및 테스트

### 5.1 체크리스트

구현된 각 기능 영역(A. 회원 / B. 상품 / C. 채팅 / D. 신고 / E. 송금 / F. 관리자 / G. 공통)에 대해
"요구사항 충족 / 기능 정상 동작 / 보안 요소 구현" 세 가지 관점의 점검 항목을 작성했다.
총 **43개 항목**이며, 각 항목마다 구현 위치와 검증 방법을 함께 기록했다.
전체 내용은 `docs/SECURITY_CHECKLIST.md` 에 있다.

체크리스트 작성 → 코드 대조 과정에서 6장에 정리한 취약점 중 **W-4, W-8, W-11, W-13** 을 발견했다.

### 5.2 자동화 테스트

수동 점검만으로는 회귀(다시 깨지는 것)를 막을 수 없어, 체크리스트 항목을 pytest 케이스로 옮겼다.

```
$ python3 -m pytest -q
.........................                                       [100%]
25 passed in 24.59s
```

| 영역 | 테스트 케이스 |
|---|---|
| 인증·계정 | 평문 저장 여부, 약한 비밀번호 거부, 대소문자 중복 아이디, 계정 잠금, 계정 열거 방지 |
| 세션·CSRF | 토큰 없는 POST 거부, 쿠키 플래그, 비밀번호 변경 시 현재 비밀번호 요구 |
| 인젝션 | 검색·로그인 SQL 인젝션, 저장형 XSS 이스케이프 |
| 접근제어 | 타인 상품 수정·삭제 차단(403), 관리자 페이지 은닉(404), 비로그인 리다이렉트 |
| 송금 | 비밀번호 재인증, 음수·한도초과 거부, 잔액 초과 거부, 중복 전송 방지, 자기 송금 차단 |
| 신고 | 중복 신고 차단, 임계값 자동 차단, 차단 상품 비노출 |
| 공통 | 보안 헤더, 스택 트레이스 비노출, 오픈 리다이렉트, 비이미지 업로드 거부 |

### 5.3 수동 테스트 케이스 (발췌)

| # | 시나리오 | 입력 | 기대 결과 | 결과 |
|---|---|---|---|---|
| T-1 | 정상 상품 등록 | 제목/가격/설명/이미지 | 등록 성공, 목록 노출 | 통과 |
| T-2 | 가격에 문자 입력 | `price=abc` | 400 + 오류 메시지 | 통과 |
| T-3 | 확장자만 이미지인 웹셸 | `shell.php.jpg` | 업로드 거부 | 통과 |
| T-4 | 채팅 XSS 페이로드 | `<img src=x onerror=alert(1)>` | 문자열로 표시, 실행 안 됨 | 통과 |
| T-5 | 타인 상품 수정 URL 직접 접근 | `/products/<타인 id>/edit` | 403 | 통과 |
| T-6 | 잔액 초과 송금 | 잔액 100,000 / 요청 200,000 | 실패, 잔액 불변 | 통과 |
| T-7 | 송금 후 새로고침(재전송) | 동일 폼 재전송 | 1건만 처리 | 통과 |
| T-8 | 로그인 5회 실패 후 정상 로그인 | 정상 비밀번호 | 잠금으로 실패 | 통과 |
| T-9 | 서로 다른 3명이 상품 신고 | 신고 3건 | 상품 자동 차단, 목록 비노출 | 통과 |
| T-10 | 비관리자의 관리자 페이지 접근 | `/admin/` | 404 | 통과 |

---

## 6. 개발 과정에서 확인한 보안 약점과 조치

1차 구현(기능 우선)에서 체크리스트 점검·자동 테스트·수동 침투 시나리오를 통해 총 **16건**의
보안 약점을 확인했고, 전부 조치했다.

| ID | 취약점 | 위험도 | 조치 |
|---|---|---|---|
| W-1 | 비밀번호 평문(또는 단순 해시) 저장 | 치명 | bcrypt(cost 12) + 고유 salt |
| W-2 | 문자열 포매팅으로 SQL 구성 | 치명 | 전 구간 파라미터 바인딩 |
| W-3 | CSRF 토큰 부재 | 높음 | 전역 토큰 검증 + SameSite=Lax |
| W-4 | 채팅 메시지를 `innerHTML` 로 삽입 (DOM XSS) | 높음 | `textContent` 사용 + CSP |
| W-5 | 상품 수정·삭제 시 소유자 미확인 (IDOR) | 높음 | `seller_id` 비교 후 403 |
| W-6 | 로그인 시 세션 미재발급 (세션 고정) | 높음 | `session.clear()` 후 재발급 |
| W-7 | 로그인 시도 횟수 무제한 | 높음 | 5회 실패 시 5분 잠금 + IP 속도 제한 |
| W-8 | 오류 메시지로 계정 존재 여부 노출 | 중간 | 통합 메시지 + 더미 해시 비교 |
| W-9 | 업로드 파일 검증 미흡 | 높음 | 확장자·매직바이트 검증 + 재인코딩 + UUID 파일명 |
| W-10 | `SECRET_KEY` 하드코딩 | 높음 | 환경변수 분리, `.gitignore` |
| W-11 | 송금의 조회-후-갱신 경쟁 조건 | 치명 | `BEGIN IMMEDIATE` + 조건부 UPDATE |
| W-12 | 송금 중복 제출 | 높음 | 1회용 `request_key` + UNIQUE |
| W-13 | 관리자 라우트 권한 검사 누락 | 치명 | `admin_required` 데코레이터 |
| W-14 | 소켓 방 이름을 클라이언트가 지정 | 높음 | 서버측 해시 계산 |
| W-15 | 정렬 파라미터를 쿼리에 직접 삽입 | 높음 | 화이트리스트 매핑 |
| W-16 | `next` 파라미터 오픈 리다이렉트 | 중간 | 동일 호스트 상대 경로만 허용 |

이하 대표적인 5건의 조치 전/후 코드를 정리한다.

### W-1. 비밀번호 저장 방식

**조치 전** — 로그인 편의를 위해 입력값을 그대로 비교했다. DB가 유출되면 전 사용자의 비밀번호가
즉시 노출되고, 재사용된 다른 서비스 계정까지 위험해진다.

```python
# 취약
cur.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, password))
...
if row["password"] == password:
    session["user_id"] = row["id"]
```

**조치 후** — bcrypt 로 해싱해 저장하고, 검증은 `checkpw` 로 수행한다. bcrypt 는 사용자별 salt 를
내장해 레인보우 테이블을 무력화하고, cost 값으로 연산량을 조절해 대량 크래킹을 지연시킨다.
계정이 없는 경우에도 더미 해시로 1회 검증해 응답 시간 차이를 없앴다(W-8 과 함께 조치).

```python
BCRYPT_ROUNDS = 12
_DUMMY_HASH = bcrypt.hashpw(b"dummy-password-for-timing", bcrypt.gensalt(BCRYPT_ROUNDS))

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(BCRYPT_ROUNDS)).decode()

def verify_password(password: str, stored_hash: str | None) -> bool:
    pw = password.encode()
    if not stored_hash:
        bcrypt.checkpw(pw, _DUMMY_HASH)   # 존재하지 않는 계정도 동일 시간 소모
        return False
    return bcrypt.checkpw(pw, stored_hash.encode())
```

### W-2. SQL 인젝션

**조치 전** — 검색 기능에서 f-string 으로 쿼리를 만들었다.
`?q=' OR '1'='1' --` 로 조건 우회, `'; DROP TABLE products; --` 로 데이터 파괴가 가능했다.

```python
# 취약
cur.execute(f"SELECT * FROM products WHERE title LIKE '%{keyword}%'")
```

**조치 후** — 값은 전부 바인딩하고, LIKE 의 와일드카드(`%`, `_`)까지 이스케이프해
사용자가 검색 패턴 자체를 조작하지 못하게 했다. 바인딩이 불가능한 `ORDER BY` 는 화이트리스트로 처리(W-15).

```python
def like_escape(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

like = f"%{like_escape(keyword)}%"
query_all("SELECT ... WHERE p.title LIKE ? ESCAPE '\\' OR p.description LIKE ? ESCAPE '\\' ...",
          (like, like))
```

### W-4. 채팅 DOM XSS

**조치 전** — 서버에서 받은 메시지를 `innerHTML` 로 붙였다. Jinja2 의 자동 이스케이프는 서버
렌더링에만 적용되므로, JS 로 DOM 을 조작하는 경로는 무방비였다. 전체 채팅에 페이로드 한 줄이면
접속 중인 모든 사용자의 세션을 노릴 수 있었다.

```javascript
// 취약
li.innerHTML = "<b>" + data.username + "</b> " + data.message;
```

**조치 후** — `createElement` + `textContent` 만 사용한다. 추가로 CSP 의 `script-src 'self'` 로
인라인 스크립트 실행을 차단하고, 세션 쿠키에 `HttpOnly` 를 적용해 XSS 가 발생하더라도
쿠키를 읽지 못하도록 다층 방어를 구성했다.

```javascript
var who = document.createElement("span");
who.textContent = data.username;      // 이스케이프 불필요, 항상 문자열로 처리
var body = document.createElement("span");
body.textContent = data.message;
```

### W-11 / W-12. 송금의 경쟁 조건과 중복 처리

**조치 전** — 잔액을 조회해 파이썬에서 비교한 뒤 갱신했다. 두 요청이 동시에 들어오면 둘 다
검사를 통과해 잔액보다 많은 금액이 빠져나갈 수 있다(TOCTOU). 또한 송금 후 새로고침하면
같은 요청이 반복 처리됐다.

```python
# 취약
balance = cur.execute("SELECT balance FROM users WHERE id=?", (me,)).fetchone()["balance"]
if balance >= amount:                                   # ← 이 사이에 다른 요청이 끼어들 수 있음
    cur.execute("UPDATE users SET balance = ? WHERE id = ?", (balance - amount, me))
    cur.execute("UPDATE users SET balance = balance + ? WHERE id = ?", (amount, to))
```

**조치 후** — 쓰기 잠금을 선점하는 `BEGIN IMMEDIATE` 트랜잭션 안에서, 잔액 조건을 `UPDATE` 의
`WHERE` 절에 넣어 검사와 차감을 한 번에 수행한다. 갱신된 행이 0이면 잔액 부족이므로 롤백한다.
중복 제출은 폼마다 발급하는 1회용 `request_key` 와 `transfers.request_key` UNIQUE 제약으로 막았다.

```python
db.execute("BEGIN IMMEDIATE")
cur = db.execute(
    "UPDATE users SET balance = balance - ?, updated_at = ?"
    " WHERE id = ? AND balance >= ?", (amount, now_iso(), me["id"], amount))
if cur.rowcount != 1:                 # 조건 불충족 = 잔액 부족
    db.execute("ROLLBACK")
    flash("잔액이 부족합니다.", "danger")
    return redirect(url_for("wallet.index"))
db.execute("UPDATE users SET balance = balance + ? WHERE id = ? AND status='active'", ...)
db.execute("INSERT INTO transfers (..., request_key, ...) VALUES (...)", ...)
db.execute("COMMIT")
```

### W-9. 업로드 파일 검증

**조치 전** — 확장자만 확인하고 원본 파일명 그대로 `static/` 아래에 저장했다.
`shell.php.jpg` 같은 이중 확장자, 경로 조작(`../`), 이미지에 스크립트를 숨기는
polyglot 파일, 파일명 충돌로 인한 덮어쓰기가 모두 가능했다.

**조치 후** — 다섯 단계로 검증한다.

1. 확장자 화이트리스트
2. 매직 바이트 확인 (`Content-Type` 헤더는 클라이언트가 조작할 수 있으므로 신뢰하지 않음)
3. Pillow 로 열어 구조를 검증한 뒤 **JPEG 로 재인코딩** → 삽입된 스크립트·메타데이터 제거
4. 파일명을 서버가 생성한 UUID 로 대체 → 경로 조작·덮어쓰기 차단
5. `static/` 밖의 `uploads/` 에 저장하고 전용 라우트로만 제공(`nosniff` 적용)

```python
if ext not in cfg["ALLOWED_IMAGE_EXT"]:
    return None, "허용되지 않은 이미지 형식입니다."
if not any(data.startswith(sig) for sig in MAGIC_SIGNATURES) and not data.startswith(b"RIFF"):
    return None, "이미지 파일이 아닙니다."
img = Image.open(io.BytesIO(data)); img.verify()
img = Image.open(io.BytesIO(data)).convert("RGB"); img.thumbnail((1280, 1280))
name = f"{uuid.uuid4().hex}.jpg"
img.save(os.path.join(cfg["UPLOAD_DIR"], name), format="JPEG", quality=85)
```

---

## 7. 유지보수

### 7.1 사용해 보며 확인한 개선점

| 구분 | 발견 내용 | 조치 |
|---|---|---|
| 사용성 | 검색 결과가 없을 때 빈 화면만 보임 | "검색 결과 n건" 및 안내 문구 추가 |
| 사용성 | 비밀번호 규칙을 실패 후에야 알 수 있음 | 입력 폼 하단에 규칙 안내 문구 상시 표시 |
| 사용성 | 채팅 진입 시 이전 대화가 없어 맥락이 끊김 | 최근 50건 대화 내역 로딩 |
| 요구사항 | "악성 유저 차단"의 기준이 모호했음 | 서로 다른 신고자 수 기준으로 임계값 정의(상품 3 / 사용자 5) |
| 보안 | 관리자가 자신을 차단해 잠기는 사고 가능 | 자기 자신·타 관리자 상태 변경 금지 |
| 보안 | 제재해도 이미 로그인된 세션은 유지됨 | `session_epoch` 증가로 즉시 무효화 |

### 7.2 알려진 한계와 향후 계획

- **속도 제한이 프로세스 메모리 기반** — 다중 워커로 확장하면 우회 가능. Redis 등 공유 저장소로 이전 필요.
- **SQLite 사용** — 동시 쓰기 부하에 취약. 실서비스에서는 PostgreSQL + 행 수준 잠금 권장.
- **TLS 를 ngrok/프록시에 위임** — 자체 배포 시 인증서 설정 및 `SESSION_COOKIE_SECURE=1` 필수.
- **송금이 내부 잔액 이동 수준** — 실제 결제 연동 시 PG 연동, 이중 승인, 이상거래 탐지 필요.
- **2단계 인증(TOTP) 미구현** — 계정 탈취 대비책으로 추가 예정.
- **의존성 취약점 점검 자동화 미적용** — `pip-audit`, GitHub Dependabot 도입 예정.

### 7.3 운영 시 점검 주기

| 주기 | 항목 |
|---|---|
| 배포 시 | `pytest` 전체 통과, `.env` 값 확인, 디버그 모드 해제 확인 |
| 주간 | 감사 로그 확인(로그인 실패 급증, 신고 급증), 미처리 신고 처리 |
| 월간 | 의존성 업데이트 및 취약점 점검, 체크리스트 재점검 |

---

## 8. AI 도구 활용

과제 지침에 따라 AI 코딩 도구를 적극적으로 활용했으며, 활용 방식과 한계는 다음과 같다.

| 활용 단계 | 활용 방식 |
|---|---|
| 요구사항·설계 | 기능 요구사항별 위협 시나리오 도출(STRIDE) 브레인스토밍 |
| 구현 | 보일러플레이트 생성, Flask/SocketIO 관용 패턴 확인 |
| 점검 | 작성한 코드에 대한 취약점 리뷰 요청 → 후보 목록 확보 |
| 테스트 | 체크리스트 항목을 pytest 케이스로 변환 |

**느낀 점.** 자연어로 기능만 요청했을 때 생성된 초기 코드에는 6장의 W-3(CSRF), W-5(IDOR),
W-11(경쟁 조건)이 그대로 포함되어 있었다. 요청에 보안 요구사항이 없으면 AI 도 이를 구현하지 않는다.
반대로 "이 코드의 취약점을 찾아 달라"고 명시적으로 물었을 때는 상당수를 정확히 지적했지만,
송금의 경쟁 조건처럼 **애플리케이션의 도메인 맥락을 알아야 판단 가능한 문제**는 직접 시나리오를
설계해 확인해야 했다. 결국 강의에서 언급된 "궁극적으로 보안은 사람이 직접 고려하는 분야로 남는다"는
지적을, 무엇을 물어봐야 하는지 아는 것이 곧 실력이라는 형태로 체감했다.

---

## 9. 결론

기능 요구사항 7개와 보안 요구사항 11개를 모두 구현했고, 개발 과정에서 확인한 보안 약점 16건을
조치한 뒤 25건의 자동화된 보안 테스트로 회귀를 방지했다.

가장 크게 배운 점은 **보안이 별도의 마지막 단계가 아니라는 것**이다. 1차 구현에서 발견된 취약점의
상당수(IDOR, CSRF, 경쟁 조건)는 코드를 잘못 짜서가 아니라 요구사항 단계에서 "이 기능이 악용되면
어떻게 되는가"를 묻지 않았기 때문에 발생했다. 반대로 요구사항 단계에서 도출해 둔 보안 요구사항은
구현 중 자연스럽게 반영됐다. 강의에서 강조한 "개발을 하면서도 무의식적으로 안전한 소프트웨어를
만드는 능력"이란, 결국 기능을 설계하는 순간에 위협을 함께 떠올리는 습관이라고 이해했다.
