# 보안 체크리스트

각 항목은 "구현 위치 / 검증 방법"까지 함께 기록한다.
`✅` = 구현 및 테스트 완료, `➖` = 이번 범위에서 제외(사유 명시).

## A. 회원가입 및 프로필 관리

| # | 점검 항목 | 상태 | 구현 위치 | 검증 |
|---|---|---|---|---|
| A-1 | 사용자명·비밀번호 길이/허용문자/형식 서버측 검증 | ✅ | `security.validate_username`, `validate_password` | `test_weak_password_rejected` |
| A-2 | 모든 상태변경 요청에 CSRF 토큰 검증 | ✅ | `security.csrf_protect` (before_request 전역) | `test_post_without_csrf_token_is_rejected` |
| A-3 | 비밀번호는 bcrypt + 고유 salt 로 저장 | ✅ | `security.hash_password` (cost 12) | `test_password_is_not_stored_in_plaintext` |
| A-4 | 세션 쿠키 HttpOnly / SameSite / (HTTPS 시) Secure | ✅ | `config.Config` | `test_session_cookie_flags` |
| A-5 | 세션 만료 및 민감 작업 재인증 | ✅ | 절대 30분·유휴 15분, 비밀번호 변경 시 현재 비밀번호 확인 | `test_password_change_requires_current_password` |
| A-6 | 로그인 실패 횟수 기반 계정 잠금 | ✅ | `blueprints/auth.py` (5회 → 5분 잠금) | `test_account_lockout_after_failures` |
| A-7 | 오류 메시지에 내부 정보·계정 존재 여부 미노출 | ✅ | 통합 오류 문구, 공통 에러 페이지 | `test_login_error_message_does_not_leak_account_existence`, `test_error_page_does_not_leak_stack_trace` |
| A-8 | 아이디 중복 검사(대소문자 무시) | ✅ | `users.username_lower` UNIQUE | `test_duplicate_username_case_insensitive` |
| A-9 | 비밀번호 변경 시 타 기기 세션 무효화 | ✅ | `session_epoch` 증가 | 수동 테스트 |

## B. 상품 등록 및 관리

| # | 점검 항목 | 상태 | 구현 위치 | 검증 |
|---|---|---|---|---|
| B-1 | 제목/설명/가격 서버측 검증(형식·범위·길이) | ✅ | `blueprints/products.py`, `security.parse_int` | 수동 + 폼 400 응답 |
| B-2 | 출력 시 HTML 이스케이프(XSS 방어) | ✅ | Jinja2 자동 이스케이프, `|safe` 미사용 | `test_stored_xss_is_escaped` |
| B-3 | 등록/수정/삭제는 인증된 사용자만 | ✅ | `@login_required` | `test_login_required_redirects_anonymous` |
| B-4 | 소유자 확인(IDOR 방지) | ✅ | `products.edit/delete` 의 `seller_id` 비교 | `test_other_user_cannot_edit_or_delete_product` |
| B-5 | 데이터 무결성(필수값·타입·CHECK 제약) | ✅ | `db.SCHEMA` CHECK 제약 | 스키마 |
| B-6 | 업로드 파일 검증(확장자·매직바이트·재인코딩·파일명 대체) | ✅ | `security.save_image` | `test_upload_rejects_non_image` |
| B-7 | 업로드 파일은 정적 경로 밖에 저장, 전용 라우트로 제공 | ✅ | `UPLOAD_DIR`, `/uploads/<name>` | 수동 테스트 |

## C. 실시간 채팅 및 메시징

| # | 점검 항목 | 상태 | 구현 위치 | 검증 |
|---|---|---|---|---|
| C-1 | 메시지 길이 제한·제어문자 제거·XSS 처리 | ✅ | `clean_text`, 클라이언트 `textContent` | 수동(XSS 페이로드 문자열로 표시 확인) |
| C-2 | 소켓 연결·이벤트마다 세션 인증 | ✅ | `socket_events._auth_user` | 수동 테스트 |
| C-3 | 서버측 메시지 형식 검증 | ✅ | `socket_events.on_send_message` | 수동 테스트 |
| C-4 | 채팅 속도 제한(스팸 방지) | ✅ | 3초 5건 | 수동 테스트 |
| C-5 | 1:1 방 접근 권한(방 이름 서버 계산) | ✅ | `chat.dm_room` (SHA-256) | 수동 테스트 |
| C-6 | 전송 구간 암호화 | ➖ | ngrok/리버스 프록시의 TLS 에 위임. 앱은 HSTS·Secure 쿠키로 대비 | — |

## D. 신고 및 제재

| # | 점검 항목 | 상태 | 구현 위치 | 검증 |
|---|---|---|---|---|
| D-1 | 신고 대상 ID·사유 형식 검증 | ✅ | `valid_uuid`, `clean_text` | 수동 테스트 |
| D-2 | 인증된 사용자만 신고 가능 | ✅ | `@login_required` | 수동 테스트 |
| D-3 | 중복·자기 신고 차단, 속도 제한 | ✅ | UNIQUE 제약 + 자기 신고 검사 | `test_duplicate_report_blocked_and_threshold_blocks_product` |
| D-4 | 임계값 초과 시 자동 제재 | ✅ | `_apply_auto_sanction` (`COUNT(DISTINCT reporter_id)`) | 동일 테스트 |
| D-5 | 차단된 상품·휴면 사용자 노출 차단 | ✅ | 목록/상세 쿼리 필터 | `test_blocked_product_hidden_from_list` |
| D-6 | 신고·제재 이력 감사 로그 기록 | ✅ | `db.audit` | 관리자 대시보드 |

## E. 송금

| # | 점검 항목 | 상태 | 구현 위치 | 검증 |
|---|---|---|---|---|
| E-1 | 금액 정수·범위 검증(음수/초과 차단) | ✅ | `parse_int(1, TRANSFER_MAX)` | `test_transfer_rejects_negative_and_overlimit_amount` |
| E-2 | 잔액 초과 송금 불가 | ✅ | 조건부 `UPDATE ... WHERE balance >= ?` | `test_transfer_cannot_exceed_balance` |
| E-3 | 경쟁 조건 방지(원자적 트랜잭션) | ✅ | `BEGIN IMMEDIATE` + 조건부 UPDATE | 코드 리뷰 + E-2 |
| E-4 | 중복 전송 방지(멱등성) | ✅ | 1회용 `request_key` + UNIQUE 제약 | `test_transfer_is_idempotent` |
| E-5 | 민감 거래 재인증 | ✅ | 비밀번호 확인 | `test_transfer_requires_password` |
| E-6 | 자기 자신/비활성 계정 송금 차단 | ✅ | `wallet.transfer` | `test_self_transfer_blocked` |
| E-7 | 거래 내역 기록 및 본인 내역만 조회 | ✅ | `transfers` 테이블, 소유자 필터 | 수동 테스트 |

## F. 관리자 기능

| # | 점검 항목 | 상태 | 구현 위치 | 검증 |
|---|---|---|---|---|
| F-1 | 관리자 외 접근 차단(존재 자체 은닉) | ✅ | `@admin_required` → 404 응답 | `test_admin_pages_hidden_from_normal_user` |
| F-2 | 상태값 화이트리스트 검증 | ✅ | `USER_STATUS`, `PRODUCT_STATUS` | 코드 리뷰 |
| F-3 | 관리자 권한 상승 방지(자기/타 관리자 변경 제한) | ✅ | `admin.set_user_status` | 코드 리뷰 |
| F-4 | 제재 시 대상 세션 즉시 무효화 | ✅ | `session_epoch + 1` | 수동 테스트 |
| F-5 | 관리 행위 감사 로그 | ✅ | `db.audit` | 대시보드 |

## G. 공통 / 인프라

| # | 점검 항목 | 상태 | 구현 위치 | 검증 |
|---|---|---|---|---|
| G-1 | 보안 헤더(CSP, X-Frame-Options, nosniff, Referrer-Policy, HSTS) | ✅ | `security.apply_security_headers` | `test_security_headers_present` |
| G-2 | SQL 인젝션 방어 | ✅ | 전 구간 파라미터 바인딩 | `test_sql_injection_in_search_is_neutralized`, `..._in_login_...` |
| G-3 | 오픈 리다이렉트 방어 | ✅ | `security.safe_next` | `test_open_redirect_blocked` |
| G-4 | 요청 본문 크기 제한 | ✅ | `MAX_CONTENT_LENGTH = 5MB` | 수동 테스트 |
| G-5 | 비밀정보 소스코드 미포함 | ✅ | `SECRET_KEY` 등 환경변수, `.gitignore` | 저장소 확인 |
| G-6 | 디버그 모드 비활성화 | ✅ | 기본 `FLASK_DEBUG=0` | 실행 확인 |
| G-7 | 감사 로그에 민감정보 미기록 | ✅ | `db.audit` 는 비밀번호·토큰 미기록 | 코드 리뷰 |
| G-8 | 계정별/IP별 속도 제한 | ✅ | `security.rate_limit` | 수동 테스트 |
