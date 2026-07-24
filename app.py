"""Tiny Second-hand Shopping Platform — 애플리케이션 진입점."""
import logging
import os
import time
import uuid

import click
from flask import (
    Flask, flash, redirect, render_template, request, send_from_directory,
    session, url_for
)

from config import Config
from db import (
    audit, execute, get_db, init_app as init_db_app, init_db, now_iso, query_all, query_one
)
from extensions import socketio
from security import (
    admin_required, apply_security_headers, csrf_protect, csrf_token, current_user,
    hash_password, like_escape, login_required, parse_int, validate_password,
    validate_username,
)


def create_app(config_object=Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_object)
    os.makedirs(app.config["UPLOAD_DIR"], exist_ok=True)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    init_db_app(app)

    # --- 요청 훅 --------------------------------------------------------
    @app.before_request
    def _security_before():
        session.permanent = True
        # 유휴 시간 초과 세션 만료
        last = session.get("last_seen")
        if last and time.time() - last > app.config["IDLE_TIMEOUT_SECONDS"]:
            session.clear()
            flash("장시간 활동이 없어 자동 로그아웃되었습니다.", "warning")
            return redirect(url_for("auth.login"))
        session["last_seen"] = time.time()
        csrf_protect()

    @app.after_request
    def _security_after(response):
        return apply_security_headers(response)

    # --- 템플릿 전역 ----------------------------------------------------
    @app.context_processor
    def _inject():
        return {"csrf_token": csrf_token, "current_user": current_user()}

    @app.template_filter("won")
    def _won(value):
        try:
            return f"{int(value):,}원"
        except (TypeError, ValueError):
            return "-"

    # --- 블루프린트 -----------------------------------------------------
    from blueprints.auth import bp as auth_bp
    from blueprints.users import bp as users_bp
    from blueprints.products import bp as products_bp
    from blueprints.reports import bp as reports_bp
    from blueprints.wallet import bp as wallet_bp
    from blueprints.chat import bp as chat_bp
    from blueprints.admin import bp as admin_bp

    for bp in (auth_bp, users_bp, products_bp, reports_bp, wallet_bp, chat_bp, admin_bp):
        app.register_blueprint(bp)

    import blueprints.socket_events  # noqa: F401  (소켓 핸들러 등록)

    # --- 메인 페이지 / 검색 ---------------------------------------------
    @app.route("/")
    def index():
        keyword = (request.args.get("q") or "").strip()[:60]
        sort = request.args.get("sort", "new")
        # 정렬 컬럼은 바인딩이 불가능하므로 화이트리스트로만 매핑한다.
        order = {
            "new": "created_at DESC",
            "cheap": "price ASC",
            "expensive": "price DESC",
        }.get(sort, "created_at DESC")

        params: tuple = ()
        where = "p.status = 'active' AND u.status = 'active'"
        if keyword:
            where += " AND (p.title LIKE ? ESCAPE '\\' OR p.description LIKE ? ESCAPE '\\')"
            like = f"%{like_escape(keyword)}%"
            params = (like, like)

        products = query_all(
            "SELECT p.id, p.title, p.price, p.image_name, u.username AS seller "
            "FROM products p JOIN users u ON u.id = p.seller_id "
            f"WHERE {where} ORDER BY p.{order} LIMIT 60",
            params,
        )
        return render_template("index.html", products=products, keyword=keyword, sort=sort)

    @app.route("/uploads/<path:name>")
    def uploaded_file(name):
        """업로드 파일 제공 전용 라우트.

        send_from_directory 가 경로 탈출(../)을 차단하며,
        Content-Type 을 고정하고 nosniff 를 적용해 HTML 로 해석되는 것을 막는다.
        """
        if not name.endswith(".jpg") or "/" in name or ".." in name:
            return "", 404
        resp = send_from_directory(app.config["UPLOAD_DIR"], name, mimetype="image/jpeg")
        resp.headers["Content-Disposition"] = "inline"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    # --- 에러 핸들러 ----------------------------------------------------
    def _error_page(code, message):
        def handler(e):
            desc = getattr(e, "description", None)
            return render_template("errors/error.html", code=code,
                                   message=desc if isinstance(desc, str) else message), code
        return handler

    app.register_error_handler(400, _error_page(400, "잘못된 요청입니다."))
    app.register_error_handler(403, _error_page(403, "권한이 없습니다."))
    app.register_error_handler(404, _error_page(404, "페이지를 찾을 수 없습니다."))
    app.register_error_handler(413, _error_page(413, "업로드 용량이 너무 큽니다."))
    app.register_error_handler(429, _error_page(429, "요청이 너무 많습니다."))

    @app.errorhandler(500)
    def _server_error(e):
        # 스택 트레이스는 서버 로그에만 남기고 사용자에게는 일반 메시지만 노출
        app.logger.exception("Unhandled error: %s", e)
        return render_template("errors/error.html", code=500,
                               message="서버 내부 오류가 발생했습니다."), 500

    # --- CLI ------------------------------------------------------------
    @app.cli.command("init-db")
    def _init_db_cmd():
        init_db()
        click.echo("데이터베이스를 초기화했습니다.")

    @app.cli.command("create-admin")
    @click.option("--username", prompt=True)
    @click.option("--password", prompt=True, hide_input=True, confirmation_prompt=True)
    def _create_admin(username, password):
        init_db()
        err = validate_username(username)
        if err:
            raise click.ClickException(err)
        errs = validate_password(password, username)
        if errs:
            raise click.ClickException(" ".join(errs))
        if query_one("SELECT 1 FROM users WHERE username_lower = ?", (username.lower(),)):
            raise click.ClickException("이미 존재하는 아이디입니다.")
        ts = now_iso()
        execute(
            "INSERT INTO users (id, username, username_lower, password_hash, role, status,"
            " balance, created_at, updated_at) VALUES (?,?,?,?,'admin','active',0,?,?)",
            (str(uuid.uuid4()), username, username.lower(), hash_password(password), ts, ts),
        )
        click.echo(f"관리자 계정 '{username}' 을 생성했습니다.")

    with app.app_context():
        init_db()

    return app


app = create_app()
socketio.init_app(app, cors_allowed_origins=[])   # 교차 출처 소켓 연결 차단

if __name__ == "__main__":
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    socketio.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 5000)),
                 debug=debug, allow_unsafe_werkzeug=True)
