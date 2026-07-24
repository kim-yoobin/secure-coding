"""회원가입 / 로그인 / 로그아웃."""
import uuid
from datetime import datetime, timedelta, timezone

from flask import (
    Blueprint, current_app, flash, redirect, render_template, request, session, url_for
)

from db import audit, execute, now_iso, query_one
from security import (
    clean_text, current_user, hash_password, rate_limit, safe_next,
    validate_password, validate_username, verify_password,
)

bp = Blueprint("auth", __name__, url_prefix="/auth")


def _login_user(user_row):
    """세션 고정(Session Fixation) 공격 방지를 위해 기존 세션을 폐기하고 새로 발급."""
    session.clear()
    session["user_id"] = user_row["id"]
    session["epoch"] = user_row["session_epoch"]
    session["last_seen"] = __import__("time").time()
    session.permanent = True


@bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user():
        return redirect(url_for("index"))

    if request.method == "POST":
        # 자동 가입 봇 방지: IP 당 1시간 5회
        if not rate_limit(f"register:{request.remote_addr}", 5, 3600):
            flash("가입 시도가 너무 많습니다. 잠시 후 다시 시도해 주세요.", "danger")
            return render_template("auth/register.html"), 429

        username = clean_text(request.form.get("username"), 20)
        password = request.form.get("password") or ""
        password2 = request.form.get("password2") or ""

        errors = []
        err = validate_username(username)
        if err:
            errors.append(err)
        if password != password2:
            errors.append("비밀번호 확인이 일치하지 않습니다.")
        errors += validate_password(password, username)

        if not errors and query_one(
            "SELECT 1 FROM users WHERE username_lower = ?", (username.lower(),)
        ):
            errors.append("이미 사용 중인 아이디입니다.")

        if errors:
            for e in errors:
                flash(e, "danger")
            return render_template("auth/register.html", username=username), 400

        ts = now_iso()
        uid = str(uuid.uuid4())
        execute(
            "INSERT INTO users (id, username, username_lower, password_hash, bio, role,"
            " status, balance, created_at, updated_at)"
            " VALUES (?,?,?,?,'','user','active',?,?,?)",
            (uid, username, username.lower(), hash_password(password),
             current_app.config["INITIAL_BALANCE"], ts, ts),
        )
        audit("user.register", target=uid, actor_id=uid)
        flash("가입이 완료되었습니다. 로그인해 주세요.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("index"))
    next_url = safe_next(request.args.get("next"))

    if request.method == "POST":
        # IP 기준 속도 제한(분산 시도 완화) + 계정 기준 잠금(무차별 대입 차단)
        if not rate_limit(f"login-ip:{request.remote_addr}", 20, 300):
            flash("로그인 시도가 너무 많습니다. 잠시 후 다시 시도해 주세요.", "danger")
            return render_template("auth/login.html"), 429

        username = clean_text(request.form.get("username"), 20)
        password = request.form.get("password") or ""
        next_url = safe_next(request.form.get("next"))

        user = query_one(
            "SELECT id, username, password_hash, status, failed_logins, locked_until,"
            " session_epoch FROM users WHERE username_lower = ?",
            (username.lower(),),
        )

        now = datetime.now(timezone.utc)
        locked = False
        if user and user["locked_until"]:
            try:
                locked = datetime.fromisoformat(user["locked_until"]) > now
            except ValueError:
                locked = False

        ok = verify_password(password, user["password_hash"] if user else None)

        if user and ok and not locked and user["status"] == "active":
            execute(
                "UPDATE users SET failed_logins = 0, locked_until = NULL, updated_at = ?"
                " WHERE id = ?",
                (now_iso(), user["id"]),
            )
            _login_user(user)
            audit("auth.login.success", target=user["id"], actor_id=user["id"])
            flash(f"{user['username']}님, 환영합니다.", "success")
            return redirect(next_url or url_for("index"))

        if user:
            fails = user["failed_logins"] + 1
            lock_until = None
            if fails >= current_app.config["LOGIN_MAX_FAILURES"]:
                lock_until = (
                    now + timedelta(seconds=current_app.config["LOGIN_LOCK_SECONDS"])
                ).isoformat(timespec="seconds")
                fails = 0
            execute(
                "UPDATE users SET failed_logins = ?, locked_until = ?, updated_at = ? WHERE id = ?",
                (fails, lock_until, now_iso(), user["id"]),
            )
            audit("auth.login.failure", target=user["id"], actor_id=None,
                  detail=f"locked={bool(lock_until)}")

        # 계정 존재 여부/잠금 여부를 구분해 알려주지 않는다(계정 열거 방지).
        flash("아이디 또는 비밀번호가 올바르지 않거나, 사용이 제한된 계정입니다.", "danger")
        return render_template("auth/login.html", username=username, next=next_url), 401

    return render_template("auth/login.html", next=next_url)


@bp.route("/logout", methods=["POST"])
def logout():
    uid = session.get("user_id")
    if uid:
        audit("auth.logout", target=uid, actor_id=uid)
    session.clear()
    flash("로그아웃되었습니다.", "success")
    return redirect(url_for("index"))
