"""사용자 조회 / 프로필 / 마이페이지."""
from flask import (
    Blueprint, abort, flash, redirect, render_template, request, session, url_for
)

from db import audit, execute, now_iso, query_all, query_one
from security import (
    clean_text, current_user, hash_password, like_escape, login_required,
    rate_limited, valid_uuid, validate_password, verify_password,
)

bp = Blueprint("users", __name__, url_prefix="/users")


@bp.route("/")
@login_required
def user_list():
    keyword = (request.args.get("q") or "").strip()[:20]
    params = ()
    where = "status = 'active'"
    if keyword:
        where += " AND username LIKE ? ESCAPE '\\'"
        params = (f"%{like_escape(keyword)}%",)
    users = query_all(
        f"SELECT id, username, bio FROM users WHERE {where} ORDER BY username LIMIT 50",
        params,
    )
    return render_template("users/list.html", users=users, keyword=keyword)


@bp.route("/<user_id>")
@login_required
def profile(user_id):
    if not valid_uuid(user_id):
        abort(404)
    # 잔액/비밀번호 해시 등 민감 컬럼은 조회 대상에서 제외 (과다 정보 노출 방지)
    user = query_one(
        "SELECT id, username, bio, status, created_at FROM users WHERE id = ?", (user_id,)
    )
    if user is None or user["status"] == "banned":
        abort(404)
    products = query_all(
        "SELECT id, title, price, image_name FROM products"
        " WHERE seller_id = ? AND status = 'active' ORDER BY created_at DESC LIMIT 30",
        (user_id,),
    )
    return render_template("users/profile.html", user=user, products=products)


@bp.route("/me", methods=["GET", "POST"])
@login_required
def mypage():
    me = current_user()
    if request.method == "POST":
        bio = clean_text(request.form.get("bio"), 500, allow_newline=True)
        execute("UPDATE users SET bio = ?, updated_at = ? WHERE id = ?",
                (bio, now_iso(), me["id"]))
        audit("user.update_bio", target=me["id"])
        flash("소개글을 저장했습니다.", "success")
        return redirect(url_for("users.mypage"))

    my_products = query_all(
        "SELECT id, title, price, status, created_at FROM products"
        " WHERE seller_id = ? ORDER BY created_at DESC",
        (me["id"],),
    )
    return render_template("users/mypage.html", me=me, products=my_products)


@bp.route("/me/password", methods=["POST"])
@login_required
@rate_limited(5, 600, scope="pwchange")
def change_password():
    me = current_user()
    current_pw = request.form.get("current_password") or ""
    new_pw = request.form.get("new_password") or ""
    new_pw2 = request.form.get("new_password2") or ""

    row = query_one("SELECT password_hash, session_epoch FROM users WHERE id = ?", (me["id"],))
    # 민감 작업 전 재인증: 세션이 탈취되어도 비밀번호 변경을 막는다.
    if not verify_password(current_pw, row["password_hash"]):
        audit("user.password_change.denied", target=me["id"])
        flash("현재 비밀번호가 올바르지 않습니다.", "danger")
        return redirect(url_for("users.mypage"))

    errors = []
    if new_pw != new_pw2:
        errors.append("새 비밀번호 확인이 일치하지 않습니다.")
    if verify_password(new_pw, row["password_hash"]):
        errors.append("이전과 다른 비밀번호를 사용해 주세요.")
    errors += validate_password(new_pw, me["username"])
    if errors:
        for e in errors:
            flash(e, "danger")
        return redirect(url_for("users.mypage"))

    new_epoch = row["session_epoch"] + 1
    execute(
        "UPDATE users SET password_hash = ?, session_epoch = ?, updated_at = ? WHERE id = ?",
        (hash_password(new_pw), new_epoch, now_iso(), me["id"]),
    )
    audit("user.password_change", target=me["id"])
    # 다른 기기의 기존 세션을 모두 무효화하고 현재 세션만 갱신
    session["epoch"] = new_epoch
    flash("비밀번호를 변경했습니다. 다른 기기의 로그인은 모두 해제되었습니다.", "success")
    return redirect(url_for("users.mypage"))
