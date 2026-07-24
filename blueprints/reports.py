"""신고 기능 및 자동 제재."""
import sqlite3
import uuid

from flask import (
    Blueprint, current_app, flash, redirect, render_template, request, url_for
)

from db import audit, execute, now_iso, query_one
from security import (
    clean_text, current_user, login_required, rate_limited, valid_uuid,
)

bp = Blueprint("reports", __name__, url_prefix="/reports")


@bp.route("/new", methods=["GET", "POST"])
@login_required
@rate_limited(10, 3600, scope="report")
def new():
    me = current_user()
    target_type = request.values.get("target_type")
    target_id = request.values.get("target_id", "")

    if target_type not in ("user", "product") or not valid_uuid(target_id):
        flash("신고 대상이 올바르지 않습니다.", "danger")
        return redirect(url_for("index"))

    target_name = _target_name(target_type, target_id)
    if target_name is None:
        flash("신고 대상을 찾을 수 없습니다.", "danger")
        return redirect(url_for("index"))

    if target_type == "user" and target_id == me["id"]:
        flash("자기 자신은 신고할 수 없습니다.", "warning")
        return redirect(url_for("users.mypage"))

    if request.method == "POST":
        reason = clean_text(request.form.get("reason"), 500, allow_newline=True)
        if len(reason) < 5:
            flash("신고 사유를 5자 이상 입력해 주세요.", "danger")
            return render_template("reports/new.html", target_type=target_type,
                                   target_id=target_id, target_name=target_name), 400
        try:
            execute(
                "INSERT INTO reports (id, reporter_id, target_type, target_id, reason,"
                " created_at) VALUES (?,?,?,?,?,?)",
                (str(uuid.uuid4()), me["id"], target_type, target_id, reason, now_iso()),
            )
        except sqlite3.IntegrityError:
            # UNIQUE 제약으로 동일 대상 반복 신고(신고 남용)를 차단
            flash("이미 신고한 대상입니다.", "warning")
            return redirect(url_for("index"))

        audit("report.create", target=f"{target_type}:{target_id}")
        _apply_auto_sanction(target_type, target_id)
        flash("신고가 접수되었습니다.", "success")
        return redirect(url_for("index"))

    return render_template("reports/new.html", target_type=target_type,
                           target_id=target_id, target_name=target_name)


def _target_name(target_type, target_id):
    if target_type == "user":
        row = query_one("SELECT username AS name FROM users WHERE id = ?", (target_id,))
    else:
        row = query_one("SELECT title AS name FROM products WHERE id = ?", (target_id,))
    return row["name"] if row else None


def _apply_auto_sanction(target_type, target_id):
    """서로 다른 신고자 수가 임계값을 넘으면 자동으로 제재한다.

    COUNT(DISTINCT reporter_id) 를 사용하므로 한 사람이 여러 번 신고해도 누적되지 않는다.
    """
    cfg = current_app.config
    row = query_one(
        "SELECT COUNT(DISTINCT reporter_id) AS c FROM reports"
        " WHERE target_type = ? AND target_id = ?",
        (target_type, target_id),
    )
    count = row["c"] if row else 0

    if target_type == "product" and count >= cfg["PRODUCT_REPORT_THRESHOLD"]:
        execute("UPDATE products SET status = 'blocked', updated_at = ? WHERE id = ?",
                (now_iso(), target_id))
        audit("product.auto_block", target=target_id, detail=f"reports={count}")
    elif target_type == "user" and count >= cfg["USER_REPORT_THRESHOLD"]:
        execute(
            "UPDATE users SET status = 'dormant', session_epoch = session_epoch + 1,"
            " updated_at = ? WHERE id = ? AND role != 'admin'",
            (now_iso(), target_id),
        )
        audit("user.auto_dormant", target=target_id, detail=f"reports={count}")
