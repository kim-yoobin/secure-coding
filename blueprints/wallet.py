"""송금 기능.

금액을 다루는 기능이므로 다음을 모두 만족해야 한다.
  1) 원자성   : 잔액 차감과 증가가 하나의 트랜잭션으로 처리되어야 한다.
  2) 경쟁조건 : 동시 요청으로 잔액보다 많이 보내지지 않아야 한다.
  3) 멱등성   : 새로고침/더블클릭으로 같은 송금이 두 번 발생하면 안 된다.
  4) 재인증   : 세션 탈취만으로 자산이 빠져나가면 안 된다.
"""
import secrets
import sqlite3
import uuid

from flask import (
    Blueprint, current_app, flash, redirect, render_template, request, session, url_for
)

from db import audit, get_db, now_iso, query_all, query_one
from security import (
    clean_text, current_user, login_required, parse_int, rate_limited, verify_password,
)

bp = Blueprint("wallet", __name__, url_prefix="/wallet")


@bp.route("/")
@login_required
def index():
    me = current_user()
    # 폼마다 1회용 키를 발급해 중복 제출을 막는다.
    request_key = secrets.token_urlsafe(24)
    session["transfer_key"] = request_key

    history = query_all(
        "SELECT t.amount, t.memo, t.created_at, t.sender_id, t.receiver_id,"
        " s.username AS sender_name, r.username AS receiver_name"
        " FROM transfers t JOIN users s ON s.id = t.sender_id"
        " JOIN users r ON r.id = t.receiver_id"
        " WHERE t.sender_id = ? OR t.receiver_id = ?"
        " ORDER BY t.created_at DESC LIMIT 30",
        (me["id"], me["id"]),
    )
    return render_template("wallet/index.html", me=me, history=history,
                           request_key=request_key)


@bp.route("/transfer", methods=["POST"])
@login_required
@rate_limited(10, 300, scope="transfer")
def transfer():
    me = current_user()
    cfg = current_app.config

    # (3) 멱등성: 세션에 저장된 1회용 키와 일치할 때만 처리
    request_key = request.form.get("request_key", "")
    if not request_key or request_key != session.pop("transfer_key", None):
        flash("만료되었거나 중복된 요청입니다. 다시 시도해 주세요.", "danger")
        return redirect(url_for("wallet.index"))

    to_username = clean_text(request.form.get("to_username"), 20)
    amount = parse_int(request.form.get("amount"), 1, cfg["TRANSFER_MAX"])
    memo = clean_text(request.form.get("memo"), 100)
    password = request.form.get("password") or ""

    if amount is None:
        flash(f"송금액은 1 ~ {cfg['TRANSFER_MAX']:,}원 사이의 정수여야 합니다.", "danger")
        return redirect(url_for("wallet.index"))

    # (4) 재인증
    row = query_one("SELECT password_hash FROM users WHERE id = ?", (me["id"],))
    if not verify_password(password, row["password_hash"]):
        audit("wallet.transfer.denied", detail="bad password")
        flash("비밀번호가 올바르지 않습니다.", "danger")
        return redirect(url_for("wallet.index"))

    receiver = query_one(
        "SELECT id, username, status FROM users WHERE username_lower = ?",
        (to_username.lower(),),
    )
    if receiver is None or receiver["status"] != "active":
        flash("받는 사람을 찾을 수 없습니다.", "danger")
        return redirect(url_for("wallet.index"))
    if receiver["id"] == me["id"]:
        flash("자기 자신에게는 송금할 수 없습니다.", "warning")
        return redirect(url_for("wallet.index"))

    db = get_db()
    try:
        # (1)(2) BEGIN IMMEDIATE 로 쓰기 잠금을 선점해 TOCTOU 경쟁 조건을 제거한다.
        db.execute("BEGIN IMMEDIATE")
        # 잔액 조건을 UPDATE 의 WHERE 절에 포함시켜, 조회와 차감 사이의 간극을 없앤다.
        cur = db.execute(
            "UPDATE users SET balance = balance - ?, updated_at = ?"
            " WHERE id = ? AND balance >= ?",
            (amount, now_iso(), me["id"], amount),
        )
        if cur.rowcount != 1:
            db.execute("ROLLBACK")
            flash("잔액이 부족합니다.", "danger")
            return redirect(url_for("wallet.index"))

        db.execute(
            "UPDATE users SET balance = balance + ?, updated_at = ? WHERE id = ? AND status = 'active'",
            (amount, now_iso(), receiver["id"]),
        )
        db.execute(
            "INSERT INTO transfers (id, sender_id, receiver_id, amount, memo, request_key,"
            " created_at) VALUES (?,?,?,?,?,?,?)",
            (str(uuid.uuid4()), me["id"], receiver["id"], amount, memo,
             request_key, now_iso()),
        )
        db.execute("COMMIT")
    except sqlite3.IntegrityError:
        db.execute("ROLLBACK")
        flash("이미 처리된 요청입니다.", "warning")
        return redirect(url_for("wallet.index"))
    except sqlite3.Error:
        db.execute("ROLLBACK")
        current_app.logger.exception("송금 처리 실패")
        flash("송금 처리 중 오류가 발생했습니다.", "danger")
        return redirect(url_for("wallet.index"))

    audit("wallet.transfer", target=receiver["id"], detail=f"amount={amount}")
    flash(f"{receiver['username']}님에게 {amount:,}원을 보냈습니다.", "success")
    return redirect(url_for("wallet.index"))
