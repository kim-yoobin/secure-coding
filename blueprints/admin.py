"""관리자 기능 — 모든 라우트는 admin_required 로 보호된다."""
from flask import Blueprint, abort, flash, redirect, render_template, request, url_for

from db import audit, execute, now_iso, query_all, query_one
from security import admin_required, current_user, parse_int, valid_uuid

bp = Blueprint("admin", __name__, url_prefix="/admin")

USER_STATUS = {"active", "dormant", "banned"}
PRODUCT_STATUS = {"active", "sold", "blocked"}


@bp.route("/")
@admin_required
def dashboard():
    stats = {
        "users": query_one("SELECT COUNT(*) c FROM users")["c"],
        "products": query_one("SELECT COUNT(*) c FROM products")["c"],
        "reports": query_one("SELECT COUNT(*) c FROM reports WHERE handled = 0")["c"],
        "transfers": query_one("SELECT COUNT(*) c FROM transfers")["c"],
    }
    recent = query_all(
        "SELECT created_at, actor_id, action, target, ip FROM audit_log"
        " ORDER BY id DESC LIMIT 30"
    )
    return render_template("admin/dashboard.html", stats=stats, recent=recent)


@bp.route("/users")
@admin_required
def users():
    rows = query_all(
        "SELECT id, username, role, status, balance, created_at FROM users"
        " ORDER BY created_at DESC LIMIT 200"
    )
    return render_template("admin/users.html", users=rows)


@bp.route("/users/<user_id>/status", methods=["POST"])
@admin_required
def set_user_status(user_id):
    me = current_user()
    status = request.form.get("status")
    if not valid_uuid(user_id) or status not in USER_STATUS:
        abort(400)
    if user_id == me["id"]:
        flash("자기 자신의 상태는 변경할 수 없습니다.", "warning")
        return redirect(url_for("admin.users"))
    target = query_one("SELECT role FROM users WHERE id = ?", (user_id,))
    if target is None:
        abort(404)
    if target["role"] == "admin":
        flash("다른 관리자 계정은 변경할 수 없습니다.", "warning")
        return redirect(url_for("admin.users"))

    # 정지/휴면 전환 시 session_epoch 를 올려 기존 세션을 즉시 무효화
    execute(
        "UPDATE users SET status = ?, session_epoch = session_epoch + 1, updated_at = ?"
        " WHERE id = ?",
        (status, now_iso(), user_id),
    )
    audit("admin.user.status", target=user_id, detail=f"status={status}")
    flash("사용자 상태를 변경했습니다.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/products")
@admin_required
def products():
    rows = query_all(
        "SELECT p.id, p.title, p.price, p.status, u.username AS seller,"
        " (SELECT COUNT(DISTINCT reporter_id) FROM reports r"
        "   WHERE r.target_type='product' AND r.target_id = p.id) AS report_count"
        " FROM products p JOIN users u ON u.id = p.seller_id"
        " ORDER BY report_count DESC, p.created_at DESC LIMIT 200"
    )
    return render_template("admin/products.html", products=rows)


@bp.route("/products/<product_id>/status", methods=["POST"])
@admin_required
def set_product_status(product_id):
    status = request.form.get("status")
    if not valid_uuid(product_id) or status not in PRODUCT_STATUS:
        abort(400)
    execute("UPDATE products SET status = ?, updated_at = ? WHERE id = ?",
            (status, now_iso(), product_id))
    audit("admin.product.status", target=product_id, detail=f"status={status}")
    flash("상품 상태를 변경했습니다.", "success")
    return redirect(url_for("admin.products"))


@bp.route("/reports")
@admin_required
def reports():
    rows = query_all(
        "SELECT r.id, r.target_type, r.target_id, r.reason, r.handled, r.created_at,"
        " u.username AS reporter FROM reports r JOIN users u ON u.id = r.reporter_id"
        " ORDER BY r.handled ASC, r.created_at DESC LIMIT 200"
    )
    return render_template("admin/reports.html", reports=rows)


@bp.route("/reports/<report_id>/handle", methods=["POST"])
@admin_required
def handle_report(report_id):
    if not valid_uuid(report_id):
        abort(400)
    execute("UPDATE reports SET handled = 1 WHERE id = ?", (report_id,))
    audit("admin.report.handle", target=report_id)
    flash("신고를 처리 완료로 표시했습니다.", "success")
    return redirect(url_for("admin.reports"))
