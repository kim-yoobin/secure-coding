"""상품 등록 / 조회 / 수정 / 삭제."""
import os
import uuid

from flask import (
    Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
)

from db import audit, execute, now_iso, query_all, query_one
from security import (
    clean_text, current_user, login_required, parse_int, rate_limited,
    save_image, valid_uuid,
)

bp = Blueprint("products", __name__, url_prefix="/products")

MAX_PRICE = 100_000_000


def _get_product_or_404(product_id):
    if not valid_uuid(product_id):
        abort(404)
    row = query_one(
        "SELECT p.*, u.username AS seller_name, u.status AS seller_status"
        " FROM products p JOIN users u ON u.id = p.seller_id WHERE p.id = ?",
        (product_id,),
    )
    if row is None:
        abort(404)
    return row


@bp.route("/new", methods=["GET", "POST"])
@login_required
@rate_limited(20, 3600, scope="product-new")
def new():
    if request.method == "POST":
        me = current_user()
        title = clean_text(request.form.get("title"), 80)
        description = clean_text(request.form.get("description"), 2000, allow_newline=True)
        price = parse_int(request.form.get("price"), 0, MAX_PRICE)

        errors = []
        if len(title) < 2:
            errors.append("상품명은 2자 이상 입력해 주세요.")
        if len(description) < 5:
            errors.append("상품 설명은 5자 이상 입력해 주세요.")
        if price is None:
            errors.append(f"가격은 0 ~ {MAX_PRICE:,} 사이의 숫자여야 합니다.")

        image_name = None
        if not errors:
            image_name, img_err = save_image(request.files.get("image"))
            if img_err:
                errors.append(img_err)

        if errors:
            for e in errors:
                flash(e, "danger")
            return render_template("products/new.html", form=request.form), 400

        pid = str(uuid.uuid4())
        ts = now_iso()
        execute(
            "INSERT INTO products (id, title, description, price, seller_id, image_name,"
            " status, created_at, updated_at) VALUES (?,?,?,?,?,?,'active',?,?)",
            (pid, title, description, price, me["id"], image_name, ts, ts),
        )
        audit("product.create", target=pid)
        flash("상품을 등록했습니다.", "success")
        return redirect(url_for("products.detail", product_id=pid))

    return render_template("products/new.html", form={})


@bp.route("/<product_id>")
def detail(product_id):
    product = _get_product_or_404(product_id)
    me = current_user()
    is_owner = bool(me and me["id"] == product["seller_id"])
    is_admin = bool(me and me["role"] == "admin")

    # 차단된 상품/휴면 판매자의 상품은 본인과 관리자에게만 노출
    if (product["status"] == "blocked" or product["seller_status"] != "active") \
            and not (is_owner or is_admin):
        abort(404)

    return render_template("products/detail.html", product=product,
                           is_owner=is_owner, is_admin=is_admin)


@bp.route("/<product_id>/edit", methods=["GET", "POST"])
@login_required
def edit(product_id):
    product = _get_product_or_404(product_id)
    me = current_user()
    # 접근 제어: URL 의 ID 만 바꿔 남의 상품을 수정하는 IDOR 차단
    if product["seller_id"] != me["id"] and me["role"] != "admin":
        audit("product.edit.denied", target=product_id)
        abort(403)

    if request.method == "POST":
        title = clean_text(request.form.get("title"), 80)
        description = clean_text(request.form.get("description"), 2000, allow_newline=True)
        price = parse_int(request.form.get("price"), 0, MAX_PRICE)
        status = request.form.get("status")
        if status not in ("active", "sold"):        # 값 화이트리스트
            status = product["status"] if product["status"] in ("active", "sold") else "active"

        errors = []
        if len(title) < 2:
            errors.append("상품명은 2자 이상 입력해 주세요.")
        if price is None:
            errors.append("가격이 올바르지 않습니다.")
        if errors:
            for e in errors:
                flash(e, "danger")
            return render_template("products/edit.html", product=product), 400

        image_name = product["image_name"]
        new_image, img_err = save_image(request.files.get("image"))
        if img_err:
            flash(img_err, "danger")
            return render_template("products/edit.html", product=product), 400
        if new_image:
            image_name = new_image
            _remove_image(product["image_name"])

        execute(
            "UPDATE products SET title=?, description=?, price=?, image_name=?, status=?,"
            " updated_at=? WHERE id = ?",
            (title, description, price, image_name, status, now_iso(), product_id),
        )
        audit("product.update", target=product_id)
        flash("상품 정보를 수정했습니다.", "success")
        return redirect(url_for("products.detail", product_id=product_id))

    return render_template("products/edit.html", product=product)


@bp.route("/<product_id>/delete", methods=["POST"])
@login_required
def delete(product_id):
    product = _get_product_or_404(product_id)
    me = current_user()
    if product["seller_id"] != me["id"] and me["role"] != "admin":
        audit("product.delete.denied", target=product_id)
        abort(403)

    execute("DELETE FROM products WHERE id = ?", (product_id,))
    _remove_image(product["image_name"])
    audit("product.delete", target=product_id)
    flash("상품을 삭제했습니다.", "success")
    return redirect(url_for("users.mypage"))


def _remove_image(image_name):
    """저장된 파일명은 서버가 생성한 UUID 이지만, 삭제 시에도 경로를 한 번 더 검증한다."""
    if not image_name:
        return
    base = os.path.abspath(current_app.config["UPLOAD_DIR"])
    path = os.path.abspath(os.path.join(base, os.path.basename(image_name)))
    if path.startswith(base + os.sep) and os.path.isfile(path):
        try:
            os.remove(path)
        except OSError:
            current_app.logger.warning("이미지 삭제 실패: %s", image_name)
