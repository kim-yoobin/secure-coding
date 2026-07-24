"""채팅 화면(전체 채팅 / 1:1 채팅)."""
import hashlib

from flask import Blueprint, abort, render_template, url_for

from db import query_all, query_one
from security import current_user, login_required, valid_uuid

bp = Blueprint("chat", __name__, url_prefix="/chat")

GLOBAL_ROOM = "global"


def dm_room(user_a: str, user_b: str) -> str:
    """두 사용자 ID로부터 결정적으로 방 이름을 생성한다.

    클라이언트가 보낸 room 문자열을 그대로 신뢰하면 남의 대화방에 입장할 수 있으므로,
    방 이름은 항상 서버에서 (로그인 사용자, 상대방) 조합으로 계산한다.
    """
    low, high = sorted([user_a, user_b])
    return "dm:" + hashlib.sha256(f"{low}|{high}".encode()).hexdigest()[:32]


@bp.route("/")
@login_required
def global_chat():
    history = query_all(
        "SELECT m.content, m.created_at, u.username FROM messages m"
        " JOIN users u ON u.id = m.sender_id"
        " WHERE m.room = ? ORDER BY m.created_at DESC LIMIT 50",
        (GLOBAL_ROOM,),
    )
    return render_template("chat/global.html", history=list(reversed(history)))


@bp.route("/dm/<peer_id>")
@login_required
def direct(peer_id):
    if not valid_uuid(peer_id):
        abort(404)
    me = current_user()
    if peer_id == me["id"]:
        abort(400)
    peer = query_one(
        "SELECT id, username, status FROM users WHERE id = ?", (peer_id,)
    )
    if peer is None or peer["status"] != "active":
        abort(404)

    room = dm_room(me["id"], peer["id"])
    history = query_all(
        "SELECT m.content, m.created_at, u.username FROM messages m"
        " JOIN users u ON u.id = m.sender_id"
        " WHERE m.room = ? ORDER BY m.created_at DESC LIMIT 50",
        (room,),
    )
    return render_template("chat/dm.html", peer=peer,
                           history=list(reversed(history)))
