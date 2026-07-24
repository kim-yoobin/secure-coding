"""Socket.IO 이벤트 핸들러.

웹소켓은 HTTP 라우트와 달리 데코레이터 기반 접근 제어가 자동으로 적용되지 않으므로,
모든 이벤트에서 (1) 세션 인증 (2) 방 권한 (3) 입력 검증 (4) 속도 제한을 직접 수행한다.
"""
import uuid

from flask import current_app, request, session
from flask_socketio import emit, join_room, disconnect

from blueprints.chat import GLOBAL_ROOM, dm_room
from db import execute, get_db, now_iso, query_one
from extensions import socketio
from security import clean_text, rate_limit, valid_uuid


def _auth_user():
    """소켓 이벤트마다 세션을 다시 확인한다(연결 이후 정지된 계정도 즉시 차단)."""
    uid = session.get("user_id")
    if not uid:
        return None
    user = query_one(
        "SELECT id, username, status, session_epoch FROM users WHERE id = ?", (uid,)
    )
    if user is None or user["status"] != "active" or user["session_epoch"] != session.get("epoch"):
        return None
    return user


@socketio.on("connect")
def on_connect():
    user = _auth_user()
    if user is None:
        return False          # 인증되지 않은 연결은 거부
    join_room(GLOBAL_ROOM)
    emit("system", {"message": f"{user['username']}님이 접속했습니다."},
         to=GLOBAL_ROOM, include_self=False)


@socketio.on("join_dm")
def on_join_dm(data):
    user = _auth_user()
    if user is None:
        disconnect()
        return
    peer_id = (data or {}).get("peer_id", "")
    if not valid_uuid(peer_id) or peer_id == user["id"]:
        return
    peer = query_one("SELECT id FROM users WHERE id = ? AND status = 'active'", (peer_id,))
    if peer is None:
        return
    # 방 이름은 클라이언트 값이 아니라 서버에서 계산한 값만 사용
    join_room(dm_room(user["id"], peer_id))


@socketio.on("send_message")
def on_send_message(data):
    user = _auth_user()
    if user is None:
        disconnect()
        return

    limit, window = current_app.config["CHAT_RATE_LIMIT"]
    if not rate_limit(f"chat:{user['id']}", limit, window):
        emit("system", {"message": "메시지를 너무 빠르게 보내고 있습니다."})
        return

    data = data or {}
    content = clean_text(data.get("message"), current_app.config["CHAT_MESSAGE_MAX_LENGTH"])
    if not content:
        return

    peer_id = data.get("peer_id")
    if peer_id:
        if not valid_uuid(peer_id) or peer_id == user["id"]:
            return
        if query_one("SELECT 1 FROM users WHERE id = ? AND status = 'active'", (peer_id,)) is None:
            return
        room = dm_room(user["id"], peer_id)
    else:
        room = GLOBAL_ROOM

    ts = now_iso()
    db = get_db()
    db.execute(
        "INSERT INTO messages (id, room, sender_id, content, created_at) VALUES (?,?,?,?,?)",
        (str(uuid.uuid4()), room, user["id"], content, ts),
    )
    # 원문 그대로 전달하고, 화면 출력은 textContent 로 처리해 XSS 를 차단한다.
    emit("message", {"username": user["username"], "message": content, "created_at": ts},
         to=room)


@socketio.on("disconnect")
def on_disconnect(*_args):
    return
