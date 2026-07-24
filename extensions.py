"""확장 객체(순환 import 방지를 위해 분리)."""
from flask_socketio import SocketIO

socketio = SocketIO(
    async_mode="threading",
    cors_allowed_origins=[],   # 동일 출처만 허용
    logger=False,
    engineio_logger=False,
)
