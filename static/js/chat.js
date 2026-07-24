/* 채팅 클라이언트.
 *
 * 보안 포인트: 서버에서 받은 메시지를 innerHTML 로 삽입하면 DOM 기반 XSS 가 발생한다.
 * 아래에서는 createElement + textContent 만 사용하므로, 메시지에 <script> 가 들어 있어도
 * 문자열로만 표시된다.
 */
(function () {
  "use strict";

  var root = document.getElementById("chat");
  if (!root) { return; }

  var peerId = root.dataset.peerId || "";
  var list = document.getElementById("messages");
  var form = document.getElementById("chat-form");
  var input = document.getElementById("chat-input");
  var MAX_LEN = 500;

  var socket = io({ transports: ["websocket", "polling"], withCredentials: true });

  function append(username, message, type) {
    var li = document.createElement("li");
    if (type) { li.className = type; }
    if (username) {
      var who = document.createElement("span");
      who.className = "who";
      who.textContent = username;          // 이스케이프 없이 텍스트로만 삽입
      li.appendChild(who);
    }
    var body = document.createElement("span");
    body.className = "msg";
    body.textContent = message;            // innerHTML 사용 금지
    li.appendChild(body);
    list.appendChild(li);
    list.scrollTop = list.scrollHeight;
  }

  socket.on("connect", function () {
    if (peerId) { socket.emit("join_dm", { peer_id: peerId }); }
  });

  socket.on("message", function (data) {
    if (!data || typeof data.message !== "string") { return; }
    append(String(data.username || "?"), data.message);
  });

  socket.on("system", function (data) {
    if (!data || typeof data.message !== "string") { return; }
    append("", data.message, "system");
  });

  socket.on("connect_error", function () {
    append("", "연결이 끊어졌습니다. 다시 로그인해 주세요.", "system");
  });

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    var text = input.value.trim();
    if (!text) { return; }
    if (text.length > MAX_LEN) { text = text.slice(0, MAX_LEN); }  // 서버에서도 재검증됨
    socket.emit("send_message", { message: text, peer_id: peerId || null });
    input.value = "";
  });

  list.scrollTop = list.scrollHeight;
})();
