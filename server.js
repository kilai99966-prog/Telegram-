const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');

const app = express();
const server = http.createServer(app);
const wss = new WebSocket.Server({ server });

const JWT_SECRET = 'super-secret-key-123';
const uid = () => crypto.randomBytes(8).toString('hex');

app.use(express.json({ limit: '100mb' }));

// ========== БАЗА ==========
let db = { users: [], chats: [], messages: [], members: [], reactions: [] };

const getUser = id => db.users.find(u => u.id === id);
const getUserByUsername = username => db.users.find(u => u.username.toLowerCase() === username.toLowerCase());
const getChat = id => db.chats.find(c => c.id === id);
const isMember = (chatId, userId) => !!db.members.find(m => m.chat_id === chatId && m.user_id === userId);
const isAdmin = (chatId, userId) => !!db.members.find(m => m.chat_id === chatId && m.user_id === userId && m.is_admin === 1);

function publicUser(u) { return u ? { id: u.id, username: u.username, name: u.name, avatar: u.avatar, bio: u.bio, created_at: u.created_at } : null; }

function chatInfo(chat, userId) {
  if (!chat) return null;
  const members = db.members.filter(m => m.chat_id === chat.id).map(m => ({ ...publicUser(getUser(m.user_id)), is_admin: m.is_admin }));
  const other = chat.type === 'dm' ? members.find(m => m.id !== userId) : null;
  return { 
    id: chat.id, type: chat.type, name: chat.name || (other ? other.name : 'Чат'), 
    avatar: chat.avatar || (other ? other.avatar : null), description: chat.description, 
    members, isAdmin: members.find(m=>m.id===userId)?.is_admin || false, ownerId: chat.owner_id
  };
}

function fullMsg(m) {
  if (!m) return null;
  let replyTo = null;
  if (m.reply_to) { const rm = db.messages.find(x => x.id === m.reply_to); if (rm && !rm.deleted) replyTo = { id: rm.id, senderId: rm.sender_id, text: rm.text ? rm.text.slice(0, 50) : '[медиа]' }; }
  const msgReactions = db.reactions.filter(r => r.message_id === m.id);
  return { id: m.id, chatId: m.chat_id, senderId: m.sender_id, text: m.text, type: m.type || 'text', fileUrl: m.file_url, replyTo, reactions: msgReactions, edited: m.edited, createdAt: m.created_at };
}

// ========== API ==========
app.post('/api/register', async (req, res) => {
  const { username, password, name } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Заполни поля' });
  if (getUserByUsername(username)) return res.status(400).json({ error: 'Юзернейм занят' });
  const hash = await bcrypt.hash(password, 10);
  const id = uid();
  const user = { id, username: username.toLowerCase(), name: name || username, password: hash, avatar: null, bio: 'Привет, я в мессенджере!', created_at: Date.now() };
  db.users.push(user);
  res.json({ token: jwt.sign({ id }, JWT_SECRET), user: publicUser(user) });
});

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  const user = getUserByUsername(username || '');
  if (!user || !(await bcrypt.compare(password, user.password))) return res.status(400).json({ error: 'Неверный логин или пароль' });
  res.json({ token: jwt.sign({ id: user.id }, JWT_SECRET), user: publicUser(user) });
});

const auth = (req, res, next) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Нет токена' });
  try { req.user = getUser(jwt.verify(token, JWT_SECRET).id); next(); } catch (e) { res.status(401).json({ error: 'Ошибка' }); }
};

app.get('/api/me', auth, (req, res) => res.json({ user: publicUser(req.user) }));

app.post('/api/profile', auth, (req, res) => {
  const { name, bio, username, avatar } = req.body;
  if (username && username !== req.user.username) {
    if (getUserByUsername(username)) return res.status(400).json({ error: 'Юзернейм занят' });
    req.user.username = username.toLowerCase();
  }
  if (name) req.user.name = name;
  if (bio !== undefined) req.user.bio = bio;
  if (avatar !== undefined) req.user.avatar = avatar;
  res.json({ user: publicUser(req.user) });
});

app.get('/api/user/:id', auth, (req, res) => {
  const u = getUser(req.params.id);
  if (!u) return res.status(404).json({ error: 'Не найден' });
  res.json({ user: publicUser(u) });
});

app.get('/api/search', auth, (req, res) => {
  const q = (req.query.q || '').toLowerCase();
  res.json({ users: db.users.filter(u => u.id !== req.user.id && (u.username.toLowerCase().includes(q) || u.name.toLowerCase().includes(q))).slice(0, 20).map(publicUser) });
});

app.post('/api/chats', auth, (req, res) => {
  const { type, name, description } = req.body;
  if (!name) return res.status(400).json({ error: 'Введите название' });
  const id = uid();
  const chat = { id, type, name, description: description || '', owner_id: req.user.id, created_at: Date.now() };
  db.chats.push(chat);
  db.members.push({ chat_id: id, user_id: req.user.id, is_admin: 1 });
  res.json({ chat: chatInfo(chat, req.user.id) });
});

app.get('/api/chats', auth, (req, res) => {
  const chats = db.members.filter(m => m.user_id === req.user.id).map(m => getChat(m.chat_id)).filter(Boolean).map(c => {
    const info = chatInfo(c, req.user.id);
    const last = db.messages.filter(m => m.chat_id === c.id).sort((a,b) => b.created_at - a.created_at)[0];
    info.lastMessage = last ? { text: last.text || '[медиа]', createdAt: last.created_at } : null;
    return info;
  }).sort((a, b) => (b.lastMessage?.createdAt || 0) - (a.lastMessage?.createdAt || 0));
  res.json({ chats });
});

app.post('/api/dm/:userId', auth, (req, res) => {
  const other = getUser(req.params.userId);
  if (!other) return res.status(404).json({ error: 'Не найден' });
  let chat = db.chats.find(c => c.type === 'dm' && db.members.filter(m => m.chat_id === c.id).map(m => m.user_id).sort().join(',') === [req.user.id, other.id].sort().join(','));
  if (!chat) {
    const id = uid(); chat = { id, type: 'dm', created_at: Date.now() };
    db.chats.push(chat);
    db.members.push({ chat_id: id, user_id: req.user.id, is_admin: 1 }, { chat_id: id, user_id: other.id, is_admin: 1 });
  }
  res.json({ chat: chatInfo(chat, req.user.id) });
});

app.get('/api/chats/:id/messages', auth, (req, res) => {
  if (!isMember(req.params.id, req.user.id)) return res.status(403).json({ error: 'Нет' });
  res.json({ messages: db.messages.filter(m => m.chat_id === req.params.id && !m.deleted).sort((a,b) => a.created_at - b.created_at).map(fullMsg) });
});

app.delete('/api/chats/:id', auth, (req, res) => {
  const chat = getChat(req.params.id);
  if (!chat || chat.owner_id !== req.user.id) return res.status(403).json({ error: 'Нет прав' });
  db.chats = db.chats.filter(c => c.id !== chat.id);
  db.members = db.members.filter(m => m.chat_id !== chat.id);
  res.json({ ok: true });
});

app.put('/api/messages/:id', auth, (req, res) => {
  const m = db.messages.find(x => x.id === req.params.id);
  if (!m || m.sender_id !== req.user.id) return res.status(403).json({ error: 'Только автор' });
  m.text = req.body.text; m.edited = true;
  broadcastToChat(m.chat_id, { type: 'message_edited', message: fullMsg(m) });
  res.json({ ok: true });
});

app.delete('/api/messages/:id', auth, (req, res) => {
  const m = db.messages.find(x => x.id === req.params.id);
  if (!m) return res.status(404).json({ error: 'Нет' });
  if (m.sender_id !== req.user.id && !isAdmin(m.chat_id, req.user.id)) return res.status(403).json({ error: 'Нет прав' });
  m.deleted = true;
  broadcastToChat(m.chat_id, { type: 'message_deleted', messageId: m.id, chatId: m.chat_id });
  res.json({ ok: true });
});

app.delete('/api/me', auth, (req, res) => {
  db.users = db.users.filter(u => u.id !== req.user.id);
  res.json({ ok: true });
});

// ========== WEBSOCKET ==========
const sockets = new Map();
function sendToUser(userId, obj) { const set = sockets.get(userId); if (set) set.forEach(ws => ws.readyState === 1 && ws.send(JSON.stringify(obj))); }
function broadcastToChat(chatId, obj) { db.members.filter(m => m.chat_id === chatId).forEach(m => sendToUser(m.user_id, obj)); }

wss.on('connection', (ws, req) => {
  const token = new URL(req.url, 'http://x').searchParams.get('token');
  let userId; try { userId = jwt.verify(token, JWT_SECRET).id; } catch { return ws.close(); }
  if (!sockets.has(userId)) sockets.set(userId, new Set());
  sockets.get(userId).add(ws);
  ws.on('message', raw => {
    let d; try { d = JSON.parse(raw); } catch { return; }
    if (d.type === 'send_message') {
      if (!isMember(d.chatId, userId)) return;
      const chat = getChat(d.chatId);
      if (chat.type === 'channel' && !isAdmin(chat.id, userId)) return ws.send(JSON.stringify({ type: 'error', error: 'В канале пишут только админы!' }));
      const id = uid(); const msg = { id, chat_id: d.chatId, sender_id: userId, text: d.text || '', type: d.msgType || 'text', file_url: d.fileUrl, reply_to: d.replyTo, created_at: Date.now() };
      db.messages.push(msg);
      broadcastToChat(d.chatId, { type: 'new_message', message: fullMsg(msg) });
    }
    if (d.type === 'add_reaction') {
      const m = db.messages.find(x => x.id === d.messageId);
      if (!m || !isMember(m.chat_id, userId)) return;
      const existing = db.reactions.find(r => r.message_id === m.id && r.user_id === userId && r.emoji === d.emoji);
      if (existing) db.reactions = db.reactions.filter(r => r !== existing);
      else { db.reactions = db.reactions.filter(r => !(r.message_id === m.id && r.user_id === userId)); db.reactions.push({ message_id: m.id, user_id: userId, emoji: d.emoji }); }
      broadcastToChat(m.chat_id, { type: 'message_edited', message: fullMsg(m) });
    }
  });
  ws.on('close', () => { const s = sockets.get(userId); if (s) { s.delete(ws); if (!s.size) sockets.delete(userId); } });
});

// ========== HTML ==========
const htmlCode = `
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<title>Messenger ❄️</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Montserrat:wght@400;600;700&display=swap');
  * { margin: 0; padding: 0; box-sizing: border-box; font-family: 'Montserrat', sans-serif; -webkit-tap-highlight-color: transparent; }
  :root { --bg: #0b132b; --panel: rgba(30, 41, 59, 0.7); --border: rgba(255, 255, 255, 0.1); --primary: #38bdf8; --text: #f8fafc; --sub: #94a3b8; }
  body { background: linear-gradient(135deg, #020617 0%, #0b132b 50%, #1e293b 100%); color: var(--text); height: 100vh; overflow: hidden; }
  .hidden { display: none !important; }
  .snowflake { position: fixed; top: -10px; color: #fff; font-size: 1em; opacity: 0.7; animation: fall linear infinite; pointer-events: none; z-index: 0; text-shadow: 0 0 5px #fff; }
  @keyframes fall { 0% { transform: translateY(-10vh) translateX(0) rotate(0deg); } 100% { transform: translateY(110vh) translateX(100px) rotate(360deg); } }
  .auth-screen { position: absolute; inset: 0; display: flex; align-items: center; justify-content: center; z-index: 10; padding: 20px; }
  .auth-box { width: 100%; max-width: 400px; padding: 40px 30px; border-radius: 24px; background: var(--panel); backdrop-filter: blur(16px); border: 1px solid var(--border); box-shadow: 0 20px 50px rgba(0,0,0,0.5); text-align: center; }
  .auth-logo { font-size: 32px; font-weight: 700; margin-bottom: 30px; background: linear-gradient(135deg, #fff, var(--primary)); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
  .auth-tabs { display: flex; gap: 8px; margin-bottom: 24px; background: rgba(0,0,0,0.3); border-radius: 12px; padding: 4px; }
  .auth-tab { flex: 1; padding: 12px; background: transparent; border: none; color: var(--sub); font-weight: 600; cursor: pointer; border-radius: 8px; transition: 0.3s; }
  .auth-tab.active { background: var(--panel); color: var(--primary); box-shadow: 0 2px 10px rgba(0,0,0,0.2); }
  .auth-form { display: flex; flex-direction: column; gap: 14px; }
  input, textarea, select { width: 100%; padding: 14px 16px; background: rgba(0,0,0,0.2); border: 1px solid var(--border); border-radius: 12px; color: var(--text); font-size: 15px; outline: none; transition: 0.3s; }
  input:focus, textarea:focus { border-color: var(--primary); box-shadow: 0 0 10px rgba(56, 189, 248, 0.2); }
  .btn-primary { padding: 14px; background: linear-gradient(135deg, var(--primary) 0%, #2563eb 100%); color: #fff; border: none; border-radius: 12px; font-size: 15px; font-weight: 600; cursor: pointer; transition: 0.3s; box-shadow: 0 4px 15px rgba(56, 189, 248, 0.4); }
  .btn-primary:active { transform: scale(0.98); }
  .error-msg { color: #ef4444; font-size: 13px; min-height: 18px; text-align: center; }
  .app { display: flex; height: 100vh; position: relative; z-index: 10; }
  .sidebar { width: 100%; max-width: 360px; border-right: 1px solid var(--border); display: flex; flex-direction: column; background: var(--panel); backdrop-filter: blur(16px); }
  .sidebar-header { padding: 16px; border-bottom: 1px solid var(--border); display: flex; align-items: center; justify-content: space-between; }
  .my-profile { display: flex; align-items: center; gap: 12px; cursor: pointer; }
  .my-name { font-weight: 600; font-size: 15px; }
  .username-sub { font-size: 12px; color: var(--sub); }
  .avatar { width: 44px; height: 44px; border-radius: 50%; background: linear-gradient(135deg, var(--primary), #2563eb); display: flex; align-items: center; justify-content: center; color: #fff; font-weight: 700; font-size: 16px; flex-shrink: 0; background-size: cover; }
  .avatar.small { width: 40px; height: 40px; font-size: 14px; }
  .icon-btn { width: 40px; height: 40px; border-radius: 12px; border: none; background: rgba(255,255,255,0.05); color: var(--text); font-size: 18px; cursor: pointer; display: flex; align-items: center; justify-content: center; }
  .search-box { padding: 16px; }
  .search-results { max-height: 300px; overflow-y: auto; background: var(--panel); border-bottom: 1px solid var(--border); position: absolute; width: 100%; max-width: 360px; z-index: 20; backdrop-filter: blur(20px); }
  .search-result-item { display: flex; align-items: center; gap: 10px; padding: 12px 16px; cursor: pointer; border-bottom: 1px solid var(--border); }
  .chat-list { flex: 1; overflow-y: auto; padding: 8px; }
  .chat-item { display: flex; align-items: center; gap: 12px; padding: 12px; border-radius: 16px; cursor: pointer; margin-bottom: 4px; }
  .chat-item.active { background: rgba(255,255,255,0.08); }
  .chat-meta { flex: 1; overflow: hidden; }
  .chat-title-row { display: flex; justify-content: space-between; font-size: 15px; font-weight: 600; margin-bottom: 4px; }
  .last-msg { font-size: 13px; color: var(--sub); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .chat-area { flex: 1; display: flex; flex-direction: column; background: rgba(0,0,0,0.1); display: none; }
  .chat-area.active { display: flex; }
  .empty-chat { flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: center; color: var(--sub); }
  .chat-view { flex: 1; display: flex; flex-direction: column; height: 100vh; }
  .chat-header { padding: 16px; border-bottom: 1px solid var(--border); display: flex; align-items: center; gap: 12px; background: var(--panel); }
  .messages { flex: 1; overflow-y: auto; padding: 20px; display: flex; flex-direction: column; gap: 8px; }
  .msg-row { display: flex; gap: 10px; align-items: flex-end; }
  .msg-row.own { flex-direction: row-reverse; }
  .msg-bubble { max-width: 75%; padding: 12px 16px; border-radius: 18px; background: rgba(255,255,255,0.1); font-size: 14px; line-height: 1.5; word-wrap: break-word; cursor: pointer; position: relative; }
  .msg-row.own .msg-bubble { background: linear-gradient(135deg, #2563eb, #1d4ed8); color: #fff; border-bottom-right-radius: 4px; }
  .msg-row:not(.own) .msg-bubble { border-bottom-left-radius: 4px; }
  .msg-sender { font-size: 12px; font-weight: 600; color: var(--primary); margin-bottom: 4px; cursor: pointer; }
  .msg-meta { font-size: 10px; margin-top: 4px; opacity: 0.5; display: flex; justify-content: flex-end; }
  .reply-box { background: rgba(0,0,0,0.2); border-left: 3px solid #fff; padding: 4px 8px; border-radius: 4px; margin-bottom: 6px; font-size: 12px; }
  .reaction-list { display: flex; gap: 4px; flex-wrap: wrap; margin-top: 5px; }
  .reaction { background: rgba(255,255,255,0.1); padding: 2px 6px; border-radius: 10px; font-size: 12px; cursor: pointer; user-select: none; }
  .reaction.mine { background: rgba(56, 189, 248, 0.4); border: 1px solid var(--primary); }
  .msg-img { max-width: 100%; border-radius: 10px; margin-bottom: 5px; }
  .composer { padding: 16px; border-top: 1px solid var(--border); display: flex; gap: 12px; background: var(--panel); align-items: center; }
  .composer input { flex: 1; padding: 14px 20px; border-radius: 24px; }
  .send-btn { width: 48px; height: 48px; border-radius: 50%; border: none; background: var(--primary); color: #fff; font-size: 20px; cursor: pointer; display: flex; align-items: center; justify-content: center; }
  .modal { position: fixed; inset: 0; background: rgba(0,0,0,0.8); display: flex; align-items: center; justify-content: center; z-index: 1000; padding: 20px; }
  .modal-content { background: var(--panel); border: 1px solid var(--border); border-radius: 20px; padding: 24px; width: 100%; max-width: 400px; max-height: 80vh; overflow-y: auto; }
  .menu-item { padding: 14px; border-bottom: 1px solid var(--border); cursor: pointer; font-size: 15px; }
  .menu-item:last-child { border: none; }
  .menu-item.danger { color: #ef4444; }
  @media (max-width: 767px) {
    .app.chat-open .sidebar { display: none; }
    .app.chat-open .chat-area { display: flex; }
    .back-btn { display: flex !important; }
  }
  @media (min-width: 768px) {
    .chat-area { display: flex; }
    .empty-chat { display: flex; }
    .chat-area.active .empty-chat { display: none; }
    .chat-area.active .chat-view { display: flex; }
    .chat-view { display: none; }
    .back-btn { display: none !important; }
  }
</style>
</head>
<body>
<div id="authScreen" class="auth-screen">
  <div class="auth-box">
    <h1 class="auth-logo">Messenger ❄️</h1>
    <div class="auth-tabs"><button id="tabLogin" class="auth-tab active">Вход</button><button id="tabRegister" class="auth-tab">Регистрация</button></div>
    <div id="loginForm" class="auth-form">
      <input id="loginUsername" type="text" placeholder="Юзернейм">
      <input id="loginPassword" type="password" placeholder="Пароль">
      <button id="loginBtn" class="btn-primary">Войти</button>
      <div id="loginError" class="error-msg"></div>
    </div>
    <div id="registerForm" class="auth-form hidden">
      <input id="regUsername" type="text" placeholder="Юзернейм (латиница)">
      <input id="regName" type="text" placeholder="Ваше имя">
      <input id="regPassword" type="password" placeholder="Пароль">
      <button id="registerBtn" class="btn-primary">Создать</button>
      <div id="regError" class="error-msg"></div>
    </div>
  </div>
</div>
<div id="app" class="app hidden">
  <aside class="sidebar">
    <div class="sidebar-header">
      <div class="my-profile" onclick="showMyProfile()">
        <div class="avatar small" id="myAvatar"></div>
        <div><div id="myName" class="my-name"></div><div id="myUsername" class="username-sub"></div></div>
      </div>
      <button class="icon-btn" onclick="showNewChatMenu()">+</button>
    </div>
    <div class="search-box"><input id="searchInput" type="text" placeholder="Поиск по юзернейму..."></div>
    <div id="searchResults" class="search-results hidden"></div>
    <div id="chatList" class="chat-list"></div>
  </aside>
  <main class="chat-area" id="chatArea">
    <div id="emptyChat" class="empty-chat"><h2>Выберите чат</h2></div>
    <div id="chatView" class="chat-view hidden">
      <div class="chat-header">
        <button class="icon-btn back-btn" onclick="closeChat()">←</button>
        <div class="avatar small" id="chatAvatar"></div>
        <div><div id="chatName" class="my-name" onclick="showChatInfo()"></div><div id="chatType" class="username-sub"></div></div>
      </div>
      <div id="messages" class="messages"></div>
      <div class="composer">
        <input type="file" id="fileInput" hidden accept="image/*,audio/*">
        <button class="icon-btn" onclick="document.getElementById('fileInput').click()">📎</button>
        <input id="messageInput" type="text" placeholder="Сообщение...">
        <button id="sendBtn" class="send-btn">➤</button>
      </div>
    </div>
  </main>
</div>
<div id="modalRoot"></div>
<script>
setInterval(() => { const s = document.createElement('div'); s.classList.add('snowflake'); s.innerHTML = '❄'; s.style.left = Math.random() * 100 + 'vw'; s.style.animationDuration = (Math.random() * 3 + 3) + 's'; s.style.fontSize = (Math.random() * 10 + 10) + 'px'; document.body.appendChild(s); setTimeout(() => s.remove(), 6000); }, 300);
const $ = id => document.getElementById(id);
const state = { token: localStorage.getItem('token'), user: null, chats: [], currentChatId: null, currentChat: null, messages: [], ws: null, replyTo: null };
async function api(path, opts = {}) { const headers = { ...(opts.headers || {}) }; if (!(opts.body instanceof FormData)) headers['Content-Type'] = 'application/json'; if (state.token) headers['Authorization'] = 'Bearer ' + state.token; const res = await fetch('/api' + path, { ...opts, headers }); const data = await res.json().catch(() => ({})); if (!res.ok) throw new Error(data.error || 'Ошибка'); return data; }
const esc = s => String(s || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const initials = n => (n || '?').trim().slice(0, 2).toUpperCase();
const fmtTime = ts => new Date(ts).toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' });
const avatarHtml = (u, cls = 'avatar small') => u.avatar ? '<div class="' + cls + '" style="background-image:url(' + u.avatar + ')"></div>' : '<div class="' + cls + '">' + initials(u.name || u.username) + '</div>';

$('tabLogin').onclick = () => { $('tabLogin').classList.add('active'); $('tabRegister').classList.remove('active'); $('loginForm').classList.remove('hidden'); $('registerForm').classList.add('hidden'); };
$('tabRegister').onclick = () => { $('tabRegister').classList.add('active'); $('tabLogin').classList.remove('active'); $('registerForm').classList.remove('hidden'); $('loginForm').classList.add('hidden'); };
$('loginBtn').onclick = async () => { try { const d = await api('/login', { method: 'POST', body: JSON.stringify({ username: $('loginUsername').value, password: $('loginPassword').value }) }); state.token = d.token; localStorage.setItem('token', d.token); state.user = d.user; enterApp(); } catch (e) { $('loginError').textContent = e.message; } };
$('registerBtn').onclick = async () => { try { const d = await api('/register', { method: 'POST', body: JSON.stringify({ username: $('regUsername').value, name: $('regName').value, password: $('regPassword').value }) }); state.token = d.token; localStorage.setItem('token', d.token); state.user = d.user; enterApp(); } catch (e) { $('regError').textContent = e.message; } };
async function enterApp() { $('authScreen').classList.add('hidden'); $('app').classList.remove('hidden'); renderMyProfile(); connectWS(); loadChats(); }
function renderMyProfile() { $('myAvatar').outerHTML = avatarHtml(state.user, 'avatar small'); $('myAvatar').id = 'myAvatar'; $('myName').textContent = state.user.name; $('myUsername').textContent = '@' + state.user.username; }
function connectWS() { state.ws = new WebSocket((location.protocol === 'https:' ? 'wss' : 'ws') + '://' + location.host + '?token=' + state.token); state.ws.onmessage = e => { const d = JSON.parse(e.data); if (d.type === 'new_message') { if (d.message.chatId === state.currentChatId) { state.messages.push(d.message); appendMsg(d.message); scrollBottom(); } loadChats(); } if (d.type === 'message_deleted') { if (d.chatId === state.currentChatId) { state.messages = state.messages.filter(m => m.id !== d.messageId); renderMsgs(); } } if (d.type === 'message_edited') { if (d.message.chatId === state.currentChatId) { state.messages = state.messages.map(m => m.id === d.message.id ? d.message : m); renderMsgs(); } } }; state.ws.onclose = () => setTimeout(connectWS, 2000); }
async function loadChats() { try { const d = await api('/chats'); state.chats = d.chats; renderChats(); } catch {} }
function renderChats() { $('chatList').innerHTML = ''; state.chats.forEach(c => { const el = document.createElement('div'); el.className = 'chat-item' + (c.id === state.currentChatId ? ' active' : ''); el.onclick = () => openChat(c.id); el.innerHTML = avatarHtml(c, 'avatar small') + '<div class="chat-meta"><div class="chat-title-row"><span>' + esc(c.name) + (c.type === 'channel' ? ' 📢' : c.type === 'group' ? ' 👥' : '') + '</span></div><div class="last-msg">' + esc(c.lastMessage?.text || 'Нет сообщений') + '</div></div>'; $('chatList').appendChild(el); }); }
async function openChat(id, silent = false) { try { const d = await api('/chats/' + id); state.currentChatId = id; state.currentChat = d.chat; if (!silent) { $('emptyChat').classList.add('hidden'); $('chatView').classList.remove('hidden'); const m = await api('/chats/' + id + '/messages'); state.messages = m.messages; } $('chatName').textContent = d.chat.name; $('chatType').textContent = d.chat.type === 'channel' ? 'Канал' : d.chat.type === 'group' ? 'Группа' : 'Личный чат'; $('chatAvatar').outerHTML = avatarHtml(d.chat, 'avatar small'); $('chatAvatar').id = 'chatAvatar'; renderMsgs(); $('app').classList.add('chat-open'); $('chatArea').classList.add('active'); } catch (e) { console.error(e); } }
function renderMsgs() { $('messages').innerHTML = ''; state.messages.forEach(appendMsg); scrollBottom(); }
function appendMsg(m) { 
  const own = m.senderId === state.user.id; const row = document.createElement('div'); row.className = 'msg-row' + (own ? ' own' : ''); const bubble = document.createElement('div'); bubble.className = 'msg-bubble'; 
  if (!own) bubble.innerHTML += '<div class="msg-sender" onclick="showUser(\'' + m.senderId + '\')">' + esc(state.currentChat.members.find(x => x.id === m.senderId)?.name || 'User') + '</div>'; 
  if (m.replyTo) bubble.innerHTML += '<div class="reply-box">' + esc(m.replyTo.text) + '</div>';
  if (m.type === 'image') bubble.innerHTML += '<img src="' + m.fileUrl + '" class="msg-img">';
  if (m.type === 'audio') bubble.innerHTML += '<audio controls src="' + m.fileUrl + '" style="max-width:100%"></audio>';
  if (m.text) bubble.innerHTML += '<div>' + esc(m.text) + '</div>';
  bubble.innerHTML += '<div class="msg-meta">' + fmtTime(m.createdAt) + (m.edited ? ' (изм.)' : '') + '</div>'; 
  
  const rx = document.createElement('div'); rx.className = 'reaction-list';
  if (m.reactions && m.reactions.length) {
    const counts = {}; m.reactions.forEach(r => { counts[r.emoji] = (counts[r.emoji] || 0) + 1; });
    for (const [e, count] of Object.entries(counts)) { const isMine = m.reactions.find(r => r.emoji === e && r.user_id === state.user.id); rx.innerHTML += '<div class="reaction ' + (isMine ? 'mine' : '') + '" onclick="sendReaction(\'' + m.id + '\',\'' + e + '\')">' + e + ' ' + count + '</div>'; }
  }
  rx.innerHTML += '<div class="reaction" onclick="showReactionPicker(\'' + m.id + '\')">+</div>';
  bubble.appendChild(rx);
  
  bubble.onclick = (e) => { if(e.target.classList.contains('reaction')) return; if (own) showMsgMenu(m); else { state.replyTo = m; $('messageInput').placeholder = 'Ответ: ' + (m.text || 'медиа'); } };
  row.appendChild(bubble); $('messages').appendChild(row); 
}
function scrollBottom() { $('messages').scrollTop = $('messages').scrollHeight; }
$('sendBtn').onclick = () => { const v = $('messageInput').value.trim(); if (!v && !state.pendingFile) return; state.ws.send(JSON.stringify({ type: 'send_message', chatId: state.currentChatId, text: v, replyTo: state.replyTo?.id })); $('messageInput').value = ''; state.replyTo = null; $('messageInput').placeholder = 'Сообщение...'; };
$('searchInput').oninput = async (e) => { const q = e.target.value.trim(); if (!q) return $('searchResults').classList.add('hidden'); const d = await api('/search?q=' + encodeURIComponent(q)); $('searchResults').innerHTML = d.users.map(u => '<div class="search-result-item" onclick="showUser(\'' + u.id + '\')">' + avatarHtml(u, 'avatar small') + '<div><b>' + esc(u.name) + '</b><br><span style="color:var(--sub);font-size:12px">@' + u.username + '</span></div></div>').join(''); $('searchResults').classList.remove('hidden'); };
async function startDm(id) { const d = await api('/dm/' + id, { method: 'POST' }); closeModal(); $('searchResults').classList.add('hidden'); $('searchInput').value = ''; loadChats(); openChat(d.chat.id); }
function closeChat() { $('app').classList.remove('chat-open'); $('chatArea').classList.remove('active'); state.currentChatId = null; }

// Upload File
$('fileInput').onchange = (e) => {
  const f = e.target.files[0]; if (!f) return;
  const reader = new FileReader();
  reader.onload = () => { state.ws.send(JSON.stringify({ type: 'send_message', chatId: state.currentChatId, text: '', msgType: f.type.startsWith('image') ? 'image' : 'audio', fileUrl: reader.result })); };
  reader.readAsDataURL(f);
  $('fileInput').value = '';
};

function sendReaction(msgId, emoji) { state.ws.send(JSON.stringify({ type: 'add_reaction', messageId: msgId, emoji })); }
function showReactionPicker(msgId) { openModal('<h3>Реакция</h3><div style="display:flex;gap:10px;justify-content:center;flex-wrap:wrap"><button class="btn-primary" onclick="sendReaction(\'' + msgId + '\',\'❤️\');closeModal()">❤️</button><button class="btn-primary" onclick="sendReaction(\'' + msgId + '\',\'🔥\');closeModal()">🔥</button><button class="btn-primary" onclick="sendReaction(\'' + msgId + '\',\'👍\');closeModal()">👍</button><button class="btn-primary" onclick="sendReaction(\'' + msgId + '\',\'😂\');closeModal()">😂</button></div>'); }

function openModal(html) { $('modalRoot').innerHTML = '<div class="modal" onclick="if(event.target===this)closeModal()"><div class="modal-content">' + html + '</div></div>'; }
function closeModal() { $('modalRoot').innerHTML = ''; }

function showMsgMenu(m) {
  openModal('<h3>Действия</h3><div class="menu-list"><button class="menu-item" onclick="editMsg(\'' + m.id + '\',\'' + esc(m.text) + '\')">✏️ Изменить</button><button class="menu-item danger" onclick="deleteMsg(\'' + m.id + '\')">🗑️ Удалить</button><button class="menu-item" onclick="closeModal()">Отмена</button></div>');
}
async function editMsg(id, oldText) { const t = prompt('Изменить сообщение:', oldText); if (t !== null && t !== oldText) { await api('/messages/' + id, { method: 'PUT', body: JSON.stringify({ text: t }) }); } closeModal(); }
async function deleteMsg(id) { await api('/messages/' + id, { method: 'DELETE' }); closeModal(); }

function showMyProfile() {
  openModal('<h3>Мой профиль</h3><div style="text-align:center;margin:15px 0;">' + avatarHtml(state.user, 'avatar') + '</div><div class="menu-list"><button class="menu-item" onclick="editProfile()">✏️ Редактировать профиль</button><button class="menu-item" onclick="showSettings()">⚙️ Настройки</button><button class="menu-item danger" onclick="logout()">🚪 Выйти</button></div>');
}
function editProfile() {
  openModal('<h3>Редактировать</h3><div class="auth-form"><label>Аватар</label><input type="file" id="editAvatar" accept="image/*"><label>Имя</label><input type="text" id="editName" value="' + esc(state.user.name) + '"><label>Юзернейм</label><input type="text" id="editUsername" value="' + esc(state.user.username) + '"><label>О себе</label><textarea id="editBio">' + esc(state.user.bio || '') + '</textarea><button class="btn-primary" onclick="saveProfile()">Сохранить</button><button class="btn-primary" style="background:rgba(255,255,255,0.1)" onclick="closeModal()">Отмена</button></div>');
}
async function saveProfile() {
  let avatarData = state.user.avatar;
  const f = $('editAvatar').files[0];
  if (f) { avatarData = await new Promise(res => { const r = new FileReader(); r.onload = () => res(r.result); r.readAsDataURL(f); }); }
  const name = $('editName').value; const username = $('editUsername').value; const bio = $('editBio').value;
  try { const d = await api('/profile', { method: 'POST', body: JSON.stringify({ name, username, bio, avatar: avatarData }) }); state.user = d.user; renderMyProfile(); closeModal(); } catch (e) { alert(e.message); }
}
function showSettings() {
  openModal('<h3>Настройки</h3><div class="menu-list"><button class="menu-item">🌙 Тёмная тема (вкл)</button><button class="menu-item">🔔 Уведомления (вкл)</button><button class="menu-item">🔊 Звуки (вкл)</button><button class="menu-item">🛡️ Приватность</button><button class="menu-item">🌐 Язык: Русский</button><button class="menu-item">📱 Данные и память</button><button class="menu-item">❓ Помощь</button><button class="menu-item danger" onclick="deleteAcc()">🗑️ Удалить аккаунт</button><button class="menu-item" onclick="closeModal()">Закрыть</button></div>');
}
async function deleteAcc() { if(confirm('Удалить аккаунт?')) { await api('/me', {method:'DELETE'}); localStorage.clear(); location.reload(); } }
function logout() { localStorage.clear(); location.reload(); }
function showUser(id) { api('/user/' + id).then(d => { openModal('<h3>Профиль</h3><div style="text-align:center;margin:15px 0;">' + avatarHtml(d.user, 'avatar') + '<h2>' + esc(d.user.name) + '</h2><div style="color:var(--sub)">@' + d.user.username + '</div></div><p style="text-align:center">' + esc(d.user.bio || '') + '</p><div style="margin-top:20px"><button class="btn-primary" style="width:100%" onclick="startDm(\'' + d.user.id + '\')">Написать</button></div><button class="btn-primary" style="background:rgba(255,255,255,0.1);width:100%;margin-top:10px" onclick="closeModal()">Закрыть</button>'); }); }

function showNewChatMenu() { openModal('<h3>Создать</h3><div class="menu-list"><button class="menu-item" onclick="createChat(\'group\')">👥 Новая группа</button><button class="menu-item" onclick="createChat(\'channel\')">📢 Новый канал</button><button class="menu-item" onclick="closeModal()">Закрыть</button></div>'); }
async function createChat(type) { const name = prompt(type === 'group' ? 'Название группы:' : 'Название канала:'); if (!name) return; await api('/chats', { method: 'POST', body: JSON.stringify({ type, name }) }); closeModal(); loadChats(); }

function showChatInfo() {
  const c = state.currentChat;
  if (!c) return;
  if (c.type === 'dm') { const o = c.members.find(m => m.id !== state.user.id); if (o) return showUser(o.id); }
  openModal('<h3>' + esc(c.name) + '</h3><p>' + esc(c.description || '') + '</p><p style="margin-top:10px;color:var(--sub)">Участников: ' + c.members.length + '</p>' + (c.ownerId === state.user.id ? '<button class="btn-primary danger" style="margin-top:15px" onclick="deleteChat()">Удалить чат</button>' : '') + '<button class="btn-primary" style="background:rgba(255,255,255,0.1);margin-top:10px" onclick="closeModal()">Закрыть</button>');
}
async function deleteChat() { if(confirm('Удалить этот чат для всех?')) { await api('/chats/' + state.currentChatId, { method: 'DELETE' }); closeModal(); closeChat(); loadChats(); } }

if (state.token) { api('/me').then(d => { state.user = d.user; enterApp(); }).catch(() => localStorage.clear()); }
</script>
</body>
</html>
`;

app.get('/', (req, res) => res.send(htmlCode));

server.listen(process.env.PORT || 3000, () => console.log('Server running'));
