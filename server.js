const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const http = require("http");
const { Server } = require("socket.io");
const path = require("path");

const app = express();
const server = http.createServer(app);
const io = new Server(server);
const db = new Database(process.env.DB_PATH || "chat-ace.sqlite");
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'user',
 disabled INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS messages (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT NOT NULL,
 room TEXT NOT NULL,
 body TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);`);

const adminName = process.env.ADMIN_USERNAME || "admin";
const adminPass = process.env.ADMIN_PASSWORD || "ChangeMe123!";
if (!db.prepare("SELECT id FROM users WHERE username=?").get(adminName)) {
  db.prepare("INSERT INTO users(username,password_hash,role) VALUES(?,?, 'admin')")
    .run(adminName, bcrypt.hashSync(adminPass, 12));
}

app.use(express.urlencoded({ extended: false }));
app.use(express.json({ limit: "20kb" }));
const sessionMiddleware = session({
 secret: process.env.SESSION_SECRET || "change-this-long-random-secret-before-deploying",
 resave: false,
 saveUninitialized: false,
 store: new SQLiteStore({ db: "sessions.sqlite", dir: process.env.DATA_DIR || "." }),
 cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 7*24*60*60*1000 }
});
app.use(sessionMiddleware);
app.use(express.static(path.join(__dirname, "public")));

function currentUser(req) {
 if (!req.session.userId) return null;
 return db.prepare("SELECT id,username,role,disabled FROM users WHERE id=?").get(req.session.userId) || null;
}
function requireLogin(req,res,next) {
 const u=currentUser(req);
 if (!u || u.disabled) return res.status(401).json({error:"سجّل الدخول أولاً"});
 req.user=u; next();
}
function requireAdmin(req,res,next) {
 requireLogin(req,res,()=> req.user.role==="admin" ? next() : res.status(403).json({error:"هذه الخاصية للمدير فقط"}));
}

app.get("/api/me",(req,res)=>res.json({user:currentUser(req)}));
app.post("/api/register", async (req,res)=>{
 const username=String(req.body.username||"").trim();
 const password=String(req.body.password||"");
 if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) return res.status(400).json({error:"اسم المستخدم 3 إلى 20 حرفاً إنجليزياً أو رقماً أو _"});
 if (password.length<8) return res.status(400).json({error:"كلمة المرور يجب أن تكون 8 أحرف على الأقل"});
 try {
  const info=db.prepare("INSERT INTO users(username,password_hash) VALUES(?,?)").run(username,bcrypt.hashSync(password,12));
  req.session.userId=info.lastInsertRowid;
  res.json({ok:true,user:{username,role:"user"}});
 } catch(e) { res.status(409).json({error:"اسم المستخدم مستخدم بالفعل"}); }
});
app.post("/api/login",(req,res)=>{
 const username=String(req.body.username||"").trim();
 const password=String(req.body.password||"");
 const user=db.prepare("SELECT * FROM users WHERE username=?").get(username);
 if (!user || user.disabled || !bcrypt.compareSync(password,user.password_hash)) return res.status(401).json({error:"اسم المستخدم أو كلمة المرور غير صحيحة"});
 req.session.userId=user.id;
 res.json({ok:true,user:{username:user.username,role:user.role}});
});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/messages",requireLogin,(req,res)=>{
 const room=String(req.query.room||"عام").slice(0,30);
 const rows=db.prepare("SELECT id,username,room,body,created_at FROM messages WHERE room=? ORDER BY id DESC LIMIT 80").all(room).reverse();
 res.json({messages:rows});
});
app.get("/api/admin/users",requireAdmin,(req,res)=>{
 res.json({users:db.prepare("SELECT id,username,role,disabled,created_at FROM users ORDER BY id").all()});
});
app.post("/api/admin/users/:id/disable",requireAdmin,(req,res)=>{
 const id=Number(req.params.id);
 if (id===req.user.id) return res.status(400).json({error:"لا يمكنك إيقاف حسابك"});
 db.prepare("UPDATE users SET disabled=1 WHERE id=?").run(id);
 res.json({ok:true});
});
app.post("/api/admin/users/:id/enable",requireAdmin,(req,res)=>{
 db.prepare("UPDATE users SET disabled=0 WHERE id=?").run(Number(req.params.id));
 res.json({ok:true});
});

io.engine.use(sessionMiddleware);
const online = new Map();
io.use((socket,next)=>{
 const sess=socket.request.session;
 if (!sess || !sess.userId) return next(new Error("يجب تسجيل الدخول"));
 const user=db.prepare("SELECT id,username,role,disabled FROM users WHERE id=?").get(sess.userId);
 if (!user || user.disabled) return next(new Error("الحساب غير متاح"));
 socket.user=user; next();
});
io.on("connection",socket=>{
 online.set(socket.id,socket.user.username);
 io.emit("online", [...new Set(online.values())]);
 socket.on("join",room=>{
  const r=room==="الأصدقاء"?"الأصدقاء":"عام";
  socket.join(r);
 });
 socket.on("chat",payload=>{
  const room=payload && payload.room==="الأصدقاء"?"الأصدقاء":"عام";
  const body=String(payload && payload.body || "").trim().slice(0,1000);
  if (!body) return;
  const info=db.prepare("INSERT INTO messages(username,room,body) VALUES(?,?,?)").run(socket.user.username,room,body);
  const msg=db.prepare("SELECT id,username,room,body,created_at FROM messages WHERE id=?").get(info.lastInsertRowid);
  io.to(room).emit("message",msg);
 });
 socket.on("disconnect",()=>{
  online.delete(socket.id);
  io.emit("online",[...new Set(online.values())]);
 });
});
const port=process.env.PORT||3000;
server.listen(port,"0.0.0.0",()=>console.log("Chat Ace listening on "+port));
