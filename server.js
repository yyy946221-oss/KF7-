require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const multer = require("multer");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const DATA = path.join(__dirname, "data");
const UPLOADS = path.join(__dirname, "uploads");
fs.mkdirSync(DATA, {recursive:true});
fs.mkdirSync(UPLOADS, {recursive:true});

app.use(helmet({ crossOriginResourcePolicy: { policy: "same-site" } }));
app.use(express.json({limit:"2mb"}));
app.use(express.urlencoded({extended:false}));
app.use(session({
  store: new SQLiteStore({db:"sessions.sqlite", dir:DATA}),
  secret: process.env.SESSION_SECRET || "CHANGE_THIS_SECRET_BEFORE_DEPLOYMENT",
  resave:false, saveUninitialized:false,
  cookie:{httpOnly:true, sameSite:"lax", secure:process.env.NODE_ENV==="production", maxAge:7*86400000}
}));
app.use(express.static(path.join(__dirname,"public")));
const db = new Database(path.join(DATA,"alkawafh.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS uploads(id INTEGER PRIMARY KEY, user_id INTEGER, original_name TEXT, stored_name TEXT UNIQUE, mime TEXT, size INTEGER, section TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS codes(id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL, kind TEXT NOT NULL, uses INTEGER NOT NULL DEFAULT 1, used INTEGER NOT NULL DEFAULT 0, assigned_to INTEGER, active INTEGER NOT NULL DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS sections(id INTEGER PRIMARY KEY, name TEXT NOT NULL, access_code TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY, user_id INTEGER, section TEXT, title TEXT, body TEXT, link TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS tickets(id INTEGER PRIMARY KEY, user_id INTEGER, title TEXT, body TEXT, status TEXT DEFAULT 'مفتوح', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY, user_id INTEGER, action TEXT, detail TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
`);

const log = (uid, action, detail="") => db.prepare("INSERT INTO logs(user_id,action,detail) VALUES(?,?,?)").run(uid||null,action,String(detail).slice(0,500));
const userView = u => ({id:u.id,username:u.username,role:u.role});
const auth = (req,res,next) => req.session.user ? next() : res.status(401).json({error:"يلزم تسجيل الدخول"});
const admin = (req,res,next) => req.session.user?.role==="admin" ? next() : res.status(403).json({error:"هذه الصفحة للمدير فقط"});
const imageRole = (req,res,next) => ["admin","images"].includes(req.session.user?.role) ? next() : res.status(403).json({error:"تحتاج رتبة الصور"});
const limiter = rateLimit({windowMs:15*60*1000, limit:100, standardHeaders:true, legacyHeaders:false});
app.use("/api",limiter);

const adminName = process.env.ADMIN_USERNAME || "admin";
const adminPass = process.env.ADMIN_PASSWORD;
if (!db.prepare("SELECT id FROM users WHERE username=?").get(adminName)) {
  if (!adminPass || adminPass.includes("غيّر_")) {
    console.warn("Set ADMIN_PASSWORD in .env before first production launch.");
  } else {
    db.prepare("INSERT INTO users(username,password,role) VALUES(?,?,?)").run(adminName,bcrypt.hashSync(adminPass,12),"admin");
  }
}

app.get("/api/me",(req,res)=>res.json({user:req.session.user||null}));
app.post("/api/register", async (req,res)=>{
  const username=String(req.body.username||"").trim();
  const password=String(req.body.password||"");
  if(!/^[\p{L}\p{N}_-]{3,24}$/u.test(username)||password.length<8) return res.status(400).json({error:"اسم المستخدم 3 إلى 24 حرفاً، وكلمة المرور 8 أحرف على الأقل"});
  try {
    const info=db.prepare("INSERT INTO users(username,password) VALUES(?,?)").run(username,await bcrypt.hash(password,12));
    const u=db.prepare("SELECT * FROM users WHERE id=?").get(info.lastInsertRowid);
    req.session.user=userView(u); log(u.id,"إنشاء حساب",username); res.json({user:req.session.user});
  } catch { res.status(409).json({error:"اسم المستخدم مستخدم بالفعل"}); }
});
app.post("/api/login", async (req,res)=>{
  const u=db.prepare("SELECT * FROM users WHERE username=?").get(String(req.body.username||"").trim());
  if(!u || !(await bcrypt.compare(String(req.body.password||""),u.password))) return res.status(401).json({error:"بيانات الدخول غير صحيحة"});
  req.session.regenerate(err=>{if(err)return res.status(500).json({error:"تعذر بدء الجلسة"});req.session.user=userView(u);log(u.id,"تسجيل دخول");res.json({user:req.session.user});});
});
app.post("/api/logout",auth,(req,res)=>{log(req.session.user.id,"تسجيل خروج");req.session.destroy(()=>res.json({ok:true}));});

const maxBytes=Math.max(1,Number(process.env.MAX_UPLOAD_GB||2))*1024*1024*1024;
const storage=multer.diskStorage({
  destination:(req,file,cb)=>cb(null,UPLOADS),
  filename:(req,file,cb)=>cb(null,crypto.randomUUID()+path.extname(file.originalname).slice(0,16))
});
const upload=multer({storage,limits:{fileSize:maxBytes,files:10}});
app.post("/api/upload",auth,(req,res)=>{
  upload.array("files",10)(req,res,err=>{
    if(err)return res.status(400).json({error:err.code==="LIMIT_FILE_SIZE"?"حجم الملف أكبر من الحد المسموح":err.message});
    if(!req.files?.length)return res.status(400).json({error:"اختر ملفاً أولاً"});
    const section=String(req.body.section||"عام").slice(0,80);
    if(section==="الصور"&&!["admin","images"].includes(req.session.user.role)){
      req.files.forEach(f=>fs.unlinkSync(f.path)); return res.status(403).json({error:"تحتاج رتبة الصور"});
    }
    const insert=db.prepare("INSERT INTO uploads(user_id,original_name,stored_name,mime,size,section) VALUES(?,?,?,?,?,?)");
    const items=req.files.map(f=>{const r=insert.run(req.session.user.id,path.basename(f.originalname),f.filename,f.mimetype,f.size,section);return {id:r.lastInsertRowid,name:path.basename(f.originalname),size:f.size};});
    log(req.session.user.id,"رفع ملفات",items.map(x=>x.name).join(", "));
    res.json({files:items});
  });
});
app.get("/api/files",auth,(req,res)=>{
  const rows=db.prepare("SELECT id,original_name,size,section,created_at FROM uploads ORDER BY id DESC LIMIT 200").all();
  res.json(rows);
});
app.get("/api/files/:id",auth,(req,res)=>{
  const f=db.prepare("SELECT * FROM uploads WHERE id=?").get(Number(req.params.id));
  if(!f)return res.status(404).send("الملف غير موجود");
  const p=path.join(UPLOADS,path.basename(f.stored_name));
  if(!fs.existsSync(p))return res.status(404).send("الملف غير موجود على الخادم");
  res.download(p,path.basename(f.original_name));
});

app.post("/api/package/redeem",auth,(req,res)=>{
  const code=String(req.body.code||"").trim();
  const c=db.prepare("SELECT * FROM codes WHERE code=? AND kind='package' AND active=1").get(code);
  if(!c||c.used>=c.uses||(c.assigned_to&&c.assigned_to!==req.session.user.id))return res.status(400).json({error:"الرمز غير صحيح أو مستنفد أو مخصص لمستخدم آخر"});
  db.prepare("UPDATE codes SET used=used+1,assigned_to=COALESCE(assigned_to,?) WHERE id=?").run(req.session.user.id,c.id);
  log(req.session.user.id,"تفعيل رمز بكج",code);res.json({ok:true,message:"تم قبول الرمز"});
});
app.post("/api/sections/:id/unlock",auth,(req,res)=>{
  const s=db.prepare("SELECT * FROM sections WHERE id=?").get(Number(req.params.id));
  if(!s)return res.status(404).json({error:"القسم غير موجود"});
  if(s.access_code && req.body.code!==s.access_code)return res.status(403).json({error:"رمز القسم غير صحيح"});
  res.json({ok:true});
});
app.get("/api/posts",auth,(req,res)=>res.json(db.prepare("SELECT p.id,p.section,p.title,p.body,p.link,p.created_at,u.username FROM posts p LEFT JOIN users u ON u.id=p.user_id ORDER BY p.id DESC LIMIT 100").all()));
app.post("/api/posts",auth,(req,res)=>{
  const {section="الأخبار",title="",body="",link=""}=req.body;
  if(!title.trim()||!body.trim())return res.status(400).json({error:"اكتب العنوان والمحتوى"});
  db.prepare("INSERT INTO posts(user_id,section,title,body,link) VALUES(?,?,?,?,?)").run(req.session.user.id,String(section).slice(0,80),String(title).slice(0,120),String(body).slice(0,5000),String(link).slice(0,1000));
  log(req.session.user.id,"نشر محتوى",title);res.json({ok:true});
});
app.post("/api/tickets",auth,(req,res)=>{
  const title=String(req.body.title||"").slice(0,120),body=String(req.body.body||"").slice(0,3000);
  if(!title||!body)return res.status(400).json({error:"أكمل عنوان التكت ومحتواه"});
  db.prepare("INSERT INTO tickets(user_id,title,body) VALUES(?,?,?)").run(req.session.user.id,title,body);log(req.session.user.id,"فتح تكت",title);res.json({ok:true});
});

app.get("/api/admin/overview",auth,admin,(req,res)=>{
  res.json({
    users:db.prepare("SELECT id,username,role,created_at FROM users ORDER BY id DESC").all(),
    codes:db.prepare("SELECT id,code,kind,uses,used,assigned_to,active,created_at FROM codes ORDER BY id DESC LIMIT 200").all(),
    sections:db.prepare("SELECT * FROM sections ORDER BY id DESC").all(),
    tickets:db.prepare("SELECT t.*,u.username FROM tickets t LEFT JOIN users u ON u.id=t.user_id ORDER BY t.id DESC LIMIT 100").all(),
    logs:db.prepare("SELECT l.*,u.username FROM logs l LEFT JOIN users u ON u.id=l.user_id ORDER BY l.id DESC LIMIT 150").all()
  });
});
app.post("/api/admin/codes",auth,admin,(req,res)=>{
  const kind=req.body.kind==="section"?"section":"package";
  const uses=Math.max(1,Math.min(1000,Number(req.body.uses)||1));
  const code=String(req.body.code||crypto.randomBytes(5).toString("hex").toUpperCase()).trim().slice(0,64);
  try{db.prepare("INSERT INTO codes(code,kind,uses) VALUES(?,?,?)").run(code,kind,uses);log(req.session.user.id,"إنشاء رمز",kind+":"+code);res.json({code});}
  catch{res.status(409).json({error:"هذا الرمز موجود مسبقاً"});}
});
app.post("/api/admin/posts",auth,admin,(req,res)=>{
  const section=String(req.body.section||"الأخبار").slice(0,80),title=String(req.body.title||"").trim().slice(0,120),body=String(req.body.body||"").trim().slice(0,5000),link=String(req.body.link||"").slice(0,1000);
  if(!title||!body)return res.status(400).json({error:"اكتب العنوان والمحتوى"});
  db.prepare("INSERT INTO posts(user_id,section,title,body,link) VALUES(?,?,?,?,?)").run(req.session.user.id,section,title,body,link);
  log(req.session.user.id,"نشر إعلان",title);res.json({ok:true});
});
app.post("/api/admin/sections",auth,admin,(req,res)=>{
  const name=String(req.body.name||"").trim().slice(0,80),access=String(req.body.access_code||"").slice(0,64);
  if(!name)return res.status(400).json({error:"اكتب اسم القسم"});
  const r=db.prepare("INSERT INTO sections(name,access_code) VALUES(?,?)").run(name,access||null);
  log(req.session.user.id,"إنشاء قسم",name);res.json({id:r.lastInsertRowid,name});
});
app.post("/api/admin/users/:id/role",auth,admin,(req,res)=>{
  const role=["user","images","moderator","admin"].includes(req.body.role)?req.body.role:"user";
  db.prepare("UPDATE users SET role=? WHERE id=?").run(role,Number(req.params.id));
  log(req.session.user.id,"تغيير رتبة",req.params.id+" => "+role);res.json({ok:true});
});
app.post("/api/admin/tickets/:id",auth,admin,(req,res)=>{
  const status=["مفتوح","قيد المعالجة","مغلق"].includes(req.body.status)?req.body.status:"مفتوح";
  db.prepare("UPDATE tickets SET status=? WHERE id=?").run(status,Number(req.params.id));log(req.session.user.id,"تحديث تكت",req.params.id+" => "+status);res.json({ok:true});
});
app.get("/api/discord",(req,res)=>res.redirect("https://discord.gg/ZcjwKx6nY3"));

app.listen(PORT,()=>console.log(`AL-KAWAFH running on port ${PORT}`));
