require('dotenv').config();
const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { Server } = require('socket.io');
const { createServer } = require('node:http');
const { DatabaseSync } = require('node:sqlite');
const { EventEmitter } = require('node:events');
const { randomUUID } = require('node:crypto');
const path = require('node:path');

const secret = process.env.JWT_SECRET;
if (!secret || secret.length < 32 || secret.startsWith('replace_')) throw new Error('Run npm run setup to create a secure .env file.');
const db = new DatabaseSync(process.env.DB_PATH || path.join(__dirname, 'secureconnect.db'));
db.exec(`PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT NOT NULL, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')));
CREATE TABLE IF NOT EXISTS notes(id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL, content TEXT NOT NULL, createdAt TEXT NOT NULL, updatedAt TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS notes_owner ON notes(owner);
`);
const events = new EventEmitter();
for (const name of ['user:registered','user:login','note:created','note:updated','note:deleted','chat:message']) {
  events.on(name, data => console.log(`[event] ${name} ${JSON.stringify(data)}`));
}
const app = express();
app.disable('x-powered-by');
app.use(express.json({limit:'32kb'}));
app.use((req,res,next) => {
  res.set('X-Content-Type-Options','nosniff');
  res.set('Referrer-Policy','no-referrer');
  res.set('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
  if(req.path.startsWith('/api/')) res.set('Cache-Control','no-store');
  next();
});
const publicUser = u => ({id:u.id, username:u.username, email:u.email, role:u.role});
const validEmail = e => typeof e === 'string' && e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const validPassword = p => typeof p === 'string' && p.length >= 6 && Buffer.byteLength(p,'utf8') <= 72;
const tokenFor = u => jwt.sign({sub:u.id}, secret, {algorithm:'HS256',expiresIn:'1h',issuer:'secureconnect',audience:'secureconnect'});
function verify(token) {
  const claims = jwt.verify(token,secret,{algorithms:['HS256'],issuer:'secureconnect',audience:'secureconnect'});
  const user = db.prepare('SELECT id, username, email, role FROM users WHERE id=?').get(claims.sub);
  if(!user) throw new Error('Unknown user');
  return {user,exp:claims.exp};
}
function auth(req,res,next) {
  const match = /^Bearer (\S+)$/i.exec(req.get('authorization') || '');
  if(!match) return res.status(403).json({message:'No token provided'});
  try { req.user=verify(match[1]).user; next(); }
  catch { res.status(401).json({message:'Invalid or expired token'}); }
}
const requireRole = role => (req,res,next) => req.user.role === role ? next() : res.status(403).json({message:'Access denied: insufficient role'});
// Simple per-IP throttling for this single-process classroom demo.
const attempts=new Map();
function authLimit(req,res,next){
  const now=Date.now(); const ip=req.ip; let entry=attempts.get(ip);
  if(!entry || entry.until<=now) {entry={count:0,until:now+60000};attempts.set(ip,entry);}
  if(++entry.count>30) return res.status(429).json({message:'Too many requests; try again in a minute'});
  next();
}
setInterval(()=>{for(const [k,v] of attempts) if(v.until<=Date.now()) attempts.delete(k);},60000).unref();
app.post('/api/auth/signup',authLimit,async(req,res)=>{
  const {username,email,password}=req.body||{};
  if(typeof username!=='string'||username.trim().length<2||username.trim().length>40||!validEmail(email)||!validPassword(password)) return res.status(400).json({message:'Provide username (2-40 characters), valid email and password (6 characters minimum, 72 bytes maximum)'});
  const normalized=email.trim().toLowerCase();
  const user={id:randomUUID(),username:username.trim(),email:normalized,role:'user'};
  const hash=await bcrypt.hash(password,12);
  try {db.prepare('INSERT INTO users VALUES(?,?,?,?,?)').run(user.id,user.username,user.email,hash,user.role);}
  catch(e){if(e.message.includes('UNIQUE'))return res.status(409).json({message:'Email already registered'});throw e;}
  events.emit('user:registered',{id:user.id});
  res.status(201).json({message:'User registered',...publicUser(user)});
});
app.post('/api/auth/login',authLimit,async(req,res)=>{
  const {email,password}=req.body||{};
  if(!validEmail(email)||!validPassword(password)) return res.status(401).json({message:'Invalid credentials'});
  const user=db.prepare('SELECT * FROM users WHERE email=?').get(email.trim().toLowerCase());
  const ok=await bcrypt.compare(password,user?.password_hash || dummyHash);
  if(!user||!ok) return res.status(401).json({message:'Invalid credentials'});
  events.emit('user:login',{id:user.id});
  res.json({message:'Login successful',token:tokenFor(user),user:publicUser(user)});
});
app.get('/api/profile',auth,(req,res)=>res.json(req.user));
app.get('/api/admin/users',auth,requireRole('admin'),(req,res)=>res.json(db.prepare('SELECT id,username,email,role FROM users ORDER BY username').all()));
const validNote = (title,content) => typeof title==='string' && title.trim().length>0 && title.trim().length<=120 && typeof content==='string' && content.length<=5000;
const findNote=(id,owner)=>db.prepare('SELECT * FROM notes WHERE id=? AND owner=?').get(id,owner);
const noteJson=n=>({_id:n.id,title:n.title,content:n.content,owner:n.owner,createdAt:n.createdAt,updatedAt:n.updatedAt});
app.get('/api/notes',auth,(req,res)=>res.json(db.prepare('SELECT * FROM notes WHERE owner=? ORDER BY createdAt DESC').all(req.user.id).map(noteJson)));
app.post('/api/notes',auth,(req,res)=>{
  const {title,content}=req.body||{};
  if(!validNote(title,content))return res.status(400).json({message:'Title required (max 120); content must be text (max 5000)'});
  const now=new Date().toISOString(), id=randomUUID();
  db.prepare('INSERT INTO notes VALUES(?,?,?,?,?,?)').run(id,req.user.id,title.trim(),content,now,now);
  events.emit('note:created',{id,owner:req.user.id});res.status(201).json(noteJson(findNote(id,req.user.id)));
});
app.get('/api/notes/:id',auth,(req,res)=>{const n=findNote(req.params.id,req.user.id);if(!n)return res.status(404).json({message:'Note not found'});res.json(noteJson(n));});
app.put('/api/notes/:id',auth,(req,res)=>{
  const n=findNote(req.params.id,req.user.id);if(!n)return res.status(404).json({message:'Note not found'});
  const {title,content}=req.body||{};if(!validNote(title,content))return res.status(400).json({message:'Invalid title or content'});
  db.prepare('UPDATE notes SET title=?,content=?,updatedAt=? WHERE id=? AND owner=?').run(title.trim(),content,new Date().toISOString(),n.id,req.user.id);
  events.emit('note:updated',{id:n.id,owner:req.user.id});res.json(noteJson(findNote(n.id,req.user.id)));
});
app.delete('/api/notes/:id',auth,(req,res)=>{
  const result=db.prepare('DELETE FROM notes WHERE id=? AND owner=?').run(req.params.id,req.user.id);
  if(!result.changes)return res.status(404).json({message:'Note not found'});
  events.emit('note:deleted',{id:req.params.id,owner:req.user.id});res.json({message:'Note deleted'});
});
app.use('/api',(req,res)=>res.status(404).json({message:'Route not found'}));
app.use(express.static(path.join(__dirname,'public')));
app.use((err,req,res,next)=>{console.error('[server]',err.message);res.status(err.status===400?400:err.status===413?413:500).json({message:err.status===400?'Invalid JSON':err.status===413?'Request too large':'Server error'});});
const server=createServer(app);
const io=new Server(server,{maxHttpBufferSize:16384});
io.use((socket,next)=>{try{const {user,exp}=verify(socket.handshake.auth.token);socket.data.user=user;socket.data.exp=exp;next();}catch{next(new Error('Authentication required'));}});
io.on('connection',socket=>{
  const user=socket.data.user; let room=null, lastMessage=0;
  const timer=setTimeout(()=>socket.disconnect(true),Math.max(0,socket.data.exp*1000-Date.now()));
  console.log(`User connected: ${socket.id}`);
  socket.on('joinRoom',(name,ack)=>{
    const reply=typeof ack==='function'?ack:()=>{};
    if(typeof name!=='string'||!/^[a-zA-Z0-9_-]{1,30}$/.test(name))return reply({ok:false,message:'Invalid room name'});
    if(room)socket.leave(room);room=name;socket.join(room);console.log(`${socket.id} joined room ${room}`);reply({ok:true,room});
  });
  socket.on('chatMessage',(text,ack)=>{
    const reply=typeof ack==='function'?ack:()=>{};
    if(!room||typeof text!=='string'||!text.trim()||text.length>500)return reply({ok:false,message:'Join a room and enter 1-500 characters'});
    if(Date.now()-lastMessage<300)return reply({ok:false,message:'Please slow down'});lastMessage=Date.now();
    const message={room,username:user.username,text:text.trim(),time:new Date().toISOString()};
    io.to(room).emit('chatMessage',message);events.emit('chat:message',{room,userId:user.id});console.log(`[${room}] ${user.username}: ${JSON.stringify(message.text)}`);reply({ok:true});
  });
  socket.on('disconnect',()=>{clearTimeout(timer);console.log(`User disconnected: ${socket.id}`);});
});
let dummyHash;
async function start(){
  dummyHash=await bcrypt.hash(randomUUID(),12);
  const email=process.env.ADMIN_EMAIL, password=process.env.ADMIN_PASSWORD;
  if(email||password){
    if(!validEmail(email)||!validPassword(password)||password.length<12)throw new Error('Set valid ADMIN_EMAIL and ADMIN_PASSWORD (12+ characters)');
    const normalized=email.toLowerCase();const existing=db.prepare('SELECT role FROM users WHERE email=?').get(normalized);
    if(existing&&existing.role!=='admin')throw new Error('Admin email belongs to an existing normal user; use a different email');
    if(!existing)db.prepare('INSERT INTO users VALUES(?,?,?,?,?)').run(randomUUID(),'Administrator',normalized,await bcrypt.hash(password,12),'admin');
  }
  const port=Number(process.env.PORT??5000);server.listen(port,'127.0.0.1',()=>console.log(`[server] listening on http://localhost:${server.address().port}`));
}
start().catch(e=>{console.error(e.message);process.exit(1);});
