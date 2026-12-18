require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const cookieParser = require("cookie-parser");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const path = require("path");
const { Pool } = require("pg");

if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  throw new Error("JWT_SECRET must be a random value of at least 32 characters.");
}
if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required (Neon PostgreSQL).");

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "disable" ? false : { rejectUnauthorized: false },
  max: Number(process.env.PG_POOL_MAX || 5),
  idleTimeoutMillis: 10000,
  connectionTimeoutMillis: 10000
});
pool.on("error", err => console.error("Unexpected PostgreSQL pool error:", err.message));

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "30kb" }));
app.use(cookieParser());
app.use("/api/auth", rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false }));
app.use("/api", rateLimit({ windowMs: 15 * 60 * 1000, limit: 120, standardHeaders: true, legacyHeaders: false }));

const safeCategories = new Set(["email_setup","social_media_service","digital_product","design_service","web_service","micro_job","other_compliant"]);
const schemaSql = `
CREATE TABLE IF NOT EXISTS users (
 id BIGSERIAL PRIMARY KEY, name VARCHAR(80) NOT NULL,
 email VARCHAR(254) NOT NULL UNIQUE, password_hash TEXT NOT NULL,
 role VARCHAR(10) NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS submissions (
 id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id),
 category VARCHAR(40) NOT NULL, title VARCHAR(120) NOT NULL, description VARCHAR(3000) NOT NULL,
 asking_price BIGINT NOT NULL CHECK(asking_price > 0), offered_price BIGINT,
 status VARCHAR(20) NOT NULL DEFAULT 'pending'
 CHECK(status IN ('pending','needs_info','accepted','rejected','paid')),
 admin_note VARCHAR(1000), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS payout_records (
 id BIGSERIAL PRIMARY KEY, submission_id BIGINT NOT NULL UNIQUE REFERENCES submissions(id),
 method VARCHAR(10) NOT NULL CHECK(method IN ('bkash','nagad','bank')),
 amount BIGINT NOT NULL CHECK(amount > 0), transaction_reference VARCHAR(160) NOT NULL UNIQUE,
 status VARCHAR(12) NOT NULL DEFAULT 'recorded' CHECK(status IN ('recorded','verified','reversed')),
 recorded_by BIGINT NOT NULL REFERENCES users(id), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS audit_logs (
 id BIGSERIAL PRIMARY KEY, actor_id BIGINT REFERENCES users(id), action VARCHAR(80) NOT NULL,
 entity_type VARCHAR(40) NOT NULL, entity_id BIGINT, details JSONB,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS submissions_user_id_idx ON submissions(user_id);
CREATE INDEX IF NOT EXISTS submissions_status_idx ON submissions(status);
CREATE INDEX IF NOT EXISTS audit_logs_created_at_idx ON audit_logs(created_at DESC);
`;
let initPromise;
async function initialize() {
 if (!initPromise) initPromise = (async () => {
   await pool.query(schemaSql);
   if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) {
     if (process.env.ADMIN_PASSWORD.length < 12) throw new Error("ADMIN_PASSWORD must be at least 12 characters.");
     const email = process.env.ADMIN_EMAIL.trim().toLowerCase();
     const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);
     await pool.query(
       `INSERT INTO users(name,email,password_hash,role) VALUES($1,$2,$3,'admin')
        ON CONFLICT(email) DO NOTHING`, ["TaskBazar Admin", email, hash]
     );
   }
 })();
 return initPromise;
}
app.use("/api", async (req,res,next) => {
 try { await initialize(); next(); }
 catch (e) { console.error("Database initialization failed:", e.message); res.status(503).json({error:"Database setup failed. Check DATABASE_URL and database permissions."}); }
});
function tokenFor(user) {
 return jwt.sign({sub:user.id, role:user.role}, process.env.JWT_SECRET, {expiresIn:"8h"});
}
function setSession(res,user) {
 res.cookie("tb_session",tokenFor(user),{
   httpOnly:true, sameSite:"lax", secure:process.env.NODE_ENV==="production",
   path:"/", maxAge:8*60*60*1000
 });
}
async function auth(req,res,next) {
 const token=req.cookies.tb_session || (req.headers.authorization||"").replace(/^Bearer /,"");
 if(!token) return res.status(401).json({error:"লগইন প্রয়োজন।"});
 try {
   const payload=jwt.verify(token,process.env.JWT_SECRET);
   const {rows}=await pool.query("SELECT id,name,email,role FROM users WHERE id=$1",[payload.sub]);
   if(!rows[0]) return res.status(401).json({error:"অ্যাকাউন্ট পাওয়া যায়নি।"});
   req.user=rows[0]; next();
 } catch(e) { if(e.name==="JsonWebTokenError"||e.name==="TokenExpiredError") return res.status(401).json({error:"সেশন বৈধ নয়। আবার লগইন করুন।"}); next(e); }
}
function admin(req,res,next){if(req.user.role!=="admin")return res.status(403).json({error:"Admin অনুমতি প্রয়োজন।"});next();}
async function audit(actor,action,type,id,details={}) {
 await pool.query("INSERT INTO audit_logs(actor_id,action,entity_type,entity_id,details) VALUES($1,$2,$3,$4,$5::jsonb)",
 [actor||null,action,type,id||null,JSON.stringify(details)]);
}
app.get("/api/health",async(req,res)=>{await pool.query("SELECT 1");res.json({ok:true,service:"TaskBazar API",database:"connected"});});
app.post("/api/auth/register",async(req,res)=>{
 const {name,email,password}=req.body||{};
 if(typeof name!=="string"||name.trim().length<2||typeof email!=="string"||
 !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||typeof password!=="string"||password.length<12)
 return res.status(400).json({error:"নাম, সঠিক ইমেইল এবং কমপক্ষে ১২ অক্ষরের পাসওয়ার্ড দিন।"});
 try{
  const hash=await bcrypt.hash(password,12);
  const {rows}=await pool.query("INSERT INTO users(name,email,password_hash) VALUES($1,$2,$3) RETURNING id,name,email,role",
  [name.trim().slice(0,80),email.trim().toLowerCase(),hash]);
  setSession(res,rows[0]);res.status(201).json({user:rows[0]});
 }catch(e){if(e.code==="23505")return res.status(409).json({error:"এই ইমেইল দিয়ে অ্যাকাউন্ট আগে থেকেই আছে।"});throw e;}
});
app.post("/api/auth/login",async(req,res)=>{
 const {email,password}=req.body||{};
 if(typeof email!=="string"||typeof password!=="string")return res.status(400).json({error:"ইমেইল ও পাসওয়ার্ড দিন।"});
 const {rows}=await pool.query("SELECT id,name,email,password_hash,role FROM users WHERE email=$1",[email.trim().toLowerCase()]);
 if(!rows[0]||!(await bcrypt.compare(password,rows[0].password_hash)))return res.status(401).json({error:"ইমেইল বা পাসওয়ার্ড সঠিক নয়।"});
 const {password_hash,...user}=rows[0];setSession(res,user);res.json({user});
});
app.post("/api/auth/logout",(req,res)=>{res.clearCookie("tb_session",{httpOnly:true,sameSite:"lax",secure:process.env.NODE_ENV==="production",path:"/"});res.json({ok:true});});
app.get("/api/me",auth,(req,res)=>res.json({user:req.user}));
app.post("/api/submissions",auth,async(req,res)=>{
 const {category,title,description,askingPrice}=req.body||{};const price=Number(askingPrice);
 if(!safeCategories.has(category))return res.status(400).json({error:"এই ক্যাটাগরি অনুমোদিত নয়।"});
 if(typeof title!=="string"||title.trim().length<4||typeof description!=="string"||description.trim().length<15||
 !Number.isSafeInteger(price)||price<1||price>10000000)return res.status(400).json({error:"শিরোনাম, বিস্তারিত বিবরণ এবং বৈধ মূল্য দিন।"});
 const {rows}=await pool.query("INSERT INTO submissions(user_id,category,title,description,asking_price) VALUES($1,$2,$3,$4,$5) RETURNING id,status",
 [req.user.id,category,title.trim().slice(0,120),description.trim().slice(0,3000),price]);
 await audit(req.user.id,"submission_created","submission",rows[0].id);res.status(201).json(rows[0]);
});
app.get("/api/my/submissions",auth,async(req,res)=>{
 const {rows}=await pool.query("SELECT id,category,title,asking_price,offered_price,status,admin_note,created_at FROM submissions WHERE user_id=$1 ORDER BY id DESC",[req.user.id]);
 res.json({submissions:rows});
});
app.get("/api/admin/summary",auth,admin,async(req,res)=>{
 const [counts,users]=await Promise.all([
  pool.query("SELECT status,COUNT(*)::int AS count FROM submissions GROUP BY status"),
  pool.query("SELECT COUNT(*)::int AS count FROM users WHERE role='user'")
 ]);
 res.json({counts:counts.rows,users:users.rows[0].count});
});
app.get("/api/admin/submissions",auth,admin,async(req,res)=>{
 const status=typeof req.query.status==="string"?req.query.status:null;
 const q=status
 ? await pool.query("SELECT s.*,u.name AS seller_name,u.email AS seller_email FROM submissions s JOIN users u ON u.id=s.user_id WHERE s.status=$1 ORDER BY s.id DESC",[status])
 : await pool.query("SELECT s.*,u.name AS seller_name,u.email AS seller_email FROM submissions s JOIN users u ON u.id=s.user_id ORDER BY s.id DESC");
 res.json({submissions:q.rows});
});
app.patch("/api/admin/submissions/:id",auth,admin,async(req,res)=>{
 const id=Number(req.params.id);const {status,offeredPrice,adminNote}=req.body||{};
 if(!Number.isSafeInteger(id)||id<1||!["needs_info","accepted","rejected"].includes(status))return res.status(400).json({error:"অবৈধ submission বা status।"});
 const {rows}=await pool.query("SELECT id FROM submissions WHERE id=$1",[id]);
 if(!rows[0])return res.status(404).json({error:"Submission পাওয়া যায়নি।"});
 const price=offeredPrice==null?null:Number(offeredPrice);
 if(status==="accepted"&&(!Number.isSafeInteger(price)||price<1))return res.status(400).json({error:"Accepted হলে বৈধ offer price দিন।"});
 if(adminNote!=null&&typeof adminNote!=="string")return res.status(400).json({error:"Admin note সঠিক নয়।"});
 await pool.query("UPDATE submissions SET status=$1,offered_price=$2,admin_note=$3,updated_at=NOW() WHERE id=$4",
 [status,price,String(adminNote||"").slice(0,1000),id]);
 await audit(req.user.id,"submission_reviewed","submission",id,{status,offeredPrice:price});res.json({ok:true});
});
app.post("/api/admin/payout-records",auth,admin,async(req,res)=>{
 const {submissionId,method,amount,transactionReference}=req.body||{};const id=Number(submissionId),value=Number(amount);
 if(!Number.isSafeInteger(id)||id<1||!["bkash","nagad","bank"].includes(method)||!Number.isSafeInteger(value)||value<1||
 typeof transactionReference!=="string"||transactionReference.trim().length<6)
 return res.status(400).json({error:"পেমেন্টের তথ্য সঠিকভাবে দিন।"});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const s=await client.query("SELECT * FROM submissions WHERE id=$1 AND status='accepted' FOR UPDATE",[id]);
  if(!s.rows[0]||Number(s.rows[0].offered_price)!==value){await client.query("ROLLBACK");return res.status(400).json({error:"Accepted submission এবং offer amount মিলছে না।"});}
  const p=await client.query("INSERT INTO payout_records(submission_id,method,amount,transaction_reference,recorded_by) VALUES($1,$2,$3,$4,$5) RETURNING id",
   [id,method,value,transactionReference.trim(),req.user.id]);
  await client.query("UPDATE submissions SET status='paid',updated_at=NOW() WHERE id=$1",[id]);
  await client.query("INSERT INTO audit_logs(actor_id,action,entity_type,entity_id,details) VALUES($1,'payout_recorded','payout',$2,$3::jsonb)",
   [req.user.id,p.rows[0].id,JSON.stringify({submissionId:id,method,amount:value})]);
  await client.query("COMMIT");res.status(201).json({ok:true,payoutId:p.rows[0].id,status:"recorded"});
 }catch(e){await client.query("ROLLBACK");if(e.code==="23505")return res.status(409).json({error:"এই transaction reference বা submission-এর payout আগে রেকর্ড হয়েছে।"});throw e;}
 finally{client.release();}
});
app.get("/api/admin/audit",auth,admin,async(req,res)=>{
 const {rows}=await pool.query("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200");res.json({logs:rows});
});
app.use((err,req,res,next)=>{console.error("API error:",err.message);if(res.headersSent)return next(err);res.status(500).json({error:"সার্ভারে সমস্যা হয়েছে। পরে আবার চেষ্টা করুন।"});});
module.exports=app;
if(require.main===module){
 app.use(express.static(path.join(__dirname,"..","public")));
 app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"..","public","index.html")));
 const port=Number(process.env.PORT||3000);
 app.listen(port,()=>console.log(`TaskBazar running on http://localhost:${port}`));
}
