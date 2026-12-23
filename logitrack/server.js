// LogiTrack backend: Express + SQLite. Master DB (admin, firms) + one SQLite database file per firm.
const express=require("express"),Database=require("better-sqlite3"),bcrypt=require("bcryptjs"),jwt=require("jsonwebtoken"),helmet=require("helmet"),rate=require("express-rate-limit"),cors=require("cors"),fs=require("fs"),path=require("path"),crypto=require("crypto");
const DATA=process.env.DATA_DIR||path.join(__dirname,"data");fs.mkdirSync(DATA,{recursive:true});
const PORT=process.env.PORT||3000;
// ---- secrets ----
const secFile=path.join(DATA,".jwt_secret");
const SECRET=process.env.JWT_SECRET||(fs.existsSync(secFile)?fs.readFileSync(secFile,"utf8"):(()=>{const s=crypto.randomBytes(48).toString("hex");fs.writeFileSync(secFile,s,{mode:0o600});return s})());
// ---- master db ----
const M=new Database(path.join(DATA,"master.db"));M.pragma("journal_mode=WAL");
M.exec(`CREATE TABLE IF NOT EXISTS admin(id INTEGER PRIMARY KEY,username TEXT UNIQUE,hash TEXT);
CREATE TABLE IF NOT EXISTS firms(_id INTEGER PRIMARY KEY AUTOINCREMENT,firmId TEXT UNIQUE,firmname TEXT,hash TEXT,subscription_period TEXT,PaymentStatus TEXT,PaymentDate TEXT)`);
if(!M.prepare("SELECT 1 FROM admin").get()){const u=process.env.ADMIN_USER||"admin",p=process.env.ADMIN_PASSWORD||crypto.randomBytes(9).toString("base64url");
 M.prepare("INSERT INTO admin(username,hash) VALUES(?,?)").run(u,bcrypt.hashSync(p,12));
 console.log(`\n*** First start: admin login created. Username: ${u}  Password: ${p}  (change it after login) ***\n`)}
// ---- entity definitions (per-firm tables) ----
const ENT={
customers:{cols:["CustomerID","Name","Phone","Email","Address"],uniq:["CustomerID"],req:["Name","Phone"],auto:["CustomerID","C",3]},
bookings:{cols:["bookingId","CustomerID","Name","Phone","Address","PickLat","PickLng","DropLat","DropLng","BookingDate","ConsignorFirm","ConsignorGSTN","ConsigneeFirm","ConsigneeGSTN","InvoiceNo"],uniq:[],req:["CustomerID","BookingDate"],auto:["bookingId","BK-",4]},
requests:{cols:["requestId","CustomerID","Name","Phone","Address","PickLat","PickLng","DropLat","DropLng","BookingDate","ConsignorFirm","ConsignorGSTN","ConsigneeFirm","ConsigneeGSTN","Goods","Amount","PaymentStatus","PaymentRef","Status","BookingRef","InvoiceRef","Remark"],uniq:[],req:[],auto:["requestId","REQ-",4]},
gstnumbers:{cols:["FirmName","GSTNumber"],uniq:[],req:["FirmName","GSTNumber"]},
gstonproduct:{cols:["Percent"],uniq:["Percent"],req:["Percent"]},
firmprofile:{cols:["FirmTitle","Tagline","Address","Phone","Email","GSTIN","PAN","BankName","AccountNo","IFSC","Terms","Signatory","Logo"],uniq:[],req:[]},
vehicles:{cols:["vehicleId","VehicleNo","EngineNo","ChassisNo","VehicleType","Date","Owner","OwnerPhone","OwnerAddress","OwnerPan","AdminName"],uniq:["VehicleNo"],req:["VehicleNo"],auto:["vehicleId","V",3]},
vtypes:{cols:["VehicleName","Specification"],uniq:["VehicleName"],req:["VehicleName"]},
gst:{cols:["GSTType"],uniq:["GSTType"],req:["GSTType"]},
drivers:{cols:["driverID","DriverName","DriverPhone","DriverAddress","DLNo","AdharNo","PanNo","DriverPhoto"],uniq:[],req:["DriverName"],auto:["driverID","D",3]},
blacklist:{cols:["Kind","Name","Phone","VehicleNo","Reason"],uniq:[],req:["Kind","Name"]},
invoices:{cols:["invoiceID","Date","GRNo","VehicleNo","EngineNo","ChassisNo","CustomerID","ConsignorFirm","ConsignorGSTN","ConsigneeFirm","ConsigneeGSTN","Freight","GstPercent","GstAmount","TotalAmount","Advance","Balance","Weight","Goods","VehicleType","Delivery","GSTCategory","DriverName","DriverAddress","DriverPhone","DriverPan","DriverPhoto","Owner","OwnerPhone","OwnerAddress"],uniq:["invoiceID"],req:["Date","VehicleNo","CustomerID"],auto:["invoiceID","INV-",4]}};
const dbs=new Map();
function firmDb(firmId){if(!/^[A-Za-z0-9_-]+$/.test(firmId))throw Error("bad firm id");let d=dbs.get(firmId);if(d)return d;
 d=new Database(path.join(DATA,`firm_${firmId}.db`));d.pragma("journal_mode=WAL");
 for(const[n,e]of Object.entries(ENT)){d.exec(`CREATE TABLE IF NOT EXISTS ${n}(_id INTEGER PRIMARY KEY AUTOINCREMENT,${e.cols.map(c=>c+" TEXT").join(",")})`);
  const have=d.prepare(`PRAGMA table_info(${n})`).all().map(c=>c.name);
  [...e.cols,...(n==="customers"?["hash"]:[])].forEach(c=>{if(!have.includes(c))d.exec(`ALTER TABLE ${n} ADD COLUMN ${c} TEXT`)});
  e.uniq.forEach(c=>{try{d.exec(`CREATE UNIQUE INDEX IF NOT EXISTS u_${n}_${c} ON ${n}(${c})`)}catch{}})}
 d.exec("DROP INDEX IF EXISTS u_customers_combo");
 try{d.exec("CREATE UNIQUE INDEX IF NOT EXISTS u_customers_phone ON customers(Phone) WHERE Phone<>''")}catch{}
 d.exec("DROP INDEX IF EXISTS u_bookings_combo");
 try{d.exec("CREATE UNIQUE INDEX IF NOT EXISTS u_gst_pair ON gstnumbers(FirmName COLLATE NOCASE,GSTNumber COLLATE NOCASE)")}catch{}
 if(d.pragma("user_version",{simple:true})<2){try{migrate2(d);d.pragma("user_version = 2")}catch(e){console.error("migration failed:",e.message)}}
 if(d.pragma("user_version",{simple:true})<3){try{["Consignor","Consignee","Transport"].forEach(n=>{if(!d.prepare("SELECT 1 FROM gst WHERE LOWER(GSTType)=LOWER(?)").get(n))d.prepare("INSERT INTO gst(GSTType) VALUES(?)").run(n)});d.pragma("user_version = 3")}catch(e){console.error("migration 3 failed:",e.message)}}
 dbs.set(firmId,d);return d}
const nextAuto=(d,n)=>{const[k,p,w]=ENT[n].auto;const m=d.prepare(`SELECT MAX(CAST(REPLACE(${k},'${p}','') AS INTEGER)) m FROM ${n}`).get().m||0;return p+String(m+1).padStart(w,"0")};
const clean=(e,b)=>{const r={};e.cols.forEach(c=>{let v=b[c]==null?"":String(b[c]).trim();if(c==="DriverPhoto"||c==="Logo")v=v.length<=150000&&/^data:image\/jpeg;base64,[A-Za-z0-9+\/=]+$/.test(v)?v:"";else v=v.slice(0,500);r[c]=v});return r};
const MONTHS={"1 Month":1,"3 Months":3,"6 Months":6,"1 Year":12};
const expired=f=>{if(!f.PaymentDate)return true;const d=new Date(f.PaymentDate);d.setMonth(d.getMonth()+(MONTHS[f.subscription_period]||0));return d<new Date()};
// ---- app ----
const app=express();app.set("trust proxy",1);
app.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'self'"],scriptSrc:["'self'","'unsafe-inline'"],styleSrc:["'self'","'unsafe-inline'"],connectSrc:["'self'"],imgSrc:["'self'","data:"]}}}));
const origins=(process.env.CORS_ORIGINS||"https://localhost,capacitor://localhost,http://localhost").split(",");
app.use(cors({origin:(o,cb)=>cb(null,!o||origins.includes(o)),allowedHeaders:["Content-Type","Authorization"]}));
app.use(express.json({limit:"300kb"}));
const loginLimit=rate({windowMs:15*60*1000,limit:10,standardHeaders:true,legacyHeaders:false,message:{error:"Too many attempts. Try again in 15 minutes."}});
const sign=p=>jwt.sign(p,SECRET,{expiresIn:"8h",algorithm:"HS256"});
const auth=role=>(req,res,next)=>{try{const t=(req.headers.authorization||"").replace(/^Bearer /,"");const p=jwt.verify(t,SECRET,{algorithms:["HS256"]});if(p.role!==role)throw 0;
 if(role==="firm"||role==="user"){const f=M.prepare("SELECT * FROM firms WHERE firmId=?").get(p.firmId);if(!f||f.PaymentStatus!=="Paid"||expired(f))return res.status(403).json({error:"Subscription inactive or expired."});req.firmId=f.firmId;
  if(role==="user"){const c=firmDb(f.firmId).prepare("SELECT * FROM customers WHERE _id=?").get(p.cid);if(!c)throw 0;req.cust=c}}
 req.user=p;next()}catch{res.status(401).json({error:"Please log in again."})}};
const DUMMY=bcrypt.hashSync("x",12);
app.post("/api/auth/admin",loginLimit,(req,res)=>{const{username="",password=""}=req.body||{};const a=M.prepare("SELECT * FROM admin WHERE username=?").get(String(username));
 const ok=bcrypt.compareSync(String(password),a?a.hash:DUMMY)&&a;if(!ok)return res.status(401).json({error:"Wrong username or password."});res.json({token:sign({role:"admin"})})});
app.post("/api/auth/firm",loginLimit,(req,res)=>{const{firmId="",firmname="",password=""}=req.body||{};const f=M.prepare("SELECT * FROM firms WHERE firmId=? COLLATE NOCASE").get(String(firmId));
 const ok=bcrypt.compareSync(String(password),f?f.hash:DUMMY)&&f&&f.firmname.toLowerCase()===String(firmname).toLowerCase();if(!ok)return res.status(401).json({error:"Invalid Firm ID, name or password."});
 if(f.PaymentStatus!=="Paid"||expired(f))return res.status(403).json({error:"Subscription payment pending or expired. Contact admin."});
 firmDb(f.firmId);res.json({token:sign({role:"firm",firmId:f.firmId}),firm:{firmId:f.firmId,firmname:f.firmname}})});
// ---- admin: firms ----
const pubFirm=f=>({_id:f._id,firmId:f.firmId,firmname:f.firmname,subscription_period:f.subscription_period,PaymentStatus:f.PaymentStatus,PaymentDate:f.PaymentDate});
const fChk=b=>{const r={firmname:String(b.firmname||"").trim(),subscription_period:String(b.subscription_period||""),PaymentStatus:String(b.PaymentStatus||""),PaymentDate:String(b.PaymentDate||"")};
 if(!r.firmname)return"Firm name is required.";if(!MONTHS[r.subscription_period])return"Choose a subscription period.";if(!["Paid","Pending"].includes(r.PaymentStatus))return"Choose payment status.";return r};
app.get("/api/admin/firms",auth("admin"),(q,res)=>res.json(M.prepare("SELECT * FROM firms").all().map(pubFirm)));
app.post("/api/admin/firms",auth("admin"),(req,res)=>{const r=fChk(req.body||{});if(typeof r==="string")return res.status(400).json({error:r});const pw=String(req.body.password||"");if(pw.length<6)return res.status(400).json({error:"Password must be at least 6 characters."});
 const m=M.prepare("SELECT MAX(CAST(SUBSTR(firmId,2) AS INTEGER)) m FROM firms").get().m||1000;const firmId="F"+(m+1);
 const i=M.prepare("INSERT INTO firms(firmId,firmname,hash,subscription_period,PaymentStatus,PaymentDate) VALUES(?,?,?,?,?,?)").run(firmId,r.firmname,bcrypt.hashSync(pw,12),r.subscription_period,r.PaymentStatus,r.PaymentDate);
 firmDb(firmId);res.json(pubFirm(M.prepare("SELECT * FROM firms WHERE _id=?").get(i.lastInsertRowid)))});
app.put("/api/admin/firms/:id",auth("admin"),(req,res)=>{const r=fChk(req.body||{});if(typeof r==="string")return res.status(400).json({error:r});const pw=String(req.body.password||"");if(pw&&pw.length<6)return res.status(400).json({error:"Password must be at least 6 characters."});
 M.prepare("UPDATE firms SET firmname=?,subscription_period=?,PaymentStatus=?,PaymentDate=?"+(pw?",hash=?":"")+" WHERE _id=?").run(...[r.firmname,r.subscription_period,r.PaymentStatus,r.PaymentDate,...(pw?[bcrypt.hashSync(pw,12)]:[]),req.params.id]);
 res.json(pubFirm(M.prepare("SELECT * FROM firms WHERE _id=?").get(req.params.id)))});
app.delete("/api/admin/firms/:id",auth("admin"),(req,res)=>{M.prepare("DELETE FROM firms WHERE _id=?").run(req.params.id);res.json({ok:1})}); // firm's data file is kept for safety
app.post("/api/admin/password",auth("admin"),(req,res)=>{const p=String(req.body?.password||"");if(p.length<8)return res.status(400).json({error:"Use at least 8 characters."});M.prepare("UPDATE admin SET hash=?").run(bcrypt.hashSync(p,12));res.json({ok:1})});
// ---- firm data ----
app.get("/api/data",auth("firm"),(req,res)=>{const d=firmDb(req.firmId),o={};Object.keys(ENT).forEach(n=>o[n]=d.prepare(`SELECT _id,${ENT[n].cols.join(",")} FROM ${n} ORDER BY _id`).all());res.json(o)});
// ---- customers (New Registration) & bookings: special rules ----
const normPhone=p=>String(p||"").replace(/[\s-]/g,"").slice(0,16),pubCust=c=>({_id:c._id,...Object.fromEntries(ENT.customers.cols.map(k=>[k,c[k]]))});
const CQ="SELECT * FROM customers WHERE _id=?";
app.post("/api/customers",auth("firm"),(req,res)=>{const d=firmDb(req.firmId);try{const b=req.body||{},pw=String(b.password||"");if(pw.length<6)throw Error("Password is required (minimum 6 characters).");b.Phone=normPhone(b.Phone);
 const id=insert(d,"customers",b);d.prepare("UPDATE customers SET hash=? WHERE _id=?").run(bcrypt.hashSync(pw,10),id);res.json(pubCust(d.prepare(CQ).get(id)))}catch(e){res.status(e.message.includes("required")?400:409).json({error:errMsg(e)})}});
app.put("/api/customers/:id",auth("firm"),(req,res)=>{const d=firmDb(req.firmId);try{const b=req.body||{},r=clean(ENT.customers,b);delete r.CustomerID;r.Phone=normPhone(b.Phone);if(!r.Name||!r.Phone)throw Error("Name and phone are required.");
 d.prepare("UPDATE customers SET Name=@Name,Phone=@Phone,Email=@Email,Address=@Address WHERE _id=@_id").run({...r,_id:req.params.id});
 const pw=String(b.password||"");if(pw){if(pw.length<6)throw Error("Password is required (minimum 6 characters).");d.prepare("UPDATE customers SET hash=? WHERE _id=?").run(bcrypt.hashSync(pw,10),req.params.id)}
 res.json(pubCust(d.prepare(CQ).get(req.params.id)))}catch(e){res.status(e.message.includes("required")?400:409).json({error:errMsg(e)})}});
app.post("/api/bookings",auth("firm"),(req,res)=>{const d=firmDb(req.firmId);try{const b=req.body||{},c=d.prepare("SELECT * FROM customers WHERE LOWER(CustomerID)=LOWER(?)").get(String(b.CustomerID||"").trim());
 if(!c)throw Error("Customer ID is required and must be registered first (New User Registration).");
 const id=insert(d,"bookings",{...b,CustomerID:c.CustomerID,Name:c.Name,Phone:c.Phone,Address:c.Address,InvoiceNo:""});upsertGst(d,b.ConsignorFirm,b.ConsignorGSTN);upsertGst(d,b.ConsigneeFirm,b.ConsigneeGSTN);res.json(d.prepare("SELECT * FROM bookings WHERE _id=?").get(id))}catch(e){res.status(e.message.includes("required")?400:409).json({error:errMsg(e)})}});
// ---- customer (end-user) self service ----
const regLimit=rate({windowMs:60*60*1000,limit:20,standardHeaders:true,legacyHeaders:false,message:{error:"Too many registrations from this network. Try later."}});
const activeFirm=id=>{const f=M.prepare("SELECT * FROM firms WHERE firmId=? COLLATE NOCASE").get(String(id||"").trim());return f&&f.PaymentStatus==="Paid"&&!expired(f)?f:null};
const userTok=(f,cid)=>({token:sign({role:"user",firmId:f.firmId,cid}),firm:{firmId:f.firmId,firmname:f.firmname}});
app.post("/api/auth/user/register",regLimit,(req,res)=>{const b=req.body||{},f=activeFirm(b.firmId);if(!f)return res.status(400).json({error:"Invalid or inactive Firm ID."});
 const name=String(b.name||"").trim().slice(0,100),phone=normPhone(b.phone),pw=String(b.password||"");
 if(name.length<2)return res.status(400).json({error:"Enter your name."});if(!/^\+?\d{7,15}$/.test(phone))return res.status(400).json({error:"Enter a valid phone number."});if(pw.length<6)return res.status(400).json({error:"Password must be at least 6 characters."});
 const d=firmDb(f.firmId);try{const id=insert(d,"customers",{Name:name,Phone:phone});d.prepare("UPDATE customers SET hash=? WHERE _id=?").run(bcrypt.hashSync(pw,10),id);res.json(userTok(f,id))}catch(e){res.status(409).json({error:errMsg(e)})}});
app.post("/api/auth/user",loginLimit,(req,res)=>{const b=req.body||{},f=activeFirm(b.firmId),ph=normPhone(b.phone);
 const c=f&&ph?firmDb(f.firmId).prepare("SELECT * FROM customers WHERE Phone=? AND Phone<>''").get(ph):null;
 const ok=bcrypt.compareSync(String(b.password||""),c&&c.hash?c.hash:DUMMY)&&c&&c.hash;if(!ok)return res.status(401).json({error:"Invalid Firm ID, phone or password."});res.json(userTok(f,c._id))});
app.get("/api/me/profile",auth("user"),(req,res)=>res.json(pubCust(req.cust)));
app.put("/api/me/profile",auth("user"),(req,res)=>{const b=req.body||{},name=String(b.Name||"").trim().slice(0,100),email=String(b.Email||"").trim().slice(0,150),addr=String(b.Address||"").trim().slice(0,300);
 if(name.length<2)return res.status(400).json({error:"Enter your name."});if(email&&!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email))return res.status(400).json({error:"Enter a valid email."});
 const d=firmDb(req.firmId);d.prepare("UPDATE customers SET Name=?,Email=?,Address=? WHERE _id=?").run(name,email,addr,req.cust._id);res.json(pubCust(d.prepare(CQ).get(req.cust._id)))});
app.post("/api/me/password",auth("user"),(req,res)=>{const b=req.body||{},np=String(b.password||"");if(!req.cust.hash||!bcrypt.compareSync(String(b.current||""),req.cust.hash))return res.status(400).json({error:"Current password is wrong."});
 if(np.length<6)return res.status(400).json({error:"New password must be at least 6 characters."});firmDb(req.firmId).prepare("UPDATE customers SET hash=? WHERE _id=?").run(bcrypt.hashSync(np,10),req.cust._id);res.json({ok:1})});
app.get("/api/me/bookings",auth("user"),(req,res)=>res.json(firmDb(req.firmId).prepare(`SELECT _id,${ENT.bookings.cols.join(",")} FROM bookings WHERE LOWER(CustomerID)=LOWER(?) ORDER BY _id DESC`).all(req.cust.CustomerID)));
// ---- booking requests: customer -> payment -> firm approval -> bookings table ----
const rq=(d,id)=>d.prepare("SELECT * FROM requests WHERE _id=?").get(id);
const COMBO=["ConsignorFirm","ConsignorGSTN","ConsigneeFirm","ConsigneeGSTN"];
const comboIn=(d,t,x,w)=>d.prepare(`SELECT * FROM ${t} WHERE LOWER(CustomerID)=LOWER(?)${w||""}`).all(x.CustomerID).some(r=>COMBO.every(k=>String(r[k]||"").trim().toLowerCase()===String(x[k]||"").trim().toLowerCase()));
app.post("/api/me/bookings",auth("user"),(req,res)=>{const d=firmDb(req.firmId),c=req.cust;try{const x=clean(ENT.requests,req.body||{});
 if(!/^\d{4}-\d{2}-\d{2}$/.test(x.BookingDate))throw Error("Booking date is required.");if(!x.ConsignorFirm||!x.ConsigneeFirm)throw Error("Consignor and consignee firm names are required.");
 if(x.Amount&&!/^\d+(\.\d{1,2})?$/.test(x.Amount))throw Error("Amount must be a number.");if(["PickLat","PickLng","DropLat","DropLng"].some(k=>x[k]&&isNaN(+x[k])))throw Error("Coordinates must be numbers.");
 Object.assign(x,{CustomerID:c.CustomerID,Name:c.Name,Phone:c.Phone,Address:c.Address,PaymentStatus:"Pending",PaymentRef:"",Status:"Pending",BookingRef:"",Remark:""});
 res.json(rq(d,insert(d,"requests",x,true)))}catch(e){res.status(/required|must/.test(e.message)?400:409).json({error:errMsg(e)})}});
app.post("/api/me/bookings/:id/payment",auth("user"),(req,res)=>{const d=firmDb(req.firmId),x=rq(d,req.params.id),ref=String(req.body?.PaymentRef||"").trim().slice(0,60);
 if(!x||x.CustomerID.toLowerCase()!==req.cust.CustomerID.toLowerCase())return res.status(404).json({error:"Request not found."});
 if(x.Status!=="Pending"||x.PaymentStatus==="Success")return res.status(400).json({error:"Payment cannot be changed now."});if(ref.length<4)return res.status(400).json({error:"Enter the payment reference (minimum 4 characters)."});
 d.prepare("UPDATE requests SET PaymentRef=?,PaymentStatus='Submitted' WHERE _id=?").run(ref,x._id);res.json(rq(d,x._id))});
app.get("/api/me/requests",auth("user"),(req,res)=>res.json(firmDb(req.firmId).prepare(`SELECT _id,${ENT.requests.cols.join(",")} FROM requests WHERE LOWER(CustomerID)=LOWER(?) ORDER BY _id DESC`).all(req.cust.CustomerID)));
const blockReq=(q,res)=>res.status(405).json({error:"Use the Paid / Approve / Reject buttons."});
app.post("/api/requests",auth("firm"),blockReq);app.put("/api/requests/:id",auth("firm"),blockReq);
const openReq=(req,res)=>{const x=rq(firmDb(req.firmId),req.params.id);if(!x){res.status(404).json({error:"Not found."});return null}if(x.Status!=="Pending"){res.status(400).json({error:"Request already "+x.Status.toLowerCase()+"."});return null}return x};
app.post("/api/requests/:id/payment",auth("firm"),(req,res)=>{const x=openReq(req,res);if(!x)return;const v=String(req.body?.PaymentStatus||"");if(!["Success","Failed","Pending"].includes(v))return res.status(400).json({error:"Invalid payment status."});
 const d=firmDb(req.firmId);d.prepare("UPDATE requests SET PaymentStatus=? WHERE _id=?").run(v,x._id);res.json(rq(d,x._id))});
app.post("/api/requests/:id/reject",auth("firm"),(req,res)=>{const x=openReq(req,res);if(!x)return;const d=firmDb(req.firmId);d.prepare("UPDATE requests SET Status='Rejected',Remark=? WHERE _id=?").run(String(req.body?.Remark||"Rejected by firm").trim().slice(0,200),x._id);res.json(rq(d,x._id))});
app.post("/api/requests/:id/approve",auth("firm"),(req,res)=>{const x=openReq(req,res);if(!x)return;const d=firmDb(req.firmId);
 if(x.PaymentStatus!=="Success")return res.status(400).json({error:"Payment must be marked Success before approval."});
 try{d.transaction(()=>{const iid=insert(d,"invoices",calcInv({Date:x.BookingDate,CustomerID:x.CustomerID,ConsignorFirm:x.ConsignorFirm,ConsignorGSTN:x.ConsignorGSTN,ConsigneeFirm:x.ConsigneeFirm,ConsigneeGSTN:x.ConsigneeGSTN,Goods:x.Goods,Freight:x.Amount,Balance:x.Amount}),true),inv=d.prepare("SELECT * FROM invoices WHERE _id=?").get(iid);
  const bid=invoiceBooking(d,inv,{PickLat:x.PickLat,PickLng:x.PickLng,DropLat:x.DropLat,DropLng:x.DropLng}),bk=d.prepare("SELECT bookingId FROM bookings WHERE _id=?").get(bid);
  d.prepare("UPDATE requests SET Status='Approved',BookingRef=?,InvoiceRef=? WHERE _id=?").run(bk.bookingId,inv.invoiceID,x._id)})();
 res.json(rq(d,x._id))}catch(e){res.status(409).json({error:errMsg(e)})}});
app.post("/api/firmprofile",auth("firm"),(req,res)=>{const d=firmDb(req.firmId),r=clean(ENT.firmprofile,req.body||{}),row=d.prepare("SELECT _id FROM firmprofile LIMIT 1").get();
 if(row)d.prepare(`UPDATE firmprofile SET ${ENT.firmprofile.cols.map(c=>c+"=@"+c).join(",")} WHERE _id=@_id`).run({...r,_id:row._id});else insert(d,"firmprofile",r,true);
 res.json(d.prepare("SELECT * FROM firmprofile LIMIT 1").get())});
const ent=(req,res,next)=>ENT[req.params.n]?next():res.status(404).json({error:"Unknown table."});
const errMsg=e=>{const m=e.message;if(!/UNIQUE/.test(m))return m;if(/gstnumbers/.test(m))return"This firm name and GST number are already saved.";if(/bookings/.test(m))return"A booking with the same Customer ID, consignor and consignee details already exists.";if(/customers\.Phone/.test(m))return"This phone number is already registered.";return"Duplicate value: this record already exists."};
// GST on product: Freight + GST% => GstAmount, TotalAmount; Balance = Total - Advance
function calcInv(b){const f=parseFloat(b.Freight);if(isNaN(f))return b;const p=parseFloat(b.GstPercent)||0,a=parseFloat(b.Advance)||0,g=Math.round(f*p)/100,t=f+g;b.GstAmount=g.toFixed(2);b.TotalAmount=t.toFixed(2);b.Balance=(t-a).toFixed(2);return b}
function chkEnt(n,r){if(n==="gstonproduct"&&!(/^\d{1,3}$/.test(r.Percent)&&+r.Percent<=100))throw Error("Percent must be a whole number from 0 to 100.")}
function insert(d,n,b,internal){const e=ENT[n],r=clean(e,b);if(e.auto&&!(internal&&r[e.auto[0]]))r[e.auto[0]]=nextAuto(d,n);if(!internal){const miss=e.req.find(c=>!r[c]);if(miss)throw Error(miss+" is required.");chkEnt(n,r)}
 return d.prepare(`INSERT INTO ${n}(${e.cols.join(",")}) VALUES(${e.cols.map(c=>"@"+c).join(",")})`).run(r).lastInsertRowid}
function upsertGst(d,f,g){f=String(f||"").trim();g=String(g||"").trim();if(!f||!g)return;if(!d.prepare("SELECT 1 FROM gstnumbers WHERE LOWER(FirmName)=LOWER(?) AND LOWER(GSTNumber)=LOWER(?)").get(f,g))d.prepare("INSERT INTO gstnumbers(FirmName,GSTNumber) VALUES(?,?)").run(f,g)}
// every invoice also creates its own booking row (linked by InvoiceNo); firm/GST pairs go to the GstNumbers table
function invoiceBooking(d,inv,extra){const c=d.prepare("SELECT * FROM customers WHERE LOWER(CustomerID)=LOWER(?)").get(String(inv.CustomerID||"").trim())||{};
 const id=insert(d,"bookings",{...(extra||{}),CustomerID:c.CustomerID||inv.CustomerID,Name:c.Name,Phone:c.Phone,Address:c.Address,BookingDate:inv.Date,ConsignorFirm:inv.ConsignorFirm,ConsignorGSTN:inv.ConsignorGSTN,ConsigneeFirm:inv.ConsigneeFirm,ConsigneeGSTN:inv.ConsigneeGSTN,InvoiceNo:inv.invoiceID},true);
 upsertGst(d,inv.ConsignorFirm,inv.ConsignorGSTN);upsertGst(d,inv.ConsigneeFirm,inv.ConsigneeGSTN);return id}
function migrate2(d){d.transaction(()=>{const q=v=>String(v||"").trim().toLowerCase(),C=["ConsignorFirm","ConsignorGSTN","ConsigneeFirm","ConsigneeGSTN"];
 const linked=new Set(d.prepare("SELECT InvoiceNo FROM bookings WHERE InvoiceNo IS NOT NULL AND InvoiceNo<>''").all().map(x=>x.InvoiceNo)),free=d.prepare("SELECT * FROM bookings WHERE InvoiceNo IS NULL OR InvoiceNo=''").all();
 d.prepare("SELECT * FROM invoices ORDER BY _id").all().forEach(inv=>{if(linked.has(inv.invoiceID))return;const k=free.findIndex(b=>q(b.CustomerID)===q(inv.CustomerID)&&C.every(f=>q(b[f])===q(inv[f])));
  if(k>=0){d.prepare("UPDATE bookings SET InvoiceNo=? WHERE _id=?").run(inv.invoiceID,free[k]._id);free.splice(k,1)}else invoiceBooking(d,inv)});
 d.prepare("SELECT * FROM bookings").all().forEach(b=>{upsertGst(d,b.ConsignorFirm,b.ConsignorGSTN);upsertGst(d,b.ConsigneeFirm,b.ConsigneeGSTN)})})()}
function invoiceExtras(d,b){ // copy new masters, never duplicate
   const has=(t,w,v)=>v&&d.prepare(`SELECT 1 FROM ${t} WHERE LOWER(${w})=LOWER(?)`).get(v);
   const vs=v=>String(v==null?"":v).trim(),eq=(x,y)=>vs(x)&&vs(x).toLowerCase()===vs(y).toLowerCase();
   if(b.VehicleNo){const vh=d.prepare("SELECT * FROM vehicles").all().find(v=>eq(b.VehicleNo,v.VehicleNo)||eq(b.EngineNo,v.EngineNo)||eq(b.ChassisNo,v.ChassisNo));
    if(vh)d.prepare("UPDATE vehicles SET Owner=?,OwnerPhone=?,OwnerAddress=?,VehicleType=?,EngineNo=?,ChassisNo=? WHERE _id=?").run(vs(b.Owner)||vh.Owner,vs(b.OwnerPhone)||vh.OwnerPhone,vs(b.OwnerAddress)||vh.OwnerAddress,vs(b.VehicleType)||vh.VehicleType,vs(vh.EngineNo)||vs(b.EngineNo),vs(vh.ChassisNo)||vs(b.ChassisNo),vh._id);
    else insert(d,"vehicles",{...b,AdminName:"Admin"})}
   if(b.CustomerID){const q=v=>String(v||"").trim().toLowerCase(),cid=String(b.CustomerID).trim(),cq="SELECT * FROM customers WHERE LOWER(CustomerID)=LOWER(?)";let c=d.prepare(cq).get(cid);
    if(!c){insert(d,"customers",{CustomerID:cid},true);c=d.prepare(cq).get(cid)}
}
   if(b.DriverName){const dr=d.prepare("SELECT * FROM drivers").all().find(x=>eq(b.DriverPhone,x.DriverPhone)||(eq(b.DriverName,x.DriverName)&&vs(x.DriverAddress).toLowerCase()===vs(b.DriverAddress).toLowerCase()));
    if(dr)d.prepare("UPDATE drivers SET DriverName=?,DriverPhone=?,DriverAddress=?,PanNo=?,DriverPhoto=? WHERE _id=?").run(vs(b.DriverName)||dr.DriverName,vs(b.DriverPhone)||dr.DriverPhone,vs(b.DriverAddress)||dr.DriverAddress,vs(b.DriverPan)||dr.PanNo,clean(ENT.drivers,b).DriverPhoto||dr.DriverPhoto,dr._id);
    else insert(d,"drivers",{...b,PanNo:b.DriverPan})}}
app.post("/api/invoices/import",auth("firm"),(req,res)=>{const d=firmDb(req.firmId),rows=Array.isArray(req.body&&req.body.rows)?req.body.rows.slice(0,200):[],out={imported:0,errors:[]},mode=["consignor","consignee"].includes(req.body&&req.body.autoCustomer)?req.body.autoCustomer:"",lc=v=>String(v==null?"":v).trim().toLowerCase(),bls=d.prepare("SELECT * FROM blacklist").all();
 rows.forEach((raw,i)=>{try{const b=calcInv(clean(ENT.invoices,raw));if(!b.Date||!b.VehicleNo)throw Error("Date and VehicleNo are required.");const fn=mode==="consignee"?b.ConsigneeFirm:b.ConsignorFirm;
  if(!b.CustomerID&&!(mode&&fn))throw Error(mode?"Customer ID is empty and the "+mode+" firm name is empty.":"CustomerID is required.");
  const hit=bls.find(x=>(x.Phone&&[b.DriverPhone,b.OwnerPhone].includes(x.Phone))||(x.Name&&[b.DriverName,b.Owner].some(y=>y&&lc(y)===lc(x.Name)))||(x.VehicleNo&&lc(x.VehicleNo)===lc(b.VehicleNo)));if(hit)throw Error("Blacklisted: "+hit.Name);
  if(b.invoiceID&&d.prepare("SELECT 1 FROM invoices WHERE LOWER(invoiceID)=LOWER(?)").get(b.invoiceID))throw Error("Invoice ID "+b.invoiceID+" already exists.");
  d.transaction(()=>{if(!b.CustomerID){const c=d.prepare("SELECT CustomerID FROM customers WHERE LOWER(Name)=LOWER(?) AND CustomerID<>''").get(fn);
   if(c)b.CustomerID=c.CustomerID;else b.CustomerID=d.prepare("SELECT CustomerID FROM customers WHERE _id=?").get(insert(d,"customers",{Name:fn},true)).CustomerID}
   invoiceExtras(d,b);const iid=insert(d,"invoices",b,!!b.invoiceID);invoiceBooking(d,d.prepare("SELECT * FROM invoices WHERE _id=?").get(iid))})();out.imported++}catch(e){out.errors.push({i,error:errMsg(e)})}});res.json(out)});
app.post("/api/:n",auth("firm"),ent,(req,res)=>{const d=firmDb(req.firmId),n=req.params.n;try{
 d.transaction(()=>{const b=req.body||{};
  if(n==="invoices"){calcInv(b);invoiceExtras(d,b)}
  const id=insert(d,n,b);res.locals.rec=d.prepare(`SELECT * FROM ${n} WHERE _id=?`).get(id);if(n==="invoices")invoiceBooking(d,res.locals.rec)})();
 res.json(res.locals.rec)}catch(e){res.status(e.message.includes("required")?400:409).json({error:errMsg(e)})}});
app.put("/api/:n/:id",auth("firm"),ent,(req,res)=>{const d=firmDb(req.firmId),n=req.params.n,e=ENT[n];try{const r=clean(e,req.body||{});if(e.auto)delete r[e.auto[0]];const miss=e.req.find(c=>c in r&&!r[c]);if(miss)throw Error(miss+" is required.");chkEnt(n,r);if(n==="invoices")calcInv(r);
 const ks=Object.keys(r);d.prepare(`UPDATE ${n} SET ${ks.map(k=>k+"=@"+k).join(",")} WHERE _id=@_id`).run({...r,_id:req.params.id});
 if(n==="invoices"){const v=d.prepare("SELECT * FROM invoices WHERE _id=?").get(req.params.id);d.prepare("UPDATE bookings SET CustomerID=?,BookingDate=?,ConsignorFirm=?,ConsignorGSTN=?,ConsigneeFirm=?,ConsigneeGSTN=? WHERE InvoiceNo=?").run(v.CustomerID,v.Date,v.ConsignorFirm,v.ConsignorGSTN,v.ConsigneeFirm,v.ConsigneeGSTN,v.invoiceID);upsertGst(d,v.ConsignorFirm,v.ConsignorGSTN);upsertGst(d,v.ConsigneeFirm,v.ConsigneeGSTN)}
 res.json(d.prepare(`SELECT * FROM ${n} WHERE _id=?`).get(req.params.id))}catch(x){res.status(409).json({error:errMsg(x)})}});
app.delete("/api/:n/:id",auth("firm"),ent,(req,res)=>{const d=firmDb(req.firmId),n=req.params.n;if(n==="invoices"){const v=d.prepare("SELECT invoiceID FROM invoices WHERE _id=?").get(req.params.id);if(v)d.prepare("DELETE FROM bookings WHERE InvoiceNo=?").run(v.invoiceID)}d.prepare(`DELETE FROM ${n} WHERE _id=?`).run(req.params.id);res.json({ok:1})});
app.use(express.static(path.join(__dirname,"public")));
app.use((e,q,res,n)=>res.status(400).json({error:"Bad request."}));
app.listen(PORT,()=>console.log("LogiTrack running on port "+PORT));
