require('dotenv').config();
const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const multer = require('multer');
const PDFDocument = require('pdfkit');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.resolve(process.env.DATA_DIR || './data');
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });
fs.mkdirSync(DATA_DIR, { recursive: true });
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error('ERREUR: SESSION_SECRET doit contenir au moins 32 caractères.'); process.exit(1);
}
if (!process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD.length < 12) {
  console.error('ERREUR: définissez ADMIN_PASSWORD avec au moins 12 caractères.'); process.exit(1);
}

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(express.json({ limit: '30kb' }));
app.use(express.urlencoded({ extended: false, limit: '30kb' }));
app.use(session({
  store: new SQLiteStore({ db: 'sessions.sqlite', dir: DATA_DIR }),
  name: 'johann.sid', secret: process.env.SESSION_SECRET,
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'strict', maxAge: 8 * 60 * 60 * 1000 }
}));
app.use('/api/', rateLimit({ windowMs: 15 * 60 * 1000, limit: 180, standardHeaders: 'draft-7', legacyHeaders: false }));

const db = new Database(path.join(DATA_DIR, 'johann.sqlite'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS customers (id INTEGER PRIMARY KEY, name TEXT NOT NULL, phone TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS orders (
 id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES customers(id), service TEXT NOT NULL,
 details TEXT NOT NULL, deadline TEXT, budget TEXT, status TEXT NOT NULL DEFAULT 'Nouvelle demande',
 access_hash TEXT NOT NULL, payment_status TEXT NOT NULL DEFAULT 'Non payé', payment_reference TEXT,
 payment_amount INTEGER, payment_method TEXT DEFAULT 'T-Money', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS files (
 id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL REFERENCES orders(id), original_name TEXT NOT NULL,
 stored_name TEXT NOT NULL, mime_type TEXT NOT NULL, size INTEGER NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS invoices (
 id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL REFERENCES orders(id), invoice_number TEXT UNIQUE NOT NULL,
 amount INTEGER NOT NULL, description TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
 id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL REFERENCES orders(id), message TEXT NOT NULL,
 is_read INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
);
`);
const now = () => new Date().toISOString();
const admin = db.prepare('SELECT id FROM admins WHERE email = ?').get((process.env.ADMIN_EMAIL || 'admin@johannstudio.tg').toLowerCase());
if (!admin) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
  db.prepare('INSERT INTO admins(email,password_hash,created_at) VALUES(?,?,?)').run((process.env.ADMIN_EMAIL || 'admin@johannstudio.tg').toLowerCase(), hash, now());
  console.log('Compte administrateur initial créé. Changez le mot de passe dans vos variables de déploiement si nécessaire.');
}

function requireAdmin(req, res, next) {
  if (!req.session.adminId) return res.status(401).json({ error: 'Connexion administrateur requise.' });
  next();
}
function cleanText(v, max = 1200) { return String(v || '').trim().slice(0, max); }
function makeToken() { return crypto.randomBytes(32).toString('hex'); }
function sha(v) { return crypto.createHash('sha256').update(v).digest('hex'); }
function orderRow(id) {
 return db.prepare(`SELECT o.*, c.name AS customer_name, c.phone AS customer_phone FROM orders o JOIN customers c ON c.id=o.customer_id WHERE o.id=?`).get(id);
}

app.post('/api/admin/login', rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, message: {error:'Trop de tentatives. Réessayez plus tard.'} }), (req,res) => {
 const email = cleanText(req.body.email, 180).toLowerCase();
 const password = String(req.body.password || '');
 const row = db.prepare('SELECT * FROM admins WHERE email=?').get(email);
 if (!row || !bcrypt.compareSync(password, row.password_hash)) return res.status(401).json({error:'Identifiants incorrects.'});
 req.session.regenerate(err => {
   if (err) return res.status(500).json({error:'Impossible de démarrer la session.'});
   req.session.adminId = row.id;
   res.json({ok:true});
 });
});
app.get('/api/admin/me', requireAdmin, (req,res) => res.json({ok:true}));
app.post('/api/admin/logout', requireAdmin, (req,res) => req.session.destroy(() => res.json({ok:true})));

app.post('/api/orders', rateLimit({windowMs:60*60*1000,limit:12,message:{error:'Trop de demandes depuis cette connexion. Réessayez plus tard.'}}), (req,res) => {
 const name = cleanText(req.body.name,80), phone = cleanText(req.body.phone,30), service = cleanText(req.body.service,120), details = cleanText(req.body.details,1200);
 if (!name || !service || !details) return res.status(400).json({error:'Nom, service et description sont obligatoires.'});
 const deadline = cleanText(req.body.deadline,80), budget = cleanText(req.body.budget,80);
 const token = makeToken(), timestamp = now();
 const create = db.transaction(() => {
   let customer = phone ? db.prepare('SELECT id FROM customers WHERE phone=? AND name=?').get(phone,name) : null;
   if (!customer) {
     const result = db.prepare('INSERT INTO customers(name,phone,created_at) VALUES(?,?,?)').run(name,phone,timestamp);
     customer = {id:Number(result.lastInsertRowid)};
   }
   const result = db.prepare(`INSERT INTO orders(customer_id,service,details,deadline,budget,access_hash,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`)
     .run(customer.id,service,details,deadline,budget,sha(token),timestamp,timestamp);
   const id = Number(result.lastInsertRowid);
   db.prepare('INSERT INTO notifications(order_id,message,created_at) VALUES(?,?,?)').run(id,`Nouvelle commande #${id} — ${service}`,timestamp);
   return id;
 });
 const id = create();
 const base = process.env.PUBLIC_URL || `${req.protocol}://${req.get('host')}`;
 res.status(201).json({ok:true,orderId:id,portalUrl:`${base}/client.html?token=${token}`});
});

app.get('/api/client/order', (req,res) => {
 const token = cleanText(req.query.token,100);
 if (!/^[a-f0-9]{64}$/.test(token)) return res.status(400).json({error:'Lien client invalide.'});
 const order = db.prepare(`SELECT o.id,o.service,o.details,o.deadline,o.budget,o.status,o.payment_status,o.payment_amount,o.created_at,
 c.name AS customer_name FROM orders o JOIN customers c ON c.id=o.customer_id WHERE o.access_hash=?`).get(sha(token));
 if (!order) return res.status(404).json({error:'Commande introuvable ou lien invalide.'});
 const delivered = db.prepare('SELECT id,original_name,size,created_at FROM files WHERE order_id=?').all(order.id);
 const invoice = db.prepare('SELECT invoice_number,amount,created_at FROM invoices WHERE order_id=? ORDER BY id DESC LIMIT 1').get(order.id);
 res.json({order,files:delivered.map(f=>({...f,downloadUrl:`/api/client/download/${f.id}?token=${token}`})),invoice:invoice?{...invoice,downloadUrl:`/api/client/invoice/${order.id}?token=${token}`} : null});
});
app.get('/api/client/download/:id', (req,res) => {
 const token = cleanText(req.query.token,100), fileId = Number(req.params.id);
 if (!/^[a-f0-9]{64}$/.test(token)) return res.status(403).send('Accès refusé.');
 const file = db.prepare(`SELECT f.* FROM files f JOIN orders o ON o.id=f.order_id WHERE f.id=? AND o.access_hash=?`).get(fileId,sha(token));
 if (!file) return res.status(404).send('Fichier introuvable.');
 const full = path.join(UPLOAD_DIR,file.stored_name);
 if (!fs.existsSync(full)) return res.status(404).send('Fichier indisponible.');
 res.download(full,file.original_name);
});
app.get('/api/client/invoice/:orderId', (req,res) => {
 const token = cleanText(req.query.token,100), orderId = Number(req.params.orderId);
 if (!/^[a-f0-9]{64}$/.test(token)) return res.status(403).send('Accès refusé.');
 const order = db.prepare(`SELECT o.*,c.name AS customer_name,c.phone AS customer_phone FROM orders o JOIN customers c ON c.id=o.customer_id WHERE o.id=? AND o.access_hash=?`).get(orderId,sha(token));
 const invoice = db.prepare('SELECT * FROM invoices WHERE order_id=? ORDER BY id DESC LIMIT 1').get(orderId);
 if (!order || !invoice) return res.status(404).send('Facture introuvable.');
 sendInvoice(res,order,invoice);
});

app.get('/api/admin/orders', requireAdmin, (req,res) => {
 const rows = db.prepare(`SELECT o.id,o.service,o.details,o.deadline,o.budget,o.status,o.payment_status,o.payment_reference,o.payment_amount,o.created_at,
 c.name AS customer_name,c.phone AS customer_phone FROM orders o JOIN customers c ON c.id=o.customer_id ORDER BY o.id DESC LIMIT 300`).all();
 res.json({orders:rows});
});
app.patch('/api/admin/orders/:id', requireAdmin, (req,res) => {
 const id=Number(req.params.id), status=cleanText(req.body.status,50);
 const allowed=['Nouvelle demande','En discussion','En cours','En attente du paiement','Terminée','Annulée'];
 if(!allowed.includes(status)) return res.status(400).json({error:'Statut invalide.'});
 const result=db.prepare('UPDATE orders SET status=?,updated_at=? WHERE id=?').run(status,now(),id);
 if(!result.changes) return res.status(404).json({error:'Commande introuvable.'});
 res.json({ok:true});
});
app.get('/api/admin/customers', requireAdmin, (req,res) => {
 const rows=db.prepare(`SELECT c.id,c.name,c.phone,c.created_at,COUNT(o.id) AS orders_count FROM customers c LEFT JOIN orders o ON o.customer_id=c.id GROUP BY c.id ORDER BY c.id DESC LIMIT 500`).all();
 res.json({customers:rows});
});
app.get('/api/admin/notifications', requireAdmin, (req,res) => {
 const rows=db.prepare(`SELECT n.id,n.order_id,n.message,n.is_read,n.created_at FROM notifications n ORDER BY n.id DESC LIMIT 60`).all();
 res.json({notifications:rows,unread:rows.filter(n=>!n.is_read).length});
});
app.post('/api/admin/notifications/read', requireAdmin, (req,res) => { db.prepare('UPDATE notifications SET is_read=1').run(); res.json({ok:true}); });

const storage=multer.diskStorage({
 destination:(req,file,cb)=>cb(null,UPLOAD_DIR),
 filename:(req,file,cb)=>cb(null,crypto.randomBytes(18).toString('hex')+path.extname(file.originalname).toLowerCase().slice(0,10))
});
const upload=multer({storage,limits:{fileSize:20*1024*1024,files:1},fileFilter:(req,file,cb)=>{
 const allowed=['application/pdf','image/jpeg','image/png','image/webp','application/zip','application/vnd.openxmlformats-officedocument.wordprocessingml.document'];
 if(!allowed.includes(file.mimetype)) return cb(new Error('Type de fichier non autorisé. Formats acceptés : PDF, JPG, PNG, WEBP, ZIP, DOCX.'));
 cb(null,true);
}});
app.post('/api/admin/orders/:id/deliver', requireAdmin, upload.single('file'), (req,res) => {
 const id=Number(req.params.id), order=db.prepare('SELECT id FROM orders WHERE id=?').get(id);
 if(!order) { if(req.file) fs.unlinkSync(req.file.path); return res.status(404).json({error:'Commande introuvable.'}); }
 if(!req.file) return res.status(400).json({error:'Sélectionnez un fichier.'});
 db.prepare('INSERT INTO files(order_id,original_name,stored_name,mime_type,size,created_at) VALUES(?,?,?,?,?,?)')
 .run(id,path.basename(req.file.originalname).slice(0,180),req.file.filename,req.file.mimetype,req.file.size,now());
 db.prepare("UPDATE orders SET status='Terminée',updated_at=? WHERE id=?").run(now(),id);
 res.json({ok:true,message:'Création ajoutée à l’espace client.'});
});
app.post('/api/admin/orders/:id/invoice', requireAdmin, (req,res) => {
 const id=Number(req.params.id), amount=Number(req.body.amount), description=cleanText(req.body.description,180);
 const order=orderRow(id);
 if(!order) return res.status(404).json({error:'Commande introuvable.'});
 if(!Number.isSafeInteger(amount)||amount<0||amount>100000000) return res.status(400).json({error:'Montant FCFA invalide.'});
 if(!description) return res.status(400).json({error:'Description obligatoire.'});
 const number=`JS-${new Date().getFullYear()}-${String(id).padStart(5,'0')}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
 const result=db.prepare('INSERT INTO invoices(order_id,invoice_number,amount,description,created_at) VALUES(?,?,?,?,?)').run(id,number,amount,description,now());
 res.json({ok:true,invoiceId:Number(result.lastInsertRowid),invoiceNumber:number});
});
function sendInvoice(res,order,invoice){
 res.setHeader('Content-Type','application/pdf');
 res.setHeader('Content-Disposition',`attachment; filename="Facture-${invoice.invoice_number}.pdf"`);
 const doc=new PDFDocument({margin:52,size:'A4'}); doc.pipe(res);
 doc.fontSize(20).fillColor('#172440').text('JOHANN.STUDIO | SERVICE');
 doc.fontSize(10).fillColor('#64748b').text('Lomé, Togo  |  WhatsApp : +228 72 72 22 39');
 doc.moveDown(2).fontSize(24).fillColor('#172440').text('FACTURE');
 doc.moveDown(.5).fontSize(11).fillColor('#333').text(`Numéro : ${invoice.invoice_number}`).text(`Date : ${new Date(invoice.created_at).toLocaleDateString('fr-FR')}`);
 doc.moveDown().fontSize(13).text('Facturé à').fontSize(11).text(order.customer_name).text(order.customer_phone||'Téléphone non renseigné');
 doc.moveDown(2).fontSize(12).text('Désignation',52,300).text('Montant',430,300,{width:110,align:'right'});
 doc.moveTo(52,322).lineTo(543,322).strokeColor('#cbd5e1').stroke();
 doc.fontSize(11).fillColor('#333').text(invoice.description,52,340,{width:350}).text(`${invoice.amount.toLocaleString('fr-FR')} FCFA`,430,340,{width:110,align:'right'});
 doc.moveDown(5).fontSize(16).fillColor('#172440').text(`TOTAL : ${invoice.amount.toLocaleString('fr-FR')} FCFA`,{align:'right'});
 doc.moveDown(3).fontSize(9).fillColor('#64748b').text('Merci pour votre confiance. Les modalités de paiement sont convenues directement avec JOHANN.STUDIO | SERVICE.');
 doc.end();
}
app.get('/api/admin/orders/:id/invoice', requireAdmin, (req,res) => {
 const id=Number(req.params.id), order=orderRow(id), invoice=db.prepare('SELECT * FROM invoices WHERE order_id=? ORDER BY id DESC LIMIT 1').get(id);
 if(!order||!invoice) return res.status(404).json({error:'Facture introuvable.'}); sendInvoice(res,order,invoice);
});
app.post('/api/client/payment-request', (req,res) => {
 const token=cleanText(req.body.token,100), reference=cleanText(req.body.reference,100), amount=Number(req.body.amount);
 if(!/^[a-f0-9]{64}$/.test(token)) return res.status(403).json({error:'Lien client invalide.'});
 if(!reference||!Number.isSafeInteger(amount)||amount<1) return res.status(400).json({error:'Référence de transaction et montant requis.'});
 const order=db.prepare('SELECT id FROM orders WHERE access_hash=?').get(sha(token));
 if(!order) return res.status(404).json({error:'Commande introuvable.'});
 db.prepare("UPDATE orders SET payment_status='Vérification demandée',payment_reference=?,payment_amount=?,updated_at=? WHERE id=?")
 .run(reference,amount,now(),order.id);
 db.prepare('INSERT INTO notifications(order_id,message,created_at) VALUES(?,?,?)').run(order.id,`Référence de paiement T-Money à vérifier pour la commande #${order.id}`,now());
 res.json({ok:true,message:'Référence transmise. Le paiement reste en attente de vérification par l’administrateur.'});
});
app.post('/api/admin/orders/:id/payment', requireAdmin, (req,res) => {
 const id=Number(req.params.id), action=cleanText(req.body.action,20);
 if(!['confirm','reject'].includes(action)) return res.status(400).json({error:'Action invalide.'});
 const status=action==='confirm'?'Payé':'Paiement refusé';
 const result=db.prepare('UPDATE orders SET payment_status=?,updated_at=? WHERE id=?').run(status,now(),id);
 if(!result.changes) return res.status(404).json({error:'Commande introuvable.'}); res.json({ok:true});
});

app.use(express.static(path.join(__dirname,'public'),{extensions:['html']}));
app.get('/health', (req,res)=>res.json({ok:true}));
app.use((err,req,res,next)=>{
 console.error(err.message);
 if(err instanceof multer.MulterError) return res.status(400).json({error:err.code==='LIMIT_FILE_SIZE'?'Fichier trop volumineux (maximum 20 Mo).':'Erreur de téléversement.'});
 res.status(400).json({error:err.message||'Une erreur est survenue.'});
});
app.listen(PORT,()=>console.log(`JOHANN.STUDIO plateforme prête sur le port ${PORT}`));
