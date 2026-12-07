const express = require('express');
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const DB = path.join(__dirname, 'data.json');
const sessions = new Map();

if (!fs.existsSync(DB)) {
  fs.writeFileSync(DB, JSON.stringify({users: [], tasks: []}, null, 2));
}

const readDB = () => JSON.parse(fs.readFileSync(DB, 'utf8'));
const saveDB = data => fs.writeFileSync(DB, JSON.stringify(data, null, 2));

app.use(express.json({limit: '20kb'}));
app.use(express.static(path.join(__dirname, 'public')));

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function auth(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  const userId = sessions.get(token);
  if (!userId) return res.status(401).json({error: 'لومړی خپل حساب ته ننوځه'});
  req.userId = userId;
  next();
}

app.post('/api/register', (req, res) => {
  const {name, email, password} = req.body;
  if (!name || !email || !password || password.length < 6)
    return res.status(400).json({error: 'نوم، ایمیل او لږ تر لږه ۶ توري پاسورډ ولیکه'});
  const db = readDB();
  if (db.users.some(u => u.email === email.toLowerCase()))
    return res.status(400).json({error: 'دا ایمیل مخکې ثبت شوی'});
  const salt = crypto.randomBytes(16).toString('hex');
  const user = {
    id: crypto.randomUUID(),
    name,
    email: email.toLowerCase(),
    salt,
    password: hashPassword(password, salt)
  };
  db.users.push(user);
  saveDB(db);
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, user.id);
  res.json({token, name: user.name});
});

app.post('/api/login', (req, res) => {
  const {email, password} = req.body;
  const db = readDB();
  const user = db.users.find(u => u.email === String(email || '').toLowerCase());
  if (!user || hashPassword(password || '', user.salt) !== user.password)
    return res.status(401).json({error: 'ایمیل یا پاسورډ ناسم دی'});
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, user.id);
  res.json({token, name: user.name});
});

app.get('/api/tasks', auth, (req, res) => {
  const db = readDB();
  res.json(db.tasks.filter(t => t.userId === req.userId));
});

app.post('/api/tasks', auth, (req, res) => {
  const title = String(req.body.title || '').trim();
  if (!title || title.length > 150)
    return res.status(400).json({error: 'د کار نوم ولیکه'});
  const db = readDB();
  const task = {id: crypto.randomUUID(), userId: req.userId, title};
  db.tasks.push(task);
  saveDB(db);
  res.json(task);
});

app.delete('/api/tasks/:id', auth, (req, res) => {
  const db = readDB();
  db.tasks = db.tasks.filter(t => !(t.id === req.params.id && t.userId === req.userId));
  saveDB(db);
  res.json({success: true});
});

app.listen(PORT, '0.0.0.0', () => {
  console.log('Ataloo Web فعاله شوه: http://localhost:' + PORT);
});
