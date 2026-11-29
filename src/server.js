require('dotenv').config();

const express = require('express');
const helmet = require('helmet');
const cookieSession = require('cookie-session');
const bcrypt = require('bcryptjs');
const rateLimit = require('express-rate-limit');
const path = require('path');

const app = express();
app.set('trust proxy', 1);
const PORT = process.env.PORT || 3000;
const production = process.env.NODE_ENV === 'production';

if (production && (!process.env.ADMIN_USERNAME ||
    !process.env.ADMIN_PASSWORD_HASH ||
    !process.env.SESSION_KEY)) {
  throw new Error('Variables administrateur manquantes.');
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '1mb' }));

app.use(cookieSession({
  name: 'chette_session',
  keys: [process.env.SESSION_KEY || 'development-only-change-this-key'],
  maxAge: 8 * 60 * 60 * 1000,
  httpOnly: true,
  secure: production,
  sameSite: 'strict'
}));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: true,
  legacyHeaders: false
});

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', panel: 'CHÉTTÉ 1X ⚔️' });
});

app.get('/login.html', (req, res) => {
  if (req.session?.admin) return res.redirect('/');
  res.sendFile(path.join(__dirname, '../public/login.html'));
});

app.post('/api/login', loginLimiter, async (req, res) => {
  const { username, password } = req.body || {};

  if (!process.env.ADMIN_USERNAME || !process.env.ADMIN_PASSWORD_HASH) {
    return res.status(503).json({ error: 'Compte administrateur non configuré.' });
  }

  const validUser = typeof username === 'string' &&
    username === process.env.ADMIN_USERNAME;
  const validPassword = typeof password === 'string' &&
    await bcrypt.compare(password, process.env.ADMIN_PASSWORD_HASH);

  if (!validUser || !validPassword) {
    return res.status(401).json({ error: 'Identifiants incorrects.' });
  }

  req.session.admin = true;
  res.json({ success: true });
});

app.post('/api/logout', (req, res) => {
  req.session = null;
  res.json({ success: true });
});

app.use((req, res, next) => {
  if (req.session?.admin) return next();
  if (req.path.startsWith('/api/')) {
    return res.status(401).json({ error: 'Connexion requise.' });
  }
  return res.redirect('/login.html');
});

app.use(express.static(path.join(__dirname, '../public')));

app.listen(PORT, '0.0.0.0', () => {
  console.log(`CHÉTTÉ 1X sécurisé sur le port ${PORT}`);
});
