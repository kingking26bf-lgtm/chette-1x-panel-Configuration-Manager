require('dotenv').config();

const express = require('express');
const helmet = require('helmet');
const cookieSession = require('cookie-session');
const bcrypt = require('bcryptjs');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');
const path = require('path');
const crypto = require('crypto');

const app = express();
app.set('trust proxy', 1);

const PORT = process.env.PORT || 3000;
const production = process.env.NODE_ENV === 'production';

if (
  production &&
  (!process.env.ADMIN_USERNAME ||
   !process.env.ADMIN_PASSWORD_HASH ||
   !process.env.SESSION_KEY ||
   !process.env.DATABASE_URL)
) {
  throw new Error('Variables administrateur ou PostgreSQL manquantes.');
}

const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: production ? { rejectUnauthorized: false } : false
    })
  : null;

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
  try {
    const { username, password } = req.body || {};

    if (!process.env.ADMIN_USERNAME || !process.env.ADMIN_PASSWORD_HASH) {
      return res.status(503).json({ error: 'Compte administrateur non configuré.' });
    }

    const validUser =
      typeof username === 'string' &&
      username === process.env.ADMIN_USERNAME;

    const validPassword =
      typeof password === 'string' &&
      await bcrypt.compare(password, process.env.ADMIN_PASSWORD_HASH);

    if (!validUser || !validPassword) {
      return res.status(401).json({ error: 'Identifiants incorrects.' });
    }

    req.session.admin = true;
    return res.json({ success: true });
  } catch (error) {
    console.error('Erreur connexion:', error.message);
    return res.status(500).json({ error: 'Erreur interne de connexion.' });
  }
});

app.post('/api/logout', (req, res) => {
  req.session = null;
  res.json({ success: true });
});

// Routes protégées
app.use((req, res, next) => {
  if (req.session?.admin) return next();

  if (req.path.startsWith('/api/')) {
    return res.status(401).json({ error: 'Connexion requise.' });
  }

  return res.redirect('/login.html');
});

// Lire les configurations
app.get('/api/configs', async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT id, data FROM vpn_configs ORDER BY created_at DESC'
    );

    res.json(result.rows.map(row => ({
      ...row.data,
      id: row.id
    })));
  } catch (error) {
    console.error('Erreur lecture PostgreSQL:', error.message);
    res.status(500).json({ error: 'Impossible de charger les configurations.' });
  }
});

// Ajouter une configuration
app.post('/api/configs', async (req, res) => {
  try {
    const data = req.body || {};

    if (
      typeof data.client !== 'string' ||
      typeof data.protocol !== 'string' ||
      typeof data.link !== 'string' ||
      typeof data.expiry !== 'string' ||
      !['VLESS', 'VMess', 'Trojan'].includes(data.protocol) ||
      !data.link.toLowerCase().startsWith(data.protocol.toLowerCase() + '://') ||
      !Number.isFinite(Number(data.quota)) ||
      Number(data.quota) < 0 ||
      !Number.isInteger(Number(data.limit)) ||
      Number(data.limit) < 1
    ) {
      return res.status(400).json({ error: 'Données de configuration invalides.' });
    }

    const id = crypto.randomUUID();
    const config = {
      client: data.client.trim(),
      protocol: data.protocol,
      link: data.link.trim(),
      expiry: data.expiry,
      quota: Number(data.quota),
      limit: Number(data.limit),
      revoked: false
    };

    await pool.query(
      'INSERT INTO vpn_configs (id, data) VALUES ($1, $2::jsonb)',
      [id, JSON.stringify(config)]
    );

    res.status(201).json({ ...config, id });
  } catch (error) {
    console.error('Erreur ajout PostgreSQL:', error.message);
    res.status(500).json({ error: 'Impossible d’enregistrer la configuration.' });
  }
});

// Révoquer ou réactiver
app.patch('/api/configs/:id', async (req, res) => {
  try {
    if (typeof req.body?.revoked !== 'boolean') {
      return res.status(400).json({ error: 'Statut invalide.' });
    }

    const result = await pool.query(
      `UPDATE vpn_configs
       SET data = jsonb_set(data, '{revoked}', to_jsonb($2::boolean))
       WHERE id = $1
       RETURNING id, data`,
      [req.params.id, req.body.revoked]
    );

    if (!result.rowCount) {
      return res.status(404).json({ error: 'Configuration introuvable.' });
    }

    res.json({ ...result.rows[0].data, id: result.rows[0].id });
  } catch (error) {
    console.error('Erreur modification PostgreSQL:', error.message);
    res.status(500).json({ error: 'Impossible de modifier la configuration.' });
  }
});

// Supprimer
app.delete('/api/configs/:id', async (req, res) => {
  try {
    const result = await pool.query(
      'DELETE FROM vpn_configs WHERE id = $1',
      [req.params.id]
    );

    if (!result.rowCount) {
      return res.status(404).json({ error: 'Configuration introuvable.' });
    }

    res.json({ success: true });
  } catch (error) {
    console.error('Erreur suppression PostgreSQL:', error.message);
    res.status(500).json({ error: 'Impossible de supprimer la configuration.' });
  }
});

app.use(express.static(path.join(__dirname, '../public')));

async function start() {
  if (!pool) {
    throw new Error('DATABASE_URL absente.');
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS vpn_configs (
      id TEXT PRIMARY KEY,
      data JSONB NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  console.log('PostgreSQL connecté et table prête.');

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`CHÉTTÉ 1X sécurisé sur le port ${PORT}`);
  });
}

start().catch(error => {
  console.error('Erreur démarrage:', error.message);
  process.exit(1);
});
