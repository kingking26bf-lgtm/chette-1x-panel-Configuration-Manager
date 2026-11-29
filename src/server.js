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

const passwordChangeLimiter = rateLimit({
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

    const validUser =
      typeof username === 'string' &&
      username === process.env.ADMIN_USERNAME;

    if (!validUser || typeof password !== 'string') {
      return res.status(401).json({ error: 'Identifiants incorrects.' });
    }

    const result = await pool.query(
      'SELECT password_hash, session_version FROM admin_credentials WHERE id = 1'
    );

    if (!result.rows.length) {
      return res.status(503).json({ error: 'Compte administrateur non configuré.' });
    }

    const validPassword = await bcrypt.compare(
      password,
      result.rows[0].password_hash
    );

    if (!validPassword) {
      return res.status(401).json({ error: 'Identifiants incorrects.' });
    }

    req.session = {
      admin: true,
      sessionVersion: result.rows[0].session_version
    };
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

// Routes protégées avec vérification de la version de session
app.use(async (req, res, next) => {
  try {
    if (req.session?.admin && Number.isInteger(req.session.sessionVersion)) {
      const result = await pool.query(
        'SELECT session_version FROM admin_credentials WHERE id = 1'
      );

      if (
        result.rows.length &&
        result.rows[0].session_version === req.session.sessionVersion
      ) {
        return next();
      }

      req.session = null;
    }

    if (req.path.startsWith('/api/')) {
      return res.status(401).json({ error: 'Session expirée. Reconnecte-toi.' });
    }

    return res.redirect('/login.html');
  } catch (error) {
    console.error('Erreur vérification session:', error.message);
    return res.status(503).json({ error: 'Vérification de session indisponible.' });
  }
});

// Changer le mot de passe administrateur
app.post('/api/change-password', passwordChangeLimiter, async (req, res) => {
  try {
    const { currentPassword, newPassword, confirmPassword } = req.body || {};

    if (
      typeof currentPassword !== 'string' ||
      typeof newPassword !== 'string' ||
      typeof confirmPassword !== 'string'
    ) {
      return res.status(400).json({ error: 'Tous les champs sont obligatoires.' });
    }

    if (newPassword.length < 12 || Buffer.byteLength(newPassword, 'utf8') > 72) {
      return res.status(400).json({
        error: 'Le nouveau mot de passe doit contenir au moins 12 caractères et respecter la limite de 72 octets.'
      });
    }

    if (newPassword !== confirmPassword) {
      return res.status(400).json({ error: 'Les nouveaux mots de passe ne correspondent pas.' });
    }

    const result = await pool.query(
      'SELECT password_hash FROM admin_credentials WHERE id = 1'
    );

    if (!result.rows.length) {
      return res.status(503).json({ error: 'Compte administrateur non configuré.' });
    }

    const valid = await bcrypt.compare(
      currentPassword,
      result.rows[0].password_hash
    );

    if (!valid) {
      return res.status(401).json({ error: 'Ancien mot de passe incorrect.' });
    }

    const newHash = await bcrypt.hash(newPassword, 12);

    const updated = await pool.query(
      `UPDATE admin_credentials
       SET password_hash = $1,
           session_version = session_version + 1,
           updated_at = NOW()
       WHERE id = 1
       RETURNING session_version`,
      [newHash]
    );

    req.session.sessionVersion = updated.rows[0].session_version;

    return res.json({ success: true, message: 'Mot de passe modifié avec succès.' });
  } catch (error) {
    console.error('Erreur changement mot de passe:', error.message);
    return res.status(500).json({ error: 'Impossible de modifier le mot de passe.' });
  }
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


/* ===== GESTION DES CLIENTS SLOW DNS ===== */

app.get('/api/slow-dns/clients', async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT id, data FROM slow_dns_clients ORDER BY created_at DESC'
    );
    res.json(result.rows.map(row => ({ ...row.data, id: row.id })));
  } catch (error) {
    console.error('Erreur lecture Slow DNS:', error.message);
    res.status(500).json({ error: 'Impossible de charger les clients Slow DNS.' });
  }
});

app.post('/api/slow-dns/clients', async (req, res) => {
  try {
    const { client, username, password, publicKey, server, udpPort, domain, expiry, quota, limit } = req.body;

    if (![client, username, password, publicKey, server, udpPort, domain, expiry].every(
      value => typeof value === 'string' && value.trim()
    )) {
      return res.status(400).json({ error: 'Tous les champs texte sont obligatoires.' });
    }

    const numericQuota = Number(quota);
    const numericLimit = Number(limit);

    if (!Number.isFinite(numericQuota) || numericQuota < 0 ||
        !Number.isInteger(numericLimit) || numericLimit < 1) {
      return res.status(400).json({ error: 'Quota ou limite invalide.' });
    }

    const id = crypto.randomUUID();
    const data = {
      client: client.trim(),
      username: username.trim(),
      password,
      publicKey: typeof publicKey === 'string' ? publicKey.trim() : '',
      server: server.trim(),
      udpPort: udpPort.trim(),
      domain: domain.trim(),
      expiry: expiry.trim(),
      quota: numericQuota,
      limit: numericLimit,
      revoked: false
    };

    await pool.query(
      'INSERT INTO slow_dns_clients (id, data) VALUES ($1, $2)',
      [id, JSON.stringify(data)]
    );

    res.status(201).json({ ...data, id });
  } catch (error) {
    console.error('Erreur création Slow DNS:', error.message);
    res.status(500).json({ error: 'Impossible de créer le client Slow DNS.' });
  }
});

app.patch('/api/slow-dns/clients/:id', async (req, res) => {
  try {
    if (typeof req.body.revoked !== 'boolean') {
      return res.status(400).json({ error: 'Statut invalide.' });
    }

    const result = await pool.query(
      `UPDATE slow_dns_clients
       SET data = jsonb_set(data, '{revoked}', $2::jsonb)
       WHERE id = $1
       RETURNING id, data`,
      [req.params.id, JSON.stringify(req.body.revoked)]
    );

    if (!result.rowCount) {
      return res.status(404).json({ error: 'Client Slow DNS introuvable.' });
    }

    res.json({ ...result.rows[0].data, id: result.rows[0].id });
  } catch (error) {
    console.error('Erreur modification Slow DNS:', error.message);
    res.status(500).json({ error: 'Impossible de modifier le client Slow DNS.' });
  }
});

app.delete('/api/slow-dns/clients/:id', async (req, res) => {
  try {
    const result = await pool.query(
      'DELETE FROM slow_dns_clients WHERE id = $1',
      [req.params.id]
    );

    if (!result.rowCount) {
      return res.status(404).json({ error: 'Client Slow DNS introuvable.' });
    }

    res.json({ success: true });
  } catch (error) {
    console.error('Erreur suppression Slow DNS:', error.message);
    res.status(500).json({ error: 'Impossible de supprimer le client Slow DNS.' });
  }
});

/* ===== FIN GESTION SLOW DNS ===== */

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

  await pool.query(`
    CREATE TABLE IF NOT EXISTS admin_credentials (
      id SMALLINT PRIMARY KEY CHECK (id = 1),
      password_hash TEXT NOT NULL,
      session_version INTEGER NOT NULL DEFAULT 1,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(
    'ALTER TABLE admin_credentials ADD COLUMN IF NOT EXISTS session_version INTEGER NOT NULL DEFAULT 1'
  );

  if (!process.env.ADMIN_PASSWORD_HASH) {
    throw new Error('ADMIN_PASSWORD_HASH absente pour initialiser le compte.');
  }

  await pool.query(
    `INSERT INTO admin_credentials (id, password_hash)
     VALUES (1, $1)
     ON CONFLICT (id) DO NOTHING`,
    [process.env.ADMIN_PASSWORD_HASH]
  );

  await pool.query(`
    CREATE TABLE IF NOT EXISTS slow_dns_clients (
      id TEXT PRIMARY KEY,
      data JSONB NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  console.log('PostgreSQL connecté, tables prêtes.');

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`CHÉTTÉ 1X sécurisé sur le port ${PORT}`);
  });
}

start().catch(error => {
  console.error('Erreur démarrage:', error.message);
  process.exit(1);
});
