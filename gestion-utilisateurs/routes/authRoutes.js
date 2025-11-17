const express = require('express');
const bcrypt = require('bcrypt');
const pool = require('../database/db');
const { v4: uuidv4 } = require('uuid');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

router.post('/register', async (req, res) => {
  const { email, password, nom = null, prenom = null } = req.body;

  if (!email || !password) {
    return res.status(400).json({ error: 'Email et mot de passe requis.' });
  }

  const normalizedEmail = String(email).trim().toLowerCase();
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const checkUser = await client.query(
      'SELECT id FROM utilisateurs WHERE email = $1',
      [normalizedEmail]
    );
    if (checkUser.rows.length > 0) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Email déjà utilisé.' });
    }

    const passwordHash = await bcrypt.hash(password, 10);

    const result = await client.query(
      `INSERT INTO utilisateurs (email, password_hash, nom, prenom)
       VALUES ($1, $2, $3, $4)
       RETURNING id, email, nom, prenom, actif, date_creation`,
      [normalizedEmail, passwordHash, nom, prenom]
    );
    const newUser = result.rows[0];

    await client.query(
      `INSERT INTO utilisateur_roles (utilisateur_id, role_id)
       VALUES ($1, (SELECT id FROM roles WHERE nom = 'user'))
       ON CONFLICT DO NOTHING`,
      [newUser.id]
    );

    await client.query('COMMIT');

    res.status(201).json({
      message: 'Utilisateur créé avec succès',
      user: newUser
    });
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Erreur création utilisateur:', error);
    res.status(500).json({ error: 'Erreur serveur' });
  } finally {
    client.release();
  }
});

router.post('/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ error: 'Email et mot de passe requis.' });
  }

  const normalizedEmail = String(email).trim().toLowerCase();
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const userResult = await client.query(
      'SELECT id, email, nom, prenom, password_hash, actif FROM utilisateurs WHERE email = $1',
      [normalizedEmail]
    );

    if (userResult.rows.length === 0) {
      await client.query(
        `INSERT INTO logs_connexion (utilisateur_id, email_tentative, adresse_ip, user_agent, succes, message)
         VALUES (NULL, $1, $2, $3, FALSE, $4)`,
        [normalizedEmail, req.ip || null, req.get('User-Agent') || null, 'Utilisateur non trouvé']
      );
      await client.query('COMMIT');
      return res.status(401).json({ error: 'Email ou mot de passe invalide.' });
    }

    const user = userResult.rows[0];

    if (!user.actif) {
      await client.query(
        `INSERT INTO logs_connexion (utilisateur_id, email_tentative, adresse_ip, user_agent, succes, message)
         VALUES ($1, $2, $3, $4, FALSE, $5)`,
        [user.id, normalizedEmail, req.ip || null, req.get('User-Agent') || null, 'Compte inactif']
      );
      await client.query('COMMIT');
      return res.status(403).json({ error: 'Compte inactif.' });
    }

    const passwordMatch = await bcrypt.compare(password, user.password_hash);
    if (!passwordMatch) {
      await client.query(
        `INSERT INTO logs_connexion (utilisateur_id, email_tentative, adresse_ip, user_agent, succes, message)
         VALUES ($1, $2, $3, $4, FALSE, $5)`,
        [user.id, normalizedEmail, req.ip || null, req.get('User-Agent') || null, 'Mot de passe incorrect']
      );
      await client.query('COMMIT');
      return res.status(401).json({ error: 'Email ou mot de passe invalide.' });
    }

    const token = uuidv4();
    const expiresAt = new Date();
    expiresAt.setHours(expiresAt.getHours() + 24);

    const sessionInsert = await client.query(
      `INSERT INTO sessions (utilisateur_id, token, date_expiration, actif)
       VALUES ($1, $2, $3, TRUE)
       RETURNING id`,
      [user.id, token, expiresAt.toISOString()]
    );
    const sessionId = sessionInsert.rows[0].id;

    await client.query(
      `INSERT INTO logs_connexion (utilisateur_id, email_tentative, adresse_ip, user_agent, succes, message)
       VALUES ($1, $2, $3, $4, TRUE, $5)`,
      [user.id, normalizedEmail, req.ip || null, req.get('User-Agent') || null, 'Connexion réussie']
    );

    await client.query('COMMIT');

    res.json({
      message: 'Connexion réussie',
      token: token,
      sessionId: sessionId,
      user: {
        id: user.id,
        email: user.email,
        nom: user.nom,
        prenom: user.prenom
      },
      expiresAt: expiresAt.toISOString()
    });
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Erreur login:', error);
    res.status(500).json({ error: 'Erreur serveur' });
  } finally {
    client.release();
  }
});

// GET /api/auth/profile
router.get('/profile', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT u.id, u.email, u.nom, u.prenom, u.actif, u.date_creation,
              COALESCE(array_agg(DISTINCT r.nom) FILTER (WHERE r.nom IS NOT NULL), ARRAY[]::text[]) AS roles
       FROM utilisateurs u
       LEFT JOIN utilisateur_roles ur ON ur.utilisateur_id = u.id
       LEFT JOIN roles r ON r.id = ur.role_id
       WHERE u.id = $1
       GROUP BY u.id, u.email, u.nom, u.prenom, u.actif, u.date_creation`,
      [req.user.id]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Utilisateur non trouvé' });
    }

    res.json({ user: result.rows[0] });
  } catch (error) {
    console.error('Erreur profil:', error);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// POST /api/auth/logout
router.post('/logout', requireAuth, async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const token = req.session.token;
    const userId = req.user.id;

    // 1. Désactiver la session
    const result = await client.query(
      'UPDATE sessions SET actif = FALSE WHERE token = $1 RETURNING id',
      [token]
    );

    if (result.rows.length === 0) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Session non trouvée' });
    }

    // 2. Logger la déconnexion dans logs_connexion
    await client.query(
      `INSERT INTO logs_connexion (utilisateur_id, email_tentative, adresse_ip, user_agent, succes, message)
       VALUES ($1, $2, $3, $4, TRUE, $5)`,
      [userId, req.user.email, req.ip || null, req.get('User-Agent') || null, 'Déconnexion réussie']
    );

    await client.query('COMMIT');

    res.json({ message: 'Déconnexion réussie' });
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Erreur logout:', error);
    res.status(500).json({ error: 'Erreur serveur' });
  } finally {
    client.release();
  }
});

// GET /api/auth/logs
router.get('/logs', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, utilisateur_id, email_tentative, date_heure, adresse_ip, user_agent, succes, message
       FROM logs_connexion
       WHERE utilisateur_id = $1
       ORDER BY date_heure DESC
       LIMIT 50`,
      [req.user.id]
    );

    res.json({ logs: result.rows });
  } catch (error) {
    console.error('Erreur logs:', error);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

module.exports = router;
