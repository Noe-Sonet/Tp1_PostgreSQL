const pool = require('../database/db');

async function requireAuth(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) {
    return res.status(401).json({ error: 'Token manquant' });
  }

  const token = authHeader.startsWith('Bearer ')
    ? authHeader.slice(7).trim()
    : authHeader.trim();

  if (!token) {
    return res.status(401).json({ error: 'Token manquant' });
  }

  try {
    const result = await pool.query(
      `SELECT s.id AS session_id, s.utilisateur_id, s.token, s.date_expiration, s.actif AS session_actif,
              u.id AS utilisateur_id, u.email, u.nom, u.prenom, u.actif AS utilisateur_actif
       FROM sessions s
       JOIN utilisateurs u ON u.id = s.utilisateur_id
       WHERE s.token = $1
         AND s.actif = TRUE
         AND (s.date_expiration IS NULL OR s.date_expiration > NOW())
         AND u.actif = TRUE
       LIMIT 1`,
      [token]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({ error: 'Token invalide ou expiré' });
    }

    const row = result.rows[0];
    req.user = {
      id: row.utilisateur_id,
      email: row.email,
      nom: row.nom,
      prenom: row.prenom
    };
    req.session = {
      id: row.session_id,
      token: row.token,
      expiresAt: row.date_expiration
    };

    next();
  } catch (error) {
    console.error('Erreur middleware auth:', error);
    res.status(500).json({ error: 'Erreur serveur' });
  }
}

// Ajout : middleware pour vérifier une permission particulière
function requirePermission(ressource, action) {
  return async (req, res, next) => {
    try {
      if (!req.user || !req.user.id) {
        return res.status(401).json({ error: 'Utilisateur non authentifié' });
      }
      const result = await pool.query(
        `SELECT utilisateur_a_permission($1, $2, $3) AS has_perm`,
        [req.user.id, ressource, action]
      );
      const hasPerm = result.rows[0] && result.rows[0].has_perm;
      if (!hasPerm) {
        return res.status(403).json({ error: "Permission refusée" });
      }
      next();
    } catch (error) {
      console.error('Erreur middleware requirePermission:', error);
      res.status(500).json({ error: 'Erreur serveur' });
    }
  };
}

// Middleware alternatif utilisant la fonction stockée est_token_valide()
async function requireAuthWithFunction(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) {
    return res.status(401).json({ error: 'Token manquant' });
  }

  const token = authHeader.startsWith('Bearer ')
    ? authHeader.slice(7).trim()
    : authHeader.trim();

  if (!token) {
    return res.status(401).json({ error: 'Token manquant' });
  }

  try {
    // Utiliser la fonction stockée
    const validResult = await pool.query(
      'SELECT est_token_valide($1) AS valide',
      [token]
    );

    if (!validResult.rows[0].valide) {
      return res.status(401).json({ error: 'Token invalide ou expiré' });
    }

    // Récupérer les infos utilisateur
    const userResult = await pool.query(
      `SELECT s.id AS session_id, s.utilisateur_id, s.token, s.date_expiration,
              u.email, u.nom, u.prenom
       FROM sessions s
       INNER JOIN utilisateurs u ON s.utilisateur_id = u.id
       WHERE s.token = $1`,
      [token]
    );

    const row = userResult.rows[0];
    req.user = {
      id: row.utilisateur_id,
      email: row.email,
      nom: row.nom,
      prenom: row.prenom
    };
    req.session = {
      id: row.session_id,
      token: row.token,
      expiresAt: row.date_expiration
    };

    next();
  } catch (error) {
    console.error('Erreur middleware auth:', error);
    res.status(500).json({ error: 'Erreur serveur' });
  }
}

module.exports = { requireAuth, requirePermission, requireAuthWithFunction };
