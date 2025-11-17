const express = require('express');
const router = express.Router();
const pool = require('../database/db');
const { requireAuth, requirePermission } = require('../middleware/auth');

// GET /api/users?page=1&limit=10
router.get('/', requireAuth, requirePermission('users', 'read'), async (req, res) => {
  const page = parseInt(req.query.page) || 1;
  const limit = parseInt(req.query.limit) || 10;
  const offset = (page - 1) * limit;

  try {
    // À COMPLÉTER
    // 1. Compter le total d'utilisateurs
    // 2. Récupérer les utilisateurs avec leurs rôles (array_agg)
    // 3. Utiliser LIMIT et OFFSET pour la pagination
    // 4. Retourner users et pagination info
  } catch (error) {
    console.error('Erreur liste utilisateurs:', error);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

// PUT /api/users/:id
router.put('/:id', requireAuth, requirePermission('users', 'update'), async (req, res) => {
  const { id } = req.params;
  const { email, roles } = req.body;

  try {
    // Vérifier que l'utilisateur existe
    const userCheck = await pool.query('SELECT id FROM users WHERE id = $1', [id]);
    
    if (userCheck.rows.length === 0) {
      return res.status(404).json({ error: 'Utilisateur non trouvé' });
    }

    // Validation basique
    if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ error: 'Email invalide' });
    }

    // Mettre à jour l'email si fourni
    if (email) {
      await pool.query(
        'UPDATE users SET email = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2',
        [email, id]
      );
    }

    // Mettre à jour les rôles si fournis
    if (roles && Array.isArray(roles)) {
      // Supprimer les anciens rôles
      await pool.query('DELETE FROM user_roles WHERE user_id = $1', [id]);
      
      // Insérer les nouveaux rôles
      for (const roleId of roles) {
        await pool.query(
          'INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)',
          [id, roleId]
        );
      }
    }

    // Récupérer l'utilisateur mis à jour avec ses rôles
    const result = await pool.query(
      `SELECT u.id, u.email, u.created_at, u.updated_at,
              array_agg(json_build_object('id', r.id, 'name', r.name)) AS roles
       FROM users u
       LEFT JOIN user_roles ur ON u.id = ur.user_id
       LEFT JOIN roles r ON ur.role_id = r.id
       WHERE u.id = $1
       GROUP BY u.id`,
      [id]
    );

    res.json({ user: result.rows[0] });
  } catch (error) {
    console.error('Erreur modification utilisateur:', error);
    res.status(500).json({ error: 'Erreur serveur' });
  }
});

module.exports = router;
