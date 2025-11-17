const express = require('express');
const router = express.Router();
const pool = require('../database/db');
const { requireAuth, requirePermission } = require('../middleware/auth');
const bcrypt = require('bcrypt'); // ajouté

// GET /api/users?page=1&limit=10
router.get('/',
  requireAuth,
  requirePermission('users', 'read'),
  async (req, res) => {
    const page = Math.max(1, parseInt(req.query.page) || 1);
    const limit = Math.max(1, parseInt(req.query.limit) || 10);
    const offset = (page - 1) * limit;

    try {
      // 1. Compter le total d'utilisateurs
      const countResult = await pool.query('SELECT COUNT(*)::int AS total FROM utilisateurs');
      const total = countResult.rows[0].total || 0;

      // 2. Récupérer les utilisateurs avec leurs rôles (array_agg)
      const usersResult = await pool.query(
        `SELECT u.id, u.email, u.nom, u.prenom, u.actif, u.date_creation,
                COALESCE(array_agg(DISTINCT r.nom) FILTER (WHERE r.nom IS NOT NULL), ARRAY[]::text[]) AS roles
         FROM utilisateurs u
         LEFT JOIN utilisateur_roles ur ON ur.utilisateur_id = u.id
         LEFT JOIN roles r ON r.id = ur.role_id
         GROUP BY u.id, u.email, u.nom, u.prenom, u.actif, u.date_creation
         ORDER BY u.id
         LIMIT $1 OFFSET $2`,
        [limit, offset]
      );

      const users = usersResult.rows;

      // 3. Pagination info
      const totalPages = limit > 0 ? Math.ceil(total / limit) : 0;

      res.json({
        users,
        pagination: {
          total,
          page,
          limit,
          totalPages
        }
      });
    } catch (error) {
      console.error('Erreur liste utilisateurs:', error);
      res.status(500).json({ error: 'Erreur serveur' });
    }
  }
);

// PUT /api/users/:id - modifier un utilisateur
router.put('/:id',
  requireAuth,
  requirePermission('users', 'write'),
  async (req, res) => {
    const id = parseInt(req.params.id, 10);
    if (isNaN(id) || id <= 0) {
      return res.status(400).json({ error: 'ID utilisateur invalide' });
    }

    const { email, password, nom, prenom, actif, roles } = req.body;

    // Ne rien faire si aucun champ fourni
    if (
      email === undefined &&
      password === undefined &&
      nom === undefined &&
      prenom === undefined &&
      actif === undefined &&
      roles === undefined
    ) {
      return res.status(400).json({ error: 'Aucun champ à mettre à jour fourni' });
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');

      // Si email fourni, normaliser et vérifier unicité
      let normalizedEmail = null;
      if (email !== undefined && email !== null) {
        normalizedEmail = String(email).trim().toLowerCase();
        const emailCheck = await client.query(
          'SELECT id FROM utilisateurs WHERE email = $1 AND id <> $2 LIMIT 1',
          [normalizedEmail, id]
        );
        if (emailCheck.rows.length > 0) {
          await client.query('ROLLBACK');
          return res.status(409).json({ error: 'Email déjà utilisé par un autre utilisateur' });
        }
      }

      // Hasher le mot de passe si fourni
      let passwordHash = null;
      if (password !== undefined && password !== null && password !== '') {
        passwordHash = await bcrypt.hash(String(password), 10);
      }

      // Construire la requête UPDATE dynamiquement
      const updates = [];
      const params = [];
      let idx = 1;

      if (normalizedEmail !== null) {
        updates.push(`email = $${idx++}`);
        params.push(normalizedEmail);
      }
      if (passwordHash !== null) {
        updates.push(`password_hash = $${idx++}`);
        params.push(passwordHash);
      }
      if (nom !== undefined) {
        updates.push(`nom = $${idx++}`);
        params.push(nom);
      }
      if (prenom !== undefined) {
        updates.push(`prenom = $${idx++}`);
        params.push(prenom);
      }
      if (actif !== undefined) {
        updates.push(`actif = $${idx++}`);
        params.push(actif);
      }

      if (updates.length > 0) {
        // toujours mettre à jour date_modification
        const updateSql = `UPDATE utilisateurs SET ${updates.join(', ')}, date_modification = NOW() WHERE id = $${idx} RETURNING id, email, nom, prenom, actif, date_creation, date_modification`;
        params.push(id);
        const updateRes = await client.query(updateSql, params);
        if (updateRes.rows.length === 0) {
          await client.query('ROLLBACK');
          return res.status(404).json({ error: 'Utilisateur non trouvé' });
        }
      } else {
        // aucun champ utilisateur à mettre à jour (peut être uniquement roles)
        // vérifier que l'utilisateur existe
        const exists = await client.query('SELECT id FROM utilisateurs WHERE id = $1', [id]);
        if (exists.rows.length === 0) {
          await client.query('ROLLBACK');
          return res.status(404).json({ error: 'Utilisateur non trouvé' });
        }
      }

      // Si roles fourni (array de noms de rôles), remplacer les assignations
      if (roles !== undefined) {
        if (!Array.isArray(roles)) {
          await client.query('ROLLBACK');
          return res.status(400).json({ error: 'roles doit être un tableau de noms de rôles' });
        }
        // Supprimer affectations existantes
        await client.query('DELETE FROM utilisateur_roles WHERE utilisateur_id = $1', [id]);

        // Réinsérer les rôles fournis (si existent)
        for (const roleName of roles) {
          if (!roleName || typeof roleName !== 'string') continue;
          await client.query(
            `INSERT INTO utilisateur_roles (utilisateur_id, role_id)
             SELECT $1, r.id FROM roles r WHERE r.nom = $2
             ON CONFLICT DO NOTHING`,
            [id, String(roleName)]
          );
        }
      }

      // Récupérer l'utilisateur mis à jour avec ses rôles
      const result = await client.query(
        `SELECT u.id, u.email, u.nom, u.prenom, u.actif, u.date_creation, u.date_modification,
                COALESCE(array_agg(DISTINCT r.nom) FILTER (WHERE r.nom IS NOT NULL), ARRAY[]::text[]) AS roles
         FROM utilisateurs u
         LEFT JOIN utilisateur_roles ur ON ur.utilisateur_id = u.id
         LEFT JOIN roles r ON r.id = ur.role_id
         WHERE u.id = $1
         GROUP BY u.id, u.email, u.nom, u.prenom, u.actif, u.date_creation, u.date_modification`,
        [id]
      );

      await client.query('COMMIT');

      res.json({ user: result.rows[0] });
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      console.error('Erreur mise à jour utilisateur:', error);
      res.status(500).json({ error: 'Erreur serveur' });
    } finally {
      client.release();
    }
  }
);

// DELETE /api/users/:id
router.delete('/:id',
  requireAuth,
  requirePermission('users', 'write'),
  async (req, res) => {
    const id = parseInt(req.params.id, 10);
    
    if (isNaN(id) || id <= 0) {
      return res.status(400).json({ error: 'ID utilisateur invalide' });
    }

    try {
      // ⚠ Important: Un utilisateur ne peut pas se supprimer lui-même
      if (req.user.id === id) {
        return res.status(403).json({ error: 'Vous ne pouvez pas supprimer votre propre compte' });
      }

      // Vérifier que l'utilisateur existe et le supprimer
      const result = await pool.query(
        'DELETE FROM utilisateurs WHERE id = $1 RETURNING id, email, nom, prenom',
        [id]
      );

      if (result.rows.length === 0) {
        return res.status(404).json({ error: 'Utilisateur non trouvé' });
      }

      res.json({ 
        message: 'Utilisateur supprimé avec succès',
        user: result.rows[0]
      });
    } catch (error) {
      console.error('Erreur suppression utilisateur:', error);
      res.status(500).json({ error: 'Erreur serveur' });
    }
  }
);

// GET /api/users/:id/permissions
router.get('/:id/permissions',
  requireAuth,
  async (req, res) => {
    const id = parseInt(req.params.id, 10);
    const { resource, action } = req.query;

    if (isNaN(id) || id <= 0) {
      return res.status(400).json({ error: 'ID utilisateur invalide' });
    }

    if (!resource || !action) {
      return res.status(400).json({ error: 'Les paramètres resource et action sont requis' });
    }

    try {
      // Vérifier que l'utilisateur existe
      const userCheck = await pool.query(
        'SELECT id, email, nom, prenom FROM utilisateurs WHERE id = $1',
        [id]
      );

      if (userCheck.rows.length === 0) {
        return res.status(404).json({ error: 'Utilisateur non trouvé' });
      }

      // Utiliser la fonction stockée verifier_permission
      const result = await pool.query(
        'SELECT verifier_permission($1, $2, $3) AS has_permission',
        [id, resource, action]
      );

      const hasPermission = result.rows[0].has_permission;

      res.json({
        user: userCheck.rows[0],
        resource,
        action,
        hasPermission
      });
    } catch (error) {
      console.error('Erreur vérification permissions:', error);
      res.status(500).json({ error: 'Erreur serveur' });
    }
  }
);

module.exports = router;
