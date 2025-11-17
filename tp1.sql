DROP TRIGGER IF EXISTS trg_update_date_modification ON utilisateurs;
DROP FUNCTION IF EXISTS set_date_modification();

DROP TABLE IF EXISTS role_permissions CASCADE;
DROP TABLE IF EXISTS utilisateur_roles CASCADE;
DROP TABLE IF EXISTS sessions CASCADE;
DROP TABLE IF EXISTS logs_connexion CASCADE;
DROP TABLE IF EXISTS permissions CASCADE;
DROP TABLE IF EXISTS roles CASCADE;
DROP TABLE IF EXISTS utilisateurs CASCADE;

CREATE TABLE utilisateurs (
  id SERIAL PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  nom TEXT,
  prenom TEXT,
  actif BOOLEAN NOT NULL DEFAULT TRUE,
  date_creation TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
  date_modification TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
  CHECK (email ~* '^[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}$')
);

CREATE INDEX idx_utilisateurs_email ON utilisateurs(email);
CREATE INDEX idx_utilisateurs_actif ON utilisateurs(actif);

CREATE TABLE roles (
  id SERIAL PRIMARY KEY,
  nom TEXT NOT NULL UNIQUE,
  description TEXT,
  date_creation TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()
);

CREATE TABLE permissions (
  id SERIAL PRIMARY KEY,
  nom TEXT NOT NULL UNIQUE,
  ressource TEXT NOT NULL,
  action TEXT NOT NULL,
  description TEXT,
  UNIQUE (ressource, action)
);

CREATE TABLE utilisateur_roles (
  utilisateur_id INTEGER NOT NULL REFERENCES utilisateurs(id) ON DELETE CASCADE,
  role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  date_assignation TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
  PRIMARY KEY (utilisateur_id, role_id)
);

CREATE TABLE role_permissions (
  role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
  PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE sessions (
  id SERIAL PRIMARY KEY,
  utilisateur_id INTEGER NOT NULL REFERENCES utilisateurs(id) ON DELETE CASCADE,
  token TEXT NOT NULL UNIQUE,
  date_creation TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
  date_expiration TIMESTAMP WITH TIME ZONE,
  actif BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE logs_connexion (
  id SERIAL PRIMARY KEY,
  utilisateur_id INTEGER REFERENCES utilisateurs(id) ON DELETE SET NULL,
  email_tentative TEXT,
  date_heure TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
  adresse_ip TEXT,
  user_agent TEXT,
  succes BOOLEAN NOT NULL DEFAULT FALSE,
  message TEXT
);

CREATE INDEX idx_roles_nom ON roles(nom);
CREATE INDEX idx_permissions_ressource_action ON permissions(ressource, action);

INSERT INTO roles (nom, description) VALUES
  ('admin', 'Administrateur avec tous les droits'),
  ('moderator', 'Modérateur de contenu'),
  ('user', 'Utilisateur standard');

INSERT INTO permissions (nom, ressource, action, description) VALUES
  ('read_users', 'users', 'read', 'Lire les utilisateurs'),
  ('write_users', 'users', 'write', 'Créer/modifier des utilisateurs'),
  ('delete_users', 'users', 'delete', 'Supprimer des utilisateurs'),
  ('read_posts', 'posts', 'read', 'Lire les posts'),
  ('write_posts', 'posts', 'write', 'Créer/modifier des posts'),
  ('delete_posts', 'posts', 'delete', 'Supprimer des posts');

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
CROSS JOIN permissions p
WHERE r.nom = 'admin'
ON CONFLICT DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON p.nom IN ('read_users','read_posts','write_posts','delete_posts')
WHERE r.nom = 'moderator'
ON CONFLICT DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r
JOIN permissions p ON p.nom IN ('read_users','read_posts','write_posts')
WHERE r.nom = 'user'
ON CONFLICT DO NOTHING;

CREATE OR REPLACE FUNCTION utilisateur_a_permission(
  p_utilisateur_id INT,
  p_ressource VARCHAR,
  p_action VARCHAR
)
RETURNS BOOLEAN AS $$
BEGIN
  RETURN EXISTS (
    SELECT 1
    FROM utilisateurs u
    JOIN utilisateur_roles ur ON ur.utilisateur_id = u.id
    JOIN role_permissions rp ON rp.role_id = ur.role_id
    JOIN permissions p ON p.id = rp.permission_id
    WHERE u.id = p_utilisateur_id
      AND u.actif = TRUE
      AND p.ressource = p_ressource
      AND p.action = p_action
  );
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION est_token_valide(p_token VARCHAR)
RETURNS BOOLEAN AS $$
BEGIN
  RETURN EXISTS (
    SELECT 1
    FROM sessions s
    INNER JOIN utilisateurs u ON s.utilisateur_id = u.id
    WHERE s.token = p_token
      AND s.actif = true
      AND (s.date_expiration IS NULL OR s.date_expiration > CURRENT_TIMESTAMP)
      AND u.actif = true
  );
END;
$$ LANGUAGE plpgsql;

SELECT * FROM utilisateurs;
SELECT *  FROM roles;
SELECT * FROM permissions;
SELECT * FROM utilisateur_roles;
SELECT * FROM role_permissions;
SELECT * FROM sessions;
SELECT * FROM logs_connexion;

SELECT utilisateur_a_permission(1, 'users', 'read') AS has_read_users;
SELECT utilisateur_a_permission(1, 'posts', 'write') AS has_write_posts;
SELECT utilisateur_a_permission(1, 'users', 'delete') AS has_delete_users;

SELECT u.id, u.email, u.nom, u.prenom, u.actif,
  COALESCE(array_agg(DISTINCT r.nom) FILTER (WHERE r.nom IS NOT NULL), ARRAY[]::text[]) AS roles
FROM utilisateurs u
LEFT JOIN utilisateur_roles ur ON ur.utilisateur_id = u.id
LEFT JOIN roles r ON r.id = ur.role_id
WHERE u.id = 1
GROUP BY u.id, u.email, u.nom, u.prenom, u.actif;

SELECT DISTINCT
  u.id AS utilisateur_id,
  u.email,
  p.nom AS permission,
  p.ressource,
  p.action
FROM utilisateurs u
JOIN utilisateur_roles ur ON ur.utilisateur_id = u.id
JOIN role_permissions rp ON rp.role_id = ur.role_id
JOIN permissions p ON p.id = rp.permission_id
WHERE u.id = 1
ORDER BY p.ressource, p.action;

SELECT
  r.nom AS role,
  COUNT(ur.utilisateur_id) AS nombre_utilisateurs
FROM roles r
LEFT JOIN utilisateur_roles ur ON ur.role_id = r.id
GROUP BY r.id, r.nom
ORDER BY nombre_utilisateurs DESC;

SELECT
  DATE(date_heure) AS jour,
  COUNT(*) AS tentatives_echouees
FROM logs_connexion
WHERE succes = false
  AND date_heure >= CURRENT_DATE - INTERVAL '7 days'
GROUP BY DATE(date_heure)
ORDER BY jour DESC;
