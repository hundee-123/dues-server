CREATE TABLE IF NOT EXISTS user_permissions (
  user_id INT NOT NULL,
  perm_key VARCHAR(50) NOT NULL,
  allowed BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY (user_id, perm_key)
);