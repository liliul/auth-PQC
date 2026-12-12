INSERT INTO permissions (permission_key, description)
VALUES
  ('roles:create', 'Criar funções administrativas.'),
  ('roles:update', 'Atualizar funções e suas permissões.'),
  ('permissions:create', 'Criar novas permissões.')
ON CONFLICT (permission_key) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT roles.id, permissions.id
FROM roles
CROSS JOIN permissions
WHERE roles.name = 'super_admin'
  AND permissions.permission_key IN (
    'roles:create',
    'roles:update',
    'permissions:create'
  )
ON CONFLICT (role_id, permission_id) DO NOTHING;
