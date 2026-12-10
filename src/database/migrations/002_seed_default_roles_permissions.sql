INSERT INTO roles (name, description)
VALUES
  ('super_admin', 'Acesso administrativo completo.'),
  ('admin', 'Gerenciamento administrativo.'),
  ('security_admin', 'Gerenciamento de segurança e sessões.'),
  ('operator', 'Execução das operações autorizadas.'),
  ('auditor', 'Consulta de dados e registros de auditoria.')
ON CONFLICT (name) DO NOTHING;

INSERT INTO permissions (permission_key, description)
VALUES
  ('users:read', 'Consultar usuários.'),
  ('users:create', 'Criar usuários.'),
  ('users:update', 'Atualizar usuários.'),
  ('users:disable', 'Desativar usuários.'),
  ('roles:read', 'Consultar funções.'),
  ('permissions:read', 'Consultar permissões.'),
  ('sessions:read', 'Consultar sessões.'),
  ('sessions:revoke', 'Revogar sessões.'),
  ('security:manage', 'Gerenciar configurações de segurança.'),
  ('audit:read', 'Consultar registros de auditoria.'),
  ('operations:read', 'Consultar operações administrativas.'),
  ('operations:execute', 'Executar operações administrativas autorizadas.')
ON CONFLICT (permission_key) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT roles.id, permissions.id
FROM roles
CROSS JOIN permissions
WHERE roles.name = 'super_admin'
ON CONFLICT (role_id, permission_id) DO NOTHING;

WITH grants (role_name, permission_key) AS (
  VALUES
    ('admin', 'users:read'),
    ('admin', 'users:create'),
    ('admin', 'users:update'),
    ('admin', 'users:disable'),
    ('admin', 'roles:read'),
    ('admin', 'permissions:read'),
    ('admin', 'sessions:read'),
    ('admin', 'sessions:revoke'),
    ('admin', 'operations:read'),
    ('admin', 'operations:execute'),
    ('security_admin', 'users:read'),
    ('security_admin', 'sessions:read'),
    ('security_admin', 'sessions:revoke'),
    ('security_admin', 'security:manage'),
    ('security_admin', 'audit:read'),
    ('operator', 'operations:read'),
    ('operator', 'operations:execute'),
    ('auditor', 'users:read'),
    ('auditor', 'roles:read'),
    ('auditor', 'permissions:read'),
    ('auditor', 'sessions:read'),
    ('auditor', 'audit:read')
)
INSERT INTO role_permissions (role_id, permission_id)
SELECT roles.id, permissions.id
FROM grants
JOIN roles ON roles.name = grants.role_name
JOIN permissions ON permissions.permission_key = grants.permission_key
ON CONFLICT (role_id, permission_id) DO NOTHING;
