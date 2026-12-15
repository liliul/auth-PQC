# Auth Pos Quântica API

API administrativa de autenticacao preparada para evolucao em autenticacao pos-quantica.

## Estado atual

Etapas implementadas:

- Bun 1.4.4
- TypeScript
- ElysiaJS
- Configuracao de ambiente
- Conexao PostgreSQL com pool
- Schema inicial e migrations versionadas
- Funcoes e permissoes administrativas predefinidas
- Servico para verificar permissao RBAC no backend
- Servico de hash e verificacao de senhas com Argon2id
- Servico de emissao e verificacao de Access Tokens JWT
- Sessao persistida alinhada ao tempo de vida do Access Token
- Refresh Tokens com rotation, familias e deteccao de reutilizacao
- Middleware Bearer com autenticacao de sessao e autorizacao por permissao
- Endpoints POST `/auth/login` e POST `/auth/logout`
- Endpoint POST `/auth/refresh`
- Endpoint POST `/auth/logout-all`
- Endpoint administrativo DELETE `/admin/sessions` revoga todas as sessoes de um usuario
- Endpoints de senha POST `/auth/change-password`, `/auth/forgot-password` e `/auth/reset-password`
- Endpoints administrativos GET/POST `/admin/users`, PATCH `/admin/users/:id`, GET `/admin/sessions` e DELETE `/admin/sessions/:id`
- Endpoints administrativos PUT/DELETE `/admin/users/:id/roles/:roleId`
- Endpoints administrativos GET/POST `/admin/roles`, GET/POST `/admin/permissions` e associacao/remocao de permissoes em `/admin/roles/:roleId/permissions/:permissionId`
- Endpoints MFA POST `/auth/2fa/setup`, `/auth/2fa/enable`, `/auth/2fa/verify`, `/auth/2fa/disable` e `/auth/2fa/recovery`
- Persistencia e criacao interna de usuarios
- Verificacao de credenciais, contas ativas/bloqueadas e sinalizacao de MFA
- Setup TOTP, QR Code, replay protection e Recovery Codes com hashes
- Registro persistente de eventos administrativos em audit_logs
- Eventos automaticos de login, logout, refresh e MFA em audit_logs
- Endpoint protegido GET `/admin/audit` com permissao `audit:read`
- Bloqueio temporario apos tentativas invalidas (5 tentativas, 15 minutos por padrao)
- Rate limiting configurado para rotas `/auth/*` (10 requisicoes por minuto por padrao)
- Endpoint de prontidao da API e do banco
- Documentacao OpenAPI/Swagger em `/openapi` e especificacao em `/openapi/json`
- Base de Crypto Agility com provedor classico explicito e provedores PQC explicitamente nao suportados
- Provedor experimental ML-DSA-44 real no runtime; nao integrado ao formato JOSE/JWT
- Estrategia hybrid exige tanto HMAC-SHA256 quanto ML-DSA-44; pqc-only bloqueado ate haver JOSE/JWT interoperavel
- Metadados de versoes de chaves persistidos em cryptographic_keys; material privado nao entra no banco
- Plano persistente de migracao crypto: classical-only -> hybrid -> pqc-only
- ML-KEM detectado no runtime, mas encapsulacao/decapsulacao bloqueadas explicitamente ate o runtime expor os metodos interoperaveis
- SLH-DSA marcado como indisponivel ate existir suporte verificavel no runtime ou por um provider auditado

As rotas `/auth/login`, `/auth/refresh` e `/auth/logout` estao implementadas. O limitador usa o IP do socket, ignora `X-Forwarded-For` e e local ao processo. Configure a rede/proxy para preservar o IP real e use armazenamento compartilhado antes de executar varias instancias. O JWT usa assinatura classica HS256 e nao e pos-quantico. Antes de executar em producao, configure `JWT_SECRET` com pelo menos 32 bytes aleatorios (por exemplo, `openssl rand -hex 32`). Login com MFA ativado retorna `401` informando que o segundo fator e necessario. Refresh token reuse revoga a sessao e a familia inteira. Enforcement completo de MFA, RBAC nas rotas, auditoria e criptografia PQC ficam para etapas posteriores. A criacao de usuarios nao esta exposta por endpoint; isso aguarda autorizacao administrativa.

## Executar

```bash
bun install
cp .env.example .env
docker compose up -d postgres
bun run db:migrate
BOOTSTRAP_SUPER_ADMIN_EMAIL=admin@example.com \
BOOTSTRAP_SUPER_ADMIN_PASSWORD='a-strong-bootstrap-password' \
bun run db:seed-super-admin
bun run dev
```

O `DATABASE_URL` do `.env.example` corresponde ao PostgreSQL local do Compose. A senha configurada no Compose e somente para desenvolvimento local; use um mecanismo de secrets em ambientes compartilhados ou producao.

Endpoints:

- `GET /` - informacoes basicas da API
- `GET /health` - liveness da API
- `GET /health/ready` - prontidao da API e conexao com PostgreSQL

## Comandos

```bash
bun run dev
bun run start
bun run db:migrate
bun run db:seed-super-admin
bun run test
bun run typecheck
```

As migrations SQL ficam em `src/database/migrations` e sao aplicadas em ordem, com o historico registrado em `schema_migrations`. O comando pode ser repetido sem reaplicar migrations ja registradas.
