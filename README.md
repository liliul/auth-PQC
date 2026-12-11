# Quantum Auth API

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
- Middleware Bearer com autenticacao de sessao e autorizacao por permissao
- Persistencia e criacao interna de usuarios
- Verificacao de credenciais, contas ativas/bloqueadas e sinalizacao de MFA
- Bloqueio temporario apos tentativas invalidas (5 tentativas, 15 minutos por padrao)
- Rate limiting configurado para rotas `/auth/*` (10 requisicoes por minuto por padrao)
- Endpoint de prontidao da API e do banco

Ainda nao ha rotas de autenticacao. O limitador sera aplicado quando forem adicionadas; ele usa o IP do socket, ignora `X-Forwarded-For` e e local ao processo. Configure a rede/proxy para preservar o IP real e use armazenamento compartilhado antes de executar varias instancias. O JWT usa assinatura classica HS256 e nao e pos-quantico. O servico de sessao ja valida o estado do token no banco, mas ainda nao foi conectado a uma rota protegida. Antes de integrar tokens, configure `JWT_SECRET` com pelo menos 32 bytes aleatorios (por exemplo, `openssl rand -hex 32`). Enforcement de MFA, RBAC nas rotas, auditoria e criptografia ficam para etapas posteriores. A criacao de usuarios nao esta exposta por endpoint; isso aguarda autenticacao e autorizacao para evitar cadastro publico ou atribuicao de privilegios sem controle.

## Executar

```bash
bun install
cp .env.example .env
docker compose up -d postgres
bun run db:migrate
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
bun run test
bun run typecheck
```

As migrations SQL ficam em `src/database/migrations` e sao aplicadas em ordem, com o historico registrado em `schema_migrations`. O comando pode ser repetido sem reaplicar migrations ja registradas.
