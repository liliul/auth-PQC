# Quantum Auth API

API administrativa de autenticacao preparada para evolucao em autenticacao pos-quantica.

## Estado atual

Etapas implementadas:

- Bun 1.4.4
- TypeScript
- ElysiaJS
- Configuracao de ambiente
- Conexao PostgreSQL com pool
- Endpoint de prontidao da API e do banco

Os schemas/migrations, autenticacao, MFA, tokens, RBAC e criptografia serao implementados em etapas posteriores.

## Executar

```bash
bun install
cp .env.example .env
docker compose up -d postgres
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
bun run test
bun run typecheck
```
