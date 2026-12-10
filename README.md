# Quantum Auth API

API administrativa de autenticacao preparada para evolucao em autenticacao pos-quantica.

## Estado atual

Primeira etapa implementada:

- Bun 1.4.4
- TypeScript
- ElysiaJS
- Configuracao de ambiente
- Endpoint de status da API
- Testes base

Os modulos de banco de dados, autenticao, MFA, tokens, RBAC e criptografia serao implementados em etapas posteriores.

## Executar

```bash
bun install
cp .env.example .env
bun run dev
```

Endpoints:

- `GET /` - informacoes basicas da API
- `GET /health` - status de disponibilidade

## Comandos

```bash
bun run dev
bun run start
bun run test
bun run typecheck
```
