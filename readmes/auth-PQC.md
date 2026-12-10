# 🔐 Quantum Auth API

**Post-Quantum Ready Authentication & Authorization System**

Uma API de autenticação e autorização administrativa desenvolvida com Bun, TypeScript e ElysiaJS, projetada com foco em segurança avançada, agilidade criptográfica e preparação para a transição à criptografia pós-quântica (PQC), seguindo os padrões publicados pelo **NIST (National Institute of Standards and Technology)**.

O projeto implementa uma arquitetura modular de autenticação, com autenticação de dois fatores (2FA), Access Token, Refresh Token, revogação de sessões, detecção de reutilização de tokens e controle de acesso baseado em funções (RBAC).

A arquitetura foi planejada para permitir a evolução dos algoritmos criptográficos sem acoplamento com as regras de negócio da aplicação.

---

## 🎯 Objetivos do projeto

- Desenvolver uma infraestrutura de autenticação administrativa segura.
- Implementar autenticação multifator (MFA/2FA).
- Utilizar Access Token e Refresh Token com renovação e revogação.
- Implementar Refresh Token Rotation e Reuse Detection.
- Implementar RBAC (Role-Based Access Control).
- Adotar algoritmos criptográficos modernos.
- Preparar a arquitetura para algoritmos pós-quânticos padronizados pelo NIST.
- Implementar Crypto Agility para facilitar a substituição de algoritmos criptográficos.
- Utilizar PostgreSQL para persistência e gerenciamento de sessões.
- Disponibilizar ambiente reproduzível com Docker.
- Documentar arquitetura, endpoints, segurança e decisões técnicas.

## 🧰 Tecnologias

| Tecnologia | Utilização |
|---|---|
| Bun 1.4.4 | Runtime JavaScript/TypeScript |
| TypeScript | Tipagem estática |
| ElysiaJS | Framework HTTP |
| PostgreSQL | Banco de dados relacional |
| Docker | Containerização |
| Docker Compose | Orquestração do ambiente |
| JOSE | Implementação de padrões JWT/JWS/JWE, conforme suporte do algoritmo |
| Argon2id | Hash de senhas |
| TOTP | Autenticação de dois fatores |
| OpenAPI | Documentação da API |

As bibliotecas criptográficas devem ser selecionadas considerando manutenção ativa, compatibilidade com Bun, auditorias, suporte aos algoritmos utilizados e maturidade de implementação.

## 🔐 Recursos de autenticação

### 1. Autenticação administrativa

Sistema de autenticação destinado ao gerenciamento de usuários administrativos.

Funcionalidades:

- Login administrativo.
- Hash seguro de senhas utilizando Argon2id.
- Autenticação de dois fatores (2FA).
- Verificação de credenciais.
- Bloqueio temporário contra tentativas excessivas.
- Recuperação de senha.
- Alteração de senha.
- Verificação de identidade.
- Encerramento de sessões.
- Registro de atividades administrativas.

### 2. Autenticação de dois fatores (2FA)

Implementação de uma segunda camada de autenticação utilizando TOTP.

Funcionalidades:

- Ativação e desativação do 2FA.
- Geração de segredo individual.
- Validação de códigos temporários.
- QR Code para aplicativos autenticadores.
- Recovery Codes.
- Proteção contra reutilização de códigos.
- Rate limiting para tentativas de validação.

### 3. Access Token

Token de curta duração utilizado para autenticar as requisições protegidas.

Características:

- Tempo de expiração reduzido.
- Assinatura digital.
- Identificação do usuário.
- Identificação da sessão.
- Identificador único do token (JTI).
- Validação de assinatura e expiração.
- Possibilidade de revogação individual.

### 4. Refresh Token

Token utilizado para renovar a autenticação sem exigir que o administrador informe novamente suas credenciais.

Funcionalidades:

- Refresh Token Rotation.
- Renovação de Access Token.
- Revogação individual.
- Revogação de todas as sessões.
- Detecção de reutilização de tokens.
- Identificação de famílias de tokens.
- Armazenamento seguro de hashes dos Refresh Tokens.
- Proteção contra replay attacks.

### 5. Revogação de tokens e sessões

Gerenciamento centralizado do ciclo de vida dos tokens.

- Revogação de Access Token.
- Revogação de Refresh Token.
- Revogação por sessão.
- Revogação de todas as sessões de um usuário.
- Lista de sessões ativas.
- Encerramento remoto de sessões.
- Detecção de comprometimento de tokens.

A revogação do Access Token pode utilizar uma estratégia de denylist por JTI ou validação do estado da sessão, conforme a política de segurança adotada.

### 6. RBAC — Role-Based Access Control

Controle de acesso baseado em funções e permissões.

Estrutura:

- Users
- Roles
- Permissions
- User Roles
- Role Permissions

Exemplos de funções:

| Role | Permissões |
|---|---|
| Super Admin | Acesso administrativo completo |
| Admin | Gerenciamento administrativo |
| Security Admin | Gerenciamento de segurança |
| Operator | Operações autorizadas |
| Auditor | Consulta de registros e auditoria |

As permissões devem ser verificadas no backend, independentemente das restrições implementadas no frontend.

---

## ⚛️ Criptografia pós-quântica (PQC)

O projeto adota como referência os padrões de criptografia pós-quântica publicados pelo NIST.

A arquitetura deve permitir a utilização e evolução dos algoritmos aprovados sem depender diretamente de uma implementação criptográfica específica.

### Padrões NIST

| Padrão | Algoritmo | Finalidade |
|---|---|---|
| FIPS 203 | ML-KEM | Estabelecimento de chaves |
| FIPS 204 | ML-DSA | Assinaturas digitais |
| FIPS 205 | SLH-DSA | Assinaturas digitais baseadas em hash |

### ML-KEM — FIPS 203

Mecanismo de encapsulamento de chaves baseado em reticulados.

Utilizado para estabelecer segredos compartilhados entre sistemas.

Conjuntos de parâmetros:

- ML-KEM-512
- ML-KEM-768
- ML-KEM-1024

### ML-DSA — FIPS 204

Algoritmo de assinatura digital baseado em reticulados.

Pode ser utilizado para validar a autenticidade e integridade de informações assinadas.

Conjuntos de parâmetros:

- ML-DSA-44
- ML-DSA-65
- ML-DSA-87

### SLH-DSA — FIPS 205

Algoritmo de assinatura digital baseado em funções hash, oferecendo uma abordagem criptográfica diferente da família ML-DSA.

Pode ser utilizado como alternativa para cenários que exigem diversidade criptográfica.

### Crypto Agility

A arquitetura não deve depender diretamente de algoritmos criptográficos dentro dos controllers ou services.

A implementação deve utilizar uma camada de abstração responsável por:

- Selecionar algoritmos criptográficos.
- Gerenciar versões de chaves.
- Assinar e verificar informações.
- Permitir rotação de chaves.
- Suportar múltiplos provedores criptográficos.
- Facilitar a migração entre algoritmos clássicos e pós-quânticos.
- Permitir estratégias híbridas durante a transição criptográfica.

**Importante:** a utilização de JWT e de bibliotecas JOSE convencionais não significa que o sistema já utiliza assinaturas pós-quânticas. A integração com ML-DSA exige suporte interoperável do formato de token, da biblioteca e dos componentes de validação. Até essa integração estar implementada e testada, o sistema deve identificar claramente os algoritmos clássicos utilizados.

---

## 🏗️ Arquitetura

O projeto utiliza separação de responsabilidades, com organização modular e baixo acoplamento.

Responsabilidades principais:

| Camada | Responsabilidade |
|---|---|
| Routes | Definição dos endpoints |
| Controllers | Tratamento das requisições |
| Services | Regras de negócio |
| Repositories | Acesso aos dados |
| Models | Estruturas e entidades |
| Schemas | Validação de entradas |
| Middlewares | Autenticação e autorização |
| Crypto | Abstração criptográfica |
| Security | Políticas de segurança |

### Estrutura de diretórios

```text
src/
├── config/
│   ├── env.ts
│   ├── database.ts
│   └── security.ts
│
├── modules/
│   ├── auth/
│   │   ├── auth.routes.ts
│   │   ├── auth.controller.ts
│   │   ├── auth.service.ts
│   │   ├── auth.repository.ts
│   │   └── auth.schemas.ts
│   │
│   ├── users/
│   ├── roles/
│   ├── permissions/
│   ├── sessions/
│   ├── tokens/
│   ├── mfa/
│   └── audit/
│
├── security/
│   ├── crypto/
│   │   ├── interfaces/
│   │   ├── providers/
│   │   ├── key-management/
│   │   └── crypto.service.ts
│   │
│   ├── password/
│   ├── jwt/
│   ├── middleware/
│   └── policies/
│
├── shared/
│   ├── errors/
│   ├── types/
│   ├── utils/
│   └── constants/
│
├── database/
│   ├── migrations/
│   └── seeds/
│
├── plugins/
│   ├── swagger.ts
│   └── security.ts
│
├── app.ts
└── index.ts

tests/
├── unit/
├── integration/
└── security/

docker/
├── Dockerfile
└── docker-compose.yml

docs/
├── architecture.md
├── authentication.md
├── authorization.md
├── cryptography.md
├── post-quantum.md
├── token-lifecycle.md
└── security.md

.env.example
.gitignore
package.json
tsconfig.json
README.md
```

---

## 🗄️ Banco de dados

PostgreSQL será utilizado para armazenar os dados de autenticação, autorização e gerenciamento de sessões.

Principais entidades:

- users
- roles
- permissions
- user_roles
- role_permissions
- sessions
- refresh_tokens
- revoked_tokens
- mfa_secrets
- recovery_codes
- audit_logs
- cryptographic_keys

As chaves privadas criptográficas não devem ser armazenadas diretamente no banco de dados sem proteção adequada. O gerenciamento de chaves deve ser isolado e preparado para integração com KMS ou HSM.

---

## 🔌 Principais endpoints

### Authentication

| Método | Endpoint | Descrição |
|---|---|---|
| POST | `/auth/login` | Autenticação administrativa |
| POST | `/auth/2fa/verify` | Verificação do segundo fator |
| POST | `/auth/refresh` | Renovação de tokens |
| POST | `/auth/logout` | Encerramento da sessão |
| POST | `/auth/logout-all` | Encerramento de todas as sessões |
| POST | `/auth/change-password` | Alteração de senha |
| POST | `/auth/forgot-password` | Recuperação de senha |
| POST | `/auth/reset-password` | Redefinição de senha |

### MFA

| Método | Endpoint | Descrição |
|---|---|---|
| POST | `/auth/2fa/setup` | Configuração do 2FA |
| POST | `/auth/2fa/enable` | Ativação do 2FA |
| POST | `/auth/2fa/disable` | Desativação do 2FA |
| POST | `/auth/2fa/recovery` | Recuperação de acesso |

### Sessions

| Método | Endpoint | Descrição |
|---|---|---|
| GET | `/admin/sessions` | Listagem de sessões |
| DELETE | `/admin/sessions/:id` | Revogação de sessão |
| DELETE | `/admin/sessions` | Revogação de todas as sessões |

### Administration / RBAC

| Método | Endpoint | Descrição |
|---|---|---|
| GET | `/admin/users` | Listagem de usuários |
| POST | `/admin/users` | Criação de usuário |
| GET | `/admin/roles` | Listagem de funções |
| POST | `/admin/roles` | Criação de função |
| GET | `/admin/permissions` | Listagem de permissões |

---

## 🐳 Docker

O projeto disponibiliza ambiente de desenvolvimento e execução utilizando Docker e Docker Compose.

Serviços previstos:

- API Bun/ElysiaJS.
- PostgreSQL.

Inicializar os serviços:

```bash
docker compose up -d
```

Verificar os containers:

```bash
docker compose ps
```

Visualizar logs:

```bash
docker compose logs -f
```

Encerrar os serviços:

```bash
docker compose down
```

---

## 🚀 Instalação

### Pré-requisitos

- Bun 1.4.4
- Docker
- Docker Compose
- Git

### Clonar o repositório

```bash
git clone <REPOSITORY_URL>
```

```bash
cd quantum-auth-api
```

### Instalar dependências

```bash
bun install
```

### Configurar variáveis de ambiente

```bash
cp .env.example .env
```

Configurar as credenciais do banco, segredos de autenticação e demais variáveis necessárias.

### Executar migrations

```bash
bun run db:migrate
```

### Executar em desenvolvimento

```bash
bun run dev
```

---

## ⚙️ Variáveis de ambiente

Exemplo de configuração:

```env
NODE_ENV=development
PORT=3000

DATABASE_URL=postgres://user:password@localhost:5432/quantum_auth

JWT_ISSUER=quantum-auth-api
JWT_AUDIENCE=quantum-admin

ACCESS_TOKEN_TTL=15m
REFRESH_TOKEN_TTL=7d

PASSWORD_HASH_ALGORITHM=argon2id

MFA_ENABLED=true

CRYPTO_PROVIDER=classical
CRYPTO_KEY_VERSION=v1
```

**Atenção:** valores de exemplo não devem ser utilizados em produção. Segredos, chaves privadas e credenciais devem ser fornecidos por um mecanismo seguro de gerenciamento de segredos.

---

## 🛡️ Segurança

O projeto considera as seguintes práticas:

- Argon2id para armazenamento de senhas.
- MFA para autenticação administrativa.
- Tokens com tempo de vida limitado.
- Refresh Token Rotation.
- Refresh Token Reuse Detection.
- Revogação de sessões.
- RBAC no backend.
- Rate limiting.
- Proteção contra brute force.
- Validação de entrada.
- Proteção contra replay attacks.
- Logs de auditoria.
- Gerenciamento e rotação de chaves.
- Separação entre dados sensíveis e dados públicos.
- TLS para comunicação.
- Configuração segura de CORS.
- Proteção de segredos e variáveis de ambiente.

A segurança criptográfica deve ser avaliada considerando também as bibliotecas utilizadas, suas implementações, gerenciamento de chaves e configuração de infraestrutura.

---

## 🧪 Testes

O projeto deve contemplar:

- Testes unitários.
- Testes de integração.
- Testes de autenticação.
- Testes de autorização RBAC.
- Testes de renovação de tokens.
- Testes de revogação.
- Testes de reutilização de Refresh Token.
- Testes de MFA.
- Testes de rotação de chaves.
- Testes de interoperabilidade criptográfica.
- Testes de segurança dos provedores PQC.

---

## 📚 Documentação

A documentação técnica será organizada em:

| Documento | Conteúdo |
|---|---|
| architecture.md | Arquitetura e responsabilidades |
| authentication.md | Fluxos de autenticação |
| authorization.md | RBAC e permissões |
| cryptography.md | Implementação criptográfica |
| post-quantum.md | Padrões NIST e migração PQC |
| token-lifecycle.md | Ciclo de vida dos tokens |
| security.md | Políticas e controles de segurança |

---

## 📋 Roadmap

- [ ] Configuração inicial Bun 1.4.4 + ElysiaJS.
- [ ] Configuração PostgreSQL.
- [ ] Containerização com Docker.
- [ ] Cadastro e gerenciamento de administradores.
- [ ] Login administrativo.
- [ ] Hash de senhas com Argon2id.
- [ ] Autenticação de dois fatores (2FA).
- [ ] Access Token e Refresh Token.
- [ ] Refresh Token Rotation.
- [ ] Refresh Token Reuse Detection.
- [ ] Revogação de Access Token.
- [ ] Revogação de Refresh Token.
- [ ] Gerenciamento de sessões.
- [ ] RBAC.
- [ ] Auditoria de eventos.
- [ ] Rate limiting e proteção contra brute force.
- [ ] Crypto Agility.
- [ ] Abstração de provedores criptográficos.
- [ ] Integração com ML-KEM (FIPS 203).
- [ ] Integração com ML-DSA (FIPS 204).
- [ ] Avaliação de SLH-DSA (FIPS 205).
- [ ] Estratégia de migração híbrida.
- [ ] Testes de interoperabilidade pós-quântica.
- [ ] Documentação técnica completa.

---

## 📖 Referências oficiais

**NIST — Post-Quantum Cryptography**

- [NIST Post-Quantum Cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [FIPS 205 — SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)

**Tecnologias**

- [Bun Documentation](https://bun.sh/docs)
- [ElysiaJS Documentation](https://elysiajs.com/)
- [PostgreSQL Documentation](https://www.postgresql.org/docs/)
- [Docker Documentation](https://docs.docker.com/)
- [JOSE Documentation](https://github.com/panva/jose)

---

## ⚠️ Status do projeto

**Em desenvolvimento.**

Este projeto tem como objetivo construir uma infraestrutura de autenticação administrativa com arquitetura preparada para criptografia pós-quântica, seguindo os padrões NIST.

A conformidade com os padrões criptográficos, a interoperabilidade e a resistência pós-quântica dependem da implementação efetiva, dos provedores utilizados e da validação técnica de cada componente.

---

**Quantum Auth API — Secure Today, Prepared for the Quantum Era.**