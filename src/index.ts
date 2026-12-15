import { createApp } from "./app";
import { getEnvironment } from "./config/env";
import { createDatabaseClient } from "./database/client";
import { FixedWindowRateLimiter } from "./security/rate-limit/rate-limiter";
import { UsersRepository } from "./modules/users/users.repository";
import { UsersService } from "./modules/users/users.service";
import { PasswordService } from "./modules/password/password.service";
import { AuthenticationService } from "./modules/auth/authentication.service";
import { SessionsRepository } from "./modules/sessions/sessions.repository";
import { SessionAuthenticationService } from "./modules/auth/session-authentication.service";
import { getJwtConfiguration } from "./config/jwt";
import { AccessTokenService } from "./security/jwt/access-token.service";
import { RefreshTokenRepository } from "./modules/tokens/refresh-token.repository";
import { RefreshTokenService } from "./modules/tokens/refresh-token.service";
import { MfaRepository } from "./modules/mfa/mfa.repository";
import { MfaService } from "./modules/mfa/mfa.service";
import { AuditRepository } from "./modules/audit/audit.repository";
import { AuditService } from "./modules/audit/audit.service";
import { AuthorizationRepository } from "./modules/authorization/authorization.repository";
import { AuthorizationService } from "./modules/authorization/authorization.service";
import { RolesRepository } from "./modules/roles/roles.repository";
import { PasswordResetRepository } from "./modules/password/password-reset.repository";
import { PasswordResetService } from "./modules/password/password-reset.service";
import { CryptoKeyRecordRepository } from "./security/crypto/key-management/key-record.repository";
import { KeyRegistrationService } from "./security/crypto/key-management/key-registration.service";
import { CryptoService } from "./security/crypto/crypto.service";
import { EnvironmentKeyStore } from "./security/crypto/key-management/key-store";
import { MlDsaProvider } from "./security/crypto/providers/ml-dsa.provider";

const env = getEnvironment();
const database = createDatabaseClient(env.DATABASE_URL);
const rateLimiter = new FixedWindowRateLimiter(
  env.AUTH_RATE_LIMIT_MAX_REQUESTS,
  env.AUTH_RATE_LIMIT_WINDOW_SECONDS,
);
const users = new UsersRepository(database);
const passwords = new PasswordService();
const credentials = await AuthenticationService.create(users, passwords, {
  maximumFailedAttempts: env.AUTH_MAX_FAILED_ATTEMPTS,
  lockoutSeconds: env.AUTH_LOCKOUT_SECONDS,
});
const sessions = new SessionsRepository(database);
const accessTokens = new AccessTokenService(getJwtConfiguration());
const refreshTokens = new RefreshTokenService(
  new RefreshTokenRepository(database),
);
const mfa = new MfaService(new MfaRepository(database));
const authentication = new SessionAuthenticationService(
  credentials,
  sessions,
  accessTokens,
  refreshTokens,
  env.REFRESH_TOKEN_TTL_SECONDS,
  mfa,
);

const mfaRoutes = {
  authenticateAccessToken: (token: string) =>
    authentication.authenticateAccessToken(token),
  setup: (userId: string, email: string) => mfa.setup(userId, email),
  enable: (userId: string, code: string) => mfa.enable(userId, code),
  disable: (userId: string) => mfa.disable(userId),
  verifyTotp: (userId: string, code: string) =>
    mfa.verifyTotp(userId, code),
  verifyRecoveryCode: (userId: string, code: string) =>
    mfa.verifyRecoveryCode(userId, code),
  findEmailById: (userId: string) => users.findEmailById(userId),
  verifyMfa: (challengeId: string, code: string, useRecoveryCode: boolean) =>
    authentication.verifyMfa(challengeId, code, useRecoveryCode),
};
const audit = new AuditService(new AuditRepository(database));
const authorization = new AuthorizationService(
  new AuthorizationRepository(database),
);
const auditRoutes = {
  authenticateAccessToken: (token: string) =>
    authentication.authenticateAccessToken(token),
  requireAuditPermission: (userId: string) =>
    authorization.requirePermission(userId, "audit:read"),
  list: (limit?: number, offset?: number) => audit.list(limit, offset),
};
const adminRoutes = {
  authenticateAccessToken: (token: string) =>
    authentication.authenticateAccessToken(token),
  requirePermission: (userId: string, permission: string) =>
    authorization.requirePermission(userId, permission),
  listUsers: (limit: number, offset: number) => users.list(limit, offset),
  createUser: (email: string, password: string) =>
    new UsersService(users, passwords).create(email, password),
  setUserActive: (userId: string, isActive: boolean) =>
    users.setActive(userId, isActive),
  listSessions: (limit: number, offset: number) =>
    sessions.list(limit, offset),
  revokeSession: (sessionId: string) => sessions.revokeById(sessionId),
  assignRole: (userId: string, roleId: string) =>
    users.assignRole(userId, roleId),
  removeRole: (userId: string, roleId: string) =>
    users.removeRole(userId, roleId),
  revokeAllSessions: (userId: string) =>
    sessions.revokeAllForUser(userId),
};
const rolesRepository = new RolesRepository(database);
const rolesRoutes = {
  authenticateAccessToken: (token: string) =>
    authentication.authenticateAccessToken(token),
  requirePermission: (userId: string, permission: string) =>
    authorization.requirePermission(userId, permission),
  listRoles: (limit: number, offset: number) =>
    rolesRepository.listRoles(limit, offset),
  createRole: (name: string, description: string | null) =>
    rolesRepository.createRole(name, description),
  listPermissions: (limit: number, offset: number) =>
    rolesRepository.listPermissions(limit, offset),
  createPermission: (permissionKey: string, description: string | null) =>
    rolesRepository.createPermission(permissionKey, description),
  assignPermission: (roleId: string, permissionId: string) =>
    rolesRepository.assignPermission(roleId, permissionId),
  removePermission: (roleId: string, permissionId: string) =>
    rolesRepository.removePermission(roleId, permissionId),
};
const passwordReset = new PasswordResetService(
  new PasswordResetRepository(database),
  passwords,
);
const crypto = new CryptoService();
const cryptoKeyRecords = new KeyRegistrationService(
  new CryptoKeyRecordRepository(database),
);
if (env.CRYPTO_MODE === "pqc-only") {
  throw new Error(
    "CRYPTO_MODE=pqc-only is not available: no interoperable PQC JOSE/JWT provider",
  );
}

if (env.CRYPTO_MODE === "hybrid") {
  if (env.CRYPTO_PROVIDER !== "ml-dsa") {
    throw new Error(
      "Hybrid mode requires CRYPTO_PROVIDER=ml-dsa",
    );
  }
  const classicalKeyStore = new EnvironmentKeyStore(
    getJwtConfiguration().secret,
  );
  const classicalKey = classicalKeyStore.getKey(env.CRYPTO_KEY_VERSION);
  const mlDsaProvider = new MlDsaProvider("ml-dsa-44");
  const mlDsaKeySet = mlDsaProvider.generateKeySet(
    `ml-dsa-v${env.CRYPTO_KEY_VERSION}`,
    env.CRYPTO_KEY_VERSION,
  );
  await crypto.createHybridSigner(
    {
      keyId: classicalKey.keyId,
      keyVersion: classicalKey.keyVersion,
      publicKey: null,
      privateKey: classicalKey.privateKey,
    },
    mlDsaKeySet,
  );
  await cryptoKeyRecords.register({
    keyId: classicalKey.keyId,
    keyVersion: classicalKey.keyVersion,
    provider: "classical",
    mode: "hybrid",
    publicKeyRef: null,
  });
  await cryptoKeyRecords.register({
    keyId: `ml-dsa-v${env.CRYPTO_KEY_VERSION}`,
    keyVersion: env.CRYPTO_KEY_VERSION,
    provider: "ml-dsa",
    mode: "hybrid",
    publicKeyRef: `memory://ml-dsa/v${env.CRYPTO_KEY_VERSION}/public-key`,
  });
} else {
  const cryptoKeyStore = new EnvironmentKeyStore(
    getJwtConfiguration().secret,
  );
  const cryptoKey = cryptoKeyStore.getKey(env.CRYPTO_KEY_VERSION);
  await crypto.createSigner("classical", {
    keyId: cryptoKey.keyId,
    keyVersion: cryptoKey.keyVersion,
    publicKey: null,
    privateKey: cryptoKey.privateKey,
  });
  await cryptoKeyRecords.register({
    keyId: cryptoKey.keyId,
    keyVersion: cryptoKey.keyVersion,
    provider: "classical",
    mode: "classical-only",
    publicKeyRef: null,
  });
}
const passwordRoutes = {
  authenticateAccessToken: (token: string) =>
    authentication.authenticateAccessToken(token),
  findCredentialById: (userId: string) =>
    users.findCredentialById(userId),
  changePassword: (
    userId: string,
    currentPasswordHash: string,
    currentPassword: string,
    newPassword: string,
  ) =>
    passwordReset.changePassword(
      userId,
      currentPasswordHash,
      currentPassword,
      newPassword,
    ),
  forgotPassword: (email: string) => passwordReset.forgotPassword(email),
  resetPassword: (token: string, newPassword: string) =>
    passwordReset.resetPassword(token, newPassword),
};

const app = createApp(
  async () => {
    await database`SELECT 1`;
  },
  rateLimiter,
  authentication,
  authentication,
  mfaRoutes,
  auditRoutes,
  audit,
  adminRoutes,
  rolesRoutes,
  passwordRoutes,
  {
    provider: env.CRYPTO_PROVIDER,
    algorithm: crypto.getAlgorithm(env.CRYPTO_PROVIDER),
    mode: env.CRYPTO_MODE,
    mlKem: "unavailable",
    slhDsa: "unavailable",
  },
);

app.listen({
  hostname: "0.0.0.0",
  port: env.PORT,
});

console.log(`Api auth Pos Quantica rodando na porta: http://localhost:${env.PORT}`);
