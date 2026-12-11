import type { VerifiedAccessToken } from "../../security/jwt/access-token.service";

export interface AccessTokenAuthenticator {
  authenticateAccessToken(token: string): Promise<VerifiedAccessToken>;
}

export interface PermissionAuthorizer {
  requirePermission(userId: string, permissionKey: string): Promise<void>;
}

export type AuthorizedIdentity = VerifiedAccessToken;

export function createBearerIdentityGuard(
  sessionAuthentication: AccessTokenAuthenticator,
  authorization: PermissionAuthorizer,
  permissionKey: string,
) {
  return async (context: {
    headers: Record<string, string | undefined>;
    set: { status?: number | string };
  }): Promise<{ identity: AuthorizedIdentity } | void> => {
    const authorizationHeader =
      context.headers.authorization ?? context.headers.Authorization;
    const match = /^Bearer ([^\s]+)$/i.exec(authorizationHeader ?? "");

    if (!match) {
      context.set.status = 401;
      return;
    }

    let identity: VerifiedAccessToken;
    try {
      identity = await sessionAuthentication.authenticateAccessToken(match[1]!);
    } catch {
      context.set.status = 401;
      return;
    }

    try {
      await authorization.requirePermission(identity.userId, permissionKey);
    } catch {
      context.set.status = 403;
      return;
    }

    return { identity };
  };
}
