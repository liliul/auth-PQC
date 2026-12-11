import { Elysia, t } from "elysia";
import {
  InvalidRefreshTokenError,
  RefreshTokenReuseError,
} from "./refresh-token.service";

export interface RefreshRoutes {
  refresh(refreshToken: string): Promise<{
    accessToken: string;
    tokenType: "Bearer";
    expiresAt: Date;
    refreshToken: string;
    refreshTokenExpiresAt: Date;
  }>;
}

export function createRefreshRoutes(authentication: RefreshRoutes) {
  return new Elysia({ name: "refresh-routes" }).post(
    "/auth/refresh",
    async ({ body, set }) => {
      try {
        return await authentication.refresh(body.refreshToken);
      } catch (error) {
        if (
          error instanceof InvalidRefreshTokenError ||
          error instanceof RefreshTokenReuseError
        ) {
          set.status = 401;
          return { error: "Invalid or reused refresh token" };
        }
        throw error;
      }
    },
    {
      body: t.Object({
        refreshToken: t.String({ minLength: 43, maxLength: 512 }),
      }),
    },
  );
}
