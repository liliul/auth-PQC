import type { Sql } from "postgres";

export class AuthorizationRepository {
  constructor(private readonly database: Sql) {}

  async userHasPermission(
    userId: string,
    permissionKey: string,
  ): Promise<boolean> {
    const [result] = await this.database<{ allowed: boolean }[]>`
      SELECT EXISTS (
        SELECT 1
        FROM users
        JOIN user_roles ON user_roles.user_id = users.id
        JOIN role_permissions ON role_permissions.role_id = user_roles.role_id
        JOIN permissions ON permissions.id = role_permissions.permission_id
        WHERE users.id = ${userId}::uuid
          AND users.is_active = true
          AND permissions.permission_key = ${permissionKey}
      ) AS allowed
    `;

    return result?.allowed ?? false;
  }
}
