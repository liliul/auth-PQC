import type { Sql } from "postgres";

export type RoleRecord = {
  id: string;
  name: string;
  description: string | null;
  createdAt: Date;
};

export type PermissionRecord = {
  id: string;
  permissionKey: string;
  description: string | null;
  createdAt: Date;
};

export class RolesRepository {
  constructor(private readonly database: Sql) {}

  async listRoles(limit = 100, offset = 0): Promise<RoleRecord[]> {
    const rows = await this.database<
      {
        id: string;
        name: string;
        description: string | null;
        created_at: Date;
      }[]
    >`
      SELECT id, name, description, created_at
      FROM roles
      ORDER BY name ASC
      LIMIT ${limit}
      OFFSET ${offset}
    `;
    return rows.map((row) => ({
      id: row.id,
      name: row.name,
      description: row.description,
      createdAt: row.created_at,
    }));
  }

  async createRole(
    name: string,
    description: string | null,
  ): Promise<RoleRecord> {
    const [row] = await this.database<
      {
        id: string;
        name: string;
        description: string | null;
        created_at: Date;
      }[]
    >`
      INSERT INTO roles (name, description)
      VALUES (${name.trim()}, ${description?.trim() || null})
      RETURNING id, name, description, created_at
    `;
    if (!row) {
      throw new Error("Role insert did not return a row");
    }
    return {
      id: row.id,
      name: row.name,
      description: row.description,
      createdAt: row.created_at,
    };
  }

  async listPermissions(
    limit = 100,
    offset = 0,
  ): Promise<PermissionRecord[]> {
    const rows = await this.database<
      {
        id: string;
        permission_key: string;
        description: string | null;
        created_at: Date;
      }[]
    >`
      SELECT id, permission_key, description, created_at
      FROM permissions
      ORDER BY permission_key ASC
      LIMIT ${limit}
      OFFSET ${offset}
    `;
    return rows.map((row) => ({
      id: row.id,
      permissionKey: row.permission_key,
      description: row.description,
      createdAt: row.created_at,
    }));
  }

  async createPermission(
    permissionKey: string,
    description: string | null,
  ): Promise<PermissionRecord> {
    const [row] = await this.database<
      {
        id: string;
        permission_key: string;
        description: string | null;
        created_at: Date;
      }[]
    >`
      INSERT INTO permissions (permission_key, description)
      VALUES (${permissionKey.trim()}, ${description?.trim() || null})
      RETURNING id, permission_key, description, created_at
    `;
    if (!row) {
      throw new Error("Permission insert did not return a row");
    }
    return {
      id: row.id,
      permissionKey: row.permission_key,
      description: row.description,
      createdAt: row.created_at,
    };
  }

  async assignPermission(
    roleId: string,
    permissionId: string,
  ): Promise<boolean> {
    const rows = await this.database`
      INSERT INTO role_permissions (role_id, permission_id)
      VALUES (${roleId}::uuid, ${permissionId}::uuid)
      ON CONFLICT (role_id, permission_id) DO NOTHING
      RETURNING role_id
    `;
    return rows.length === 1;
  }

  async removePermission(
    roleId: string,
    permissionId: string,
  ): Promise<boolean> {
    const rows = await this.database`
      DELETE FROM role_permissions
      WHERE role_id = ${roleId}::uuid
        AND permission_id = ${permissionId}::uuid
      RETURNING role_id
    `;
    return rows.length === 1;
  }
}
