export interface PermissionLookup {
  userHasPermission(userId: string, permissionKey: string): Promise<boolean>;
}

export class AuthorizationDeniedError extends Error {
  constructor() {
    super("Access denied");
    this.name = "AuthorizationDeniedError";
  }
}

export class AuthorizationService {
  constructor(private readonly repository: PermissionLookup) {}

  hasPermission(userId: string, permissionKey: string): Promise<boolean> {
    return this.repository.userHasPermission(userId, permissionKey);
  }

  async requirePermission(
    userId: string,
    permissionKey: string,
  ): Promise<void> {
    if (!(await this.hasPermission(userId, permissionKey))) {
      throw new AuthorizationDeniedError();
    }
  }
}
