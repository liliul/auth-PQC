import { getEnvironment } from "../config/env";
import { createDatabaseClient } from "./client";
import { PasswordService } from "../modules/password/password.service";

const env = getEnvironment();

if (
  !env.BOOTSTRAP_SUPER_ADMIN_EMAIL ||
  !env.BOOTSTRAP_SUPER_ADMIN_PASSWORD
) {
  throw new Error(
    "BOOTSTRAP_SUPER_ADMIN_EMAIL and BOOTSTRAP_SUPER_ADMIN_PASSWORD must be configured",
  );
}

if (
  env.BOOTSTRAP_SUPER_ADMIN_PASSWORD.length < 12 ||
  env.BOOTSTRAP_SUPER_ADMIN_PASSWORD.length > 1024
) {
  throw new Error(
    "BOOTSTRAP_SUPER_ADMIN_PASSWORD must be between 12 and 1024 characters",
  );
}

const email = env.BOOTSTRAP_SUPER_ADMIN_EMAIL.trim().toLowerCase();
if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
  throw new Error("BOOTSTRAP_SUPER_ADMIN_EMAIL must be a valid email");
}

const database = createDatabaseClient(env.DATABASE_URL);

try {
  const passwords = new PasswordService();
  const passwordHash = await passwords.hash(
    env.BOOTSTRAP_SUPER_ADMIN_PASSWORD,
  );

  const [role] = await database`
    SELECT id
    FROM roles
    WHERE name = 'super_admin'
  `;
  if (!role) {
    throw new Error(
      "super_admin role is missing; run db:migrate before db:seed-super-admin",
    );
  }

  await database.begin(async (transaction) => {
    const [existing] = await transaction`
      SELECT id
      FROM users
      WHERE lower(email) = ${email}
    `;

    let userId: string;
    if (existing) {
      userId = existing.id;
      await transaction`
        UPDATE users
        SET
          password_hash = ${passwordHash},
          is_active = true,
          failed_login_attempts = 0,
          locked_until = NULL,
          password_changed_at = now(),
          updated_at = now()
        WHERE id = ${userId}::uuid
      `;
    } else {
      const [created] = await transaction`
        INSERT INTO users (email, password_hash)
        VALUES (${email}, ${passwordHash})
        RETURNING id
      `;
      if (!created) {
        throw new Error("Super admin insert did not return a row");
      }
      userId = created.id;
    }

    await transaction`
      INSERT INTO user_roles (user_id, role_id)
      VALUES (${userId}::uuid, ${role.id}::uuid)
      ON CONFLICT (user_id, role_id) DO NOTHING
    `;
  });

  console.log(`Super admin is ready: ${email}`);
} finally {
  await database.end();
}
