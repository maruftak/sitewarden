/**
 * Better Auth tables (users, sessions, accounts, verifications) plus the
 * two-factor and passkey plugin tables. Shapes match better-auth 1.7.7
 * getAuthTables(); keys of AUTH_SCHEMA are Better Auth model names.
 *
 * Platform-level identity, not tenant data: reached only through the auth
 * adapter and the narrow accessors in index.ts.
 */
import { index, integer, primaryKey, sqliteTable, text } from "drizzle-orm/sqlite-core";

const date = (name: string) => integer(name, { mode: "timestamp_ms" });
const bool = (name: string) => integer(name, { mode: "boolean" });

export const user = sqliteTable("users", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  email: text("email").notNull().unique(),
  emailVerified: bool("email_verified").notNull().default(false),
  image: text("image"),
  twoFactorEnabled: bool("two_factor_enabled").default(false),
  createdAt: date("created_at").notNull(),
  updatedAt: date("updated_at").notNull(),
});

export const session = sqliteTable(
  "sessions",
  {
    id: text("id").primaryKey(),
    token: text("token").notNull().unique(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    expiresAt: date("expires_at").notNull(),
    ipAddress: text("ip_address"),
    userAgent: text("user_agent"),
    /** Set when this session passed a second factor (TOTP, backup code or passkey sign-in). */
    mfaVerifiedAt: date("mfa_verified_at"),
    /** Set when the "add a passkey" prompt was shown, skipped or made moot on this session. */
    passkeyPromptAt: date("passkey_prompt_at"),
    createdAt: date("created_at").notNull(),
    updatedAt: date("updated_at").notNull(),
  },
  (t) => [index("sessions_user").on(t.userId)],
);

export const account = sqliteTable(
  "accounts",
  {
    id: text("id").primaryKey(),
    accountId: text("account_id").notNull(),
    providerId: text("provider_id").notNull(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    accessToken: text("access_token"),
    refreshToken: text("refresh_token"),
    idToken: text("id_token"),
    accessTokenExpiresAt: date("access_token_expires_at"),
    refreshTokenExpiresAt: date("refresh_token_expires_at"),
    scope: text("scope"),
    password: text("password"),
    createdAt: date("created_at").notNull(),
    updatedAt: date("updated_at").notNull(),
  },
  (t) => [index("accounts_user").on(t.userId)],
);

export const verification = sqliteTable(
  "verifications",
  {
    id: text("id").primaryKey(),
    identifier: text("identifier").notNull(),
    value: text("value").notNull(),
    expiresAt: date("expires_at").notNull(),
    createdAt: date("created_at").notNull(),
    updatedAt: date("updated_at").notNull(),
  },
  (t) => [index("verifications_identifier").on(t.identifier)],
);

export const twoFactor = sqliteTable(
  "two_factors",
  {
    id: text("id").primaryKey(),
    /** Encrypted by Better Auth with BETTER_AUTH_SECRET. */
    secret: text("secret").notNull(),
    backupCodes: text("backup_codes").notNull(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    verified: bool("verified").default(false),
    failedVerificationCount: integer("failed_verification_count").default(0),
    lockedUntil: date("locked_until"),
  },
  (t) => [index("two_factors_user").on(t.userId)],
);

export const passkey = sqliteTable(
  "passkeys",
  {
    id: text("id").primaryKey(),
    name: text("name"),
    publicKey: text("public_key").notNull(),
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    credentialID: text("credential_id").notNull(),
    counter: integer("counter").notNull(),
    deviceType: text("device_type").notNull(),
    backedUp: bool("backed_up").notNull(),
    transports: text("transports"),
    aaguid: text("aaguid"),
    createdAt: date("created_at"),
  },
  (t) => [index("passkeys_user").on(t.userId), index("passkeys_credential").on(t.credentialID)],
);

/**
 * Our own one-time recovery codes (ADR 0007). Only SHA-256 hashes are stored;
 * the set is replaced whole on regeneration. Not a Better Auth model.
 */
export const backupCodes = sqliteTable(
  "backup_codes",
  {
    userId: text("user_id")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    codeHash: text("code_hash").notNull(),
    usedAt: integer("used_at"),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [primaryKey({ columns: [t.userId, t.codeHash] })],
);

export const AUTH_SCHEMA = { user, session, account, verification, twoFactor, passkey } as const;
