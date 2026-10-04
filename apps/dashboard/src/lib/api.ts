/** Typed client for the same-origin API (SPEC §5). Adds the CSRF token to unsafe methods. */
export class ApiError extends Error {
  override name = "ApiError";
  constructor(
    readonly status: number,
    message: string,
    readonly code?: string,
  ) {
    super(message);
  }
}

let csrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

export async function api<T>(
  path: string,
  init: { method?: string; body?: unknown } = {},
): Promise<T> {
  const method = init.method ?? (init.body === undefined ? "GET" : "POST");
  const headers: Record<string, string> = { accept: "application/json" };
  if (init.body !== undefined) headers["content-type"] = "application/json";
  if (method !== "GET" && csrfToken) headers["x-csrf-token"] = csrfToken;
  const res = await fetch(`/api${path}`, {
    method,
    headers,
    credentials: "same-origin",
    body: init.body === undefined ? undefined : JSON.stringify(init.body),
  });
  if (res.status === 204) return null as T;
  const data: unknown = await res.json().catch(() => null);
  if (!res.ok) {
    const err = (data ?? {}) as { error?: string; code?: string; message?: string };
    throw new ApiError(res.status, err.error ?? err.message ?? "Something went wrong", err.code);
  }
  return data as T;
}

export interface Membership {
  orgId: string;
  orgName: string;
  role: "owner" | "admin" | "analyst" | "viewer";
}

export interface SessionInfo {
  user: { id: string; email: string; name: string; twoFactorEnabled: boolean };
  mfa: {
    enrolled: boolean;
    verified: boolean;
    totp: boolean;
    passkeys: number;
    backupCodesLeft: number;
  };
  /** Offer "add a passkey" once on this session. */
  passkeyPrompt: boolean;
  csrfToken: string;
  memberships: Membership[];
}

export type OAuthProvider = "google" | "github";

export interface RecoverResult {
  ok: true;
  backupCodesLeft: number;
  next: string;
}

export const accountApi = {
  providers: () => api<{ oauth: OAuthProvider[] }>("/session/providers"),
  skipPasskeyPrompt: () => api<null>("/session/passkey-prompt", { body: {} }),
  makeBackupCodes: () => api<{ codes: string[] }>("/account/backup-codes", { body: {} }),
  recover: (code: string) => api<RecoverResult>("/account/recover", { body: { code } }),
};

export interface Site {
  id: string;
  domain: string;
  domainAscii: string;
  publicKey: string;
  verifiedAt: number | null;
  verifyMethod: "dns" | "meta" | "file" | null;
  timezone: string;
  createdAt: number;
  /** Today's stored-event quota was reached; extra events are sampled. */
  sampling?: boolean;
  verification: { dnsTxt: string; metaTag: string; filePath: string; fileContent: string };
}

export interface AuditEntry {
  id: string;
  actorId: string;
  action: string;
  target: string | null;
  ip: string | null;
  ts: number;
}
