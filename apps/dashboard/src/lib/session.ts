import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, setCsrfToken, type SessionInfo } from "./api.ts";

export const sessionKey = ["session"] as const;

/** null = signed out. Keeps the CSRF token in sync for unsafe requests. */
export function useSession() {
  return useQuery({
    queryKey: sessionKey,
    queryFn: async (): Promise<SessionInfo | null> => {
      try {
        const s = await api<SessionInfo>("/session");
        setCsrfToken(s.csrfToken);
        return s;
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          setCsrfToken(null);
          return null;
        }
        throw err;
      }
    },
    staleTime: 30_000,
  });
}

export function useRefreshSession(): () => Promise<void> {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: sessionKey });
}
