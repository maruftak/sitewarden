import { skipToken, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { connectionCode } from "@soc/shared";
import { api, type Site } from "./api.ts";

/** Where connectors send their reports: the ingest address baked in at build time. */
export const INGEST_ORIGIN = __INGEST_URL__.replace(/\/v1\/collect$/, "");

/** Public home of the source, for the Deploy button and the instructions. */
export const REPO = "https://github.com/maruftak/sitewarden";

/** People's names for the connections in GET …/traffic/status. */
export const CONNECTION_NAMES: Readonly<Record<string, string>> = {
  snippet: "Visitor snippet",
  edge: "Cloudflare connector",
  wordpress: "WordPress plugin",
  sdk: "Your app",
  logs: "Server agent",
};

/** Connections that prove who they are with the secret key. */
export const usesSecret = (source: string) => source !== "snippet";

const secretKeyOf = (siteId: string) => ["secret", siteId] as const;

/**
 * A secret key made in this tab, for as long as it stays open. We store only
 * its fingerprint, so this is the one place it exists. Never written to disk.
 */
export function useSecret(siteId: string): string | null {
  const { data } = useQuery<string>({
    queryKey: secretKeyOf(siteId),
    queryFn: skipToken,
    staleTime: Infinity,
    gcTime: Infinity,
  });
  return data ?? null;
}

export function useAddSite(orgId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (domain: string) =>
      api<{ site: Site; secretKey: string }>(`/orgs/${orgId}/sites`, { body: { domain } }),
    onSuccess: async ({ site, secretKey }) => {
      qc.setQueryData(secretKeyOf(site.id), secretKey);
      await qc.invalidateQueries({ queryKey: ["sites", orgId], exact: true });
    },
  });
}

/** Replaces the site's secret key; the old one stops working at once. */
export function useNewSecret(orgId: string, siteId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () =>
      api<{ secretKey: string }>(`/orgs/${orgId}/sites/${siteId}/rotate-secret`, { body: {} }),
    onSuccess: ({ secretKey }) => qc.setQueryData(secretKeyOf(siteId), secretKey),
  });
}

/** Everything a connector needs, as the one thing people copy and paste. */
export function codeFor(site: Site, secretKey: string, endpoint = INGEST_ORIGIN): string {
  const verifyToken = site.verification.fileContent;
  return connectionCode({ endpoint, siteKey: site.publicKey, secretKey, verifyToken });
}

export interface OwnershipResult {
  verified: boolean;
  reason?: string;
  tried?: { method: "file" | "meta" | "dns"; reason: string }[];
}

/** Looks for proof of ownership everywhere: a connector, the meta tag, a file, DNS. */
export function useCheckOwnership(orgId: string, siteId: string, onVerified?: () => void) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api<OwnershipResult>(`/orgs/${orgId}/sites/${siteId}/verify`, { body: {} }),
    onSuccess: async (r) => {
      if (!r.verified) return;
      await qc.invalidateQueries({ queryKey: ["sites", orgId] });
      onVerified?.();
    },
  });
}
