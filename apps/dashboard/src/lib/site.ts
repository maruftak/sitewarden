import { useQuery } from "@tanstack/react-query";
import { api, type Site } from "./api.ts";
import { useSession } from "./session.ts";

export function useSite(orgId: string, siteId: string) {
  return useQuery({
    queryKey: ["sites", orgId, siteId],
    queryFn: () => api<{ site: Site }>(`/orgs/${orgId}/sites/${siteId}`).then((r) => r.site),
  });
}

/** Owners and admins manage sites; analysts and viewers read. */
export function useCanManage(orgId: string): boolean {
  const session = useSession();
  const role = session.data?.memberships.find((m) => m.orgId === orgId)?.role;
  return role === "owner" || role === "admin";
}
