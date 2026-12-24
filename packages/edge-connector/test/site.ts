import type { SiteConnection } from "@soc/shared";

/** The made-up site the connector is set up for in these tests. */
export const TEST_SITE = {
  endpoint: "https://in.test",
  siteKey: `pk_live_${"cd".repeat(12)}`,
  secretKey: "sk_live_edge-connector-test-secret",
  verifyToken: "0123456789abcdef0123456789abcdef",
} satisfies SiteConnection;
