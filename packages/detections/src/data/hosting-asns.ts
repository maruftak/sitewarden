/**
 * Autonomous systems of large hosting and cloud providers. Traffic from these
 * is rarely a person browsing (SPEC §8: datacenter flag). Not exhaustive; the
 * IP database in M2 Step 2 replaces this with a fuller list.
 */
export const HOSTING_ASNS: ReadonlySet<number> = new Set([
  16509,
  14618,
  8987, // Amazon
  15169,
  396982,
  19527, // Google Cloud
  8075,
  8068, // Microsoft Azure
  14061, // DigitalOcean
  16276, // OVH
  24940, // Hetzner
  63949, // Linode / Akamai
  20473, // Vultr
  31898, // Oracle Cloud
  45102, // Alibaba Cloud
  132203, // Tencent Cloud
  51167, // Contabo
  12876, // Scaleway
  9009, // M247
  60781,
  28753, // Leaseweb
  36352, // ColoCrossing
  53667, // FranTech / BuyVM
  62567, // DigitalOcean (legacy)
  13335, // Cloudflare (Workers, WARP egress is classified separately)
]);
