/** Addresses on the customer's own website that the connector answers itself. */

/** The snippet posts here on connected sites, so beacons cost the platform nothing (ADR 0004 §3). */
export const BEACON_PATH = "/_sitewarden/collect";
/** "Is it working?", for whoever set it up. Once connected it answers only with the site's public key. */
export const STATUS_PATH = "/_sitewarden/status";
