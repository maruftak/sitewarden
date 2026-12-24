/** The product's name as people read it. */
export const PRODUCT_NAME = "SiteWarden";

/** The same name in addresses, tags and identifiers. */
export const PRODUCT_SLUG = "sitewarden";

/**
 * DNS TXT value prefix, meta tag name and well-known file stem (SPEC §6).
 * It ends up on customers' own sites, so it never changes after launch.
 */
export const VERIFY_NAME = `${PRODUCT_SLUG}-verify`;

/** Where the ownership file lives. The connectors answer here by themselves. */
export const VERIFY_PATH = `/.well-known/${VERIFY_NAME}.txt`;
