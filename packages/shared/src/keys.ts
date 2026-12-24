/**
 * What a site's keys look like. Apart from the event schemas, so that the
 * connectors can use them without carrying a validation library along.
 */
export const PUBLIC_KEY_RE = /^pk_live_[0-9a-f]{24}$/;
export const SECRET_KEY_RE = /^sk_live_[A-Za-z0-9_-]{20,128}$/;
