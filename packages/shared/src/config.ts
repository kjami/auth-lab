/** Always use localhost, not 127.0.0.1: browsers treat them as different sites, and passkeys need a name. */
export const IDP_ORIGIN = 'http://localhost:4000';
export const CLIENT_ORIGIN = 'http://localhost:4001';
