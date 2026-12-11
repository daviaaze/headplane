import { createCookie } from "react-router";

import type { HeadplaneConfig } from "~/server/config/config-schema";

// Both API-key and OIDC sessions land on Machines after signing in, including
// the account-linking step. Keeping the key in a short-lived cookie keeps it out
// of the login URL and out of route data until Machines hands it to the dialog.
export function registrationCookie(config: HeadplaneConfig) {
  return createCookie("__hp_pending_registration", {
    httpOnly: true,
    maxAge: 600,
    path: __PREFIX__,
    sameSite: "lax",
    secure: config.server.cookie_secure,
    secrets: [config.server.cookie_secret],
  });
}
