import { data, redirect } from "react-router";

import { appConfigContext, authContext } from "~/server/context";
import { Capabilities } from "~/server/web/roles";
import { normalizeRegistrationKey } from "~/utils/register-key";

import type { Route } from "./+types/register-link";
import { registrationCookie } from "./registration-cookie";

const headers = { "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" };

export async function loader({ context, params, request, url }: Route.LoaderArgs) {
  const raw = params.key ?? url.searchParams.get("machine-key");
  const key =
    raw && raw.length <= 128 && /^[A-Za-z0-9_:-]+$/.test(raw)
      ? normalizeRegistrationKey(raw)
      : null;
  if (!key) {
    throw data("That registration link is invalid. Open the link from Tailscale again.", {
      status: 400,
      headers,
    });
  }

  const auth = context.get(authContext);
  const principal = await auth.require(request).catch(() => undefined);
  if (principal && !auth.can(principal, Capabilities.write_machines)) {
    throw data("You don't have permission to register machines.", { status: 403, headers });
  }

  const cookie = registrationCookie(context.get(appConfigContext));
  return redirect(principal ? "/machines" : "/login", {
    headers: { ...headers, "Set-Cookie": await cookie.serialize(key) },
  });
}
