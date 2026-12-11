import { describe, expect, test, vi } from "vitest";

import { loader as machinesLoader } from "~/routes/machines/overview";
import { loader as registerLink } from "~/routes/machines/register-link";
import {
  agentsContext,
  appConfigContext,
  authContext,
  headscaleConfigContext,
  headscaleContext,
  headscaleLiveStoreContext,
  requestApiContext,
} from "~/server/context";
import { Capabilities } from "~/server/web/roles";
import { normalizeRegistrationKey } from "~/utils/register-key";

vi.mock("~/utils/log", () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

const TOKEN = "AbCdEfGhIjKlMnOpQrStUvWx";
const KEY = `hskey-authreq-${TOKEN}`;

type Session = "signed-out" | "writer" | "reader";

const principals = {
  writer: { kind: "api_key", displayName: "writer", caps: Capabilities.write_machines },
  reader: { kind: "api_key", displayName: "reader", caps: Capabilities.read_machines },
};

function createContext(session: Session) {
  const principal = session === "signed-out" ? undefined : principals[session];
  const auth = {
    require: vi.fn(async () => {
      if (!principal) throw new Error("No session cookie found");
      return principal;
    }),
    can: (who: { caps: number }, capability: number) => (who.caps & capability) !== 0,
  };

  const config = {
    server: { cookie_secure: true, cookie_secret: "0123456789abcdef0123456789abcdef" },
    headscale: { url: "http://headscale:8080", public_url: undefined },
  };

  const api = { policy: { get: vi.fn(async () => ({ policy: "" })) } };
  const values = new Map<unknown, unknown>([
    [authContext, auth],
    [appConfigContext, config],
    [agentsContext, { state: "disabled" }],
    [requestApiContext, async () => ({ principal, api })],
    [
      headscaleContext,
      { capabilities: { nodeOwnerIsImmutable: false, keyExpiryCanBeDisabled: true } },
    ],
    [headscaleConfigContext, { getMagicDNSBaseDomain: () => undefined }],
    [headscaleLiveStoreContext, { get: vi.fn(async () => ({ data: [] })) }],
  ]);

  return { get: (key: unknown) => values.get(key) };
}

async function openLink(session: Session, target: { key?: string; query?: string }) {
  const url = new URL(
    target.key ? `http://hp/admin/register/${target.key}` : "http://hp/admin/register",
  );
  if (target.query !== undefined) url.searchParams.set("machine-key", target.query);

  return registerLink({
    context: createContext(session),
    params: { key: target.key },
    request: new Request(url),
    url,
  } as never);
}

async function openMachines(session: Session, cookie?: string) {
  return machinesLoader({
    context: createContext(session),
    params: {},
    request: new Request("http://hp/admin/machines", {
      headers: cookie ? { Cookie: cookie } : undefined,
    }),
    url: new URL("http://hp/admin/machines"),
  } as never);
}

// A `data()` result, returned or thrown, carries its payload, status and headers.
function outcome(result: unknown) {
  let registrationKey: string | undefined;
  let status: number | undefined;
  let headers = new Headers();

  if (typeof result === "object" && result !== null) {
    const body = "init" in result && "data" in result ? result.data : result;
    if (typeof body === "object" && body !== null && "registrationKey" in body) {
      if (typeof body.registrationKey === "string") registrationKey = body.registrationKey;
    }

    if ("init" in result && typeof result.init === "object" && result.init !== null) {
      if ("status" in result.init && typeof result.init.status === "number") {
        status = result.init.status;
      }
      if ("headers" in result.init) headers = new Headers(result.init.headers as HeadersInit);
    }
  }

  return { registrationKey, status, headers };
}

async function refusal(promise: Promise<unknown>) {
  return outcome(
    await promise.then(
      () => undefined,
      (error: unknown) => error,
    ),
  );
}

// What a browser sends back for the cookie a response sets.
function cookieFrom(response: Response) {
  const [cookie] = response.headers.getSetCookie();
  return cookie.split(";")[0];
}

describe("registration links", () => {
  test("a signed-out visitor is sent to sign in with the key kept in a scoped cookie", async () => {
    const response = (await openLink("signed-out", { key: TOKEN })) as Response;

    expect(response.status).toBe(302);
    expect(response.headers.get("Location")).toBe("/login");
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(response.headers.get("Referrer-Policy")).toBe("no-referrer");

    const cookies = response.headers.getSetCookie();
    expect(cookies).toHaveLength(1);
    expect(cookies[0]).toMatch(/HttpOnly/i);
    expect(cookies[0]).toMatch(/Secure/i);
    expect(cookies[0]).toMatch(/SameSite=Lax/i);
    expect(cookies[0]).toMatch(/Max-Age=600/i);
    expect(cookies[0]).toMatch(/Path=\/admin(;|$)/i);
    // The key is signed, so it never shows up in the response.
    expect(cookies[0]).not.toContain(TOKEN);
    expect(response.headers.get("Location")).not.toContain(TOKEN);
  });

  test("an account that can register machines goes straight to Machines", async () => {
    const response = (await openLink("writer", { key: KEY })) as Response;

    expect(response.headers.get("Location")).toBe("/machines");
    expect(response.headers.getSetCookie()).toHaveLength(1);
  });

  test("a key in the query of an older link is accepted", async () => {
    const response = (await openLink("writer", { query: TOKEN })) as Response;
    expect(response.headers.get("Location")).toBe("/machines");

    const page = await openMachines("writer", cookieFrom(response));
    expect(outcome(page).registrationKey).toBe(KEY);
  });

  test("a read-only account is refused without remembering the key", async () => {
    const result = await refusal(openLink("reader", { key: TOKEN }));

    expect(result.status).toBe(403);
    expect(result.headers.get("Set-Cookie")).toBeNull();
  });

  test.for<{ label: string; target: { key?: string; query?: string } }>([
    { label: "no key", target: {} },
    { label: "a key that isn't a registration key", target: { key: "nope" } },
    { label: "a malformed key in the query", target: { query: "mkey-nope" } },
    { label: "characters outside a registration key", target: { key: `${TOKEN}%0d%0a` } },
    { label: "an oversized key", target: { key: "a".repeat(129) } },
  ])("a link with $label is refused without remembering anything", async ({ target }) => {
    for (const session of ["signed-out", "writer"] as const) {
      const result = await refusal(openLink(session, target));
      expect(result.status).toBe(400);
      expect(result.headers.get("Set-Cookie")).toBeNull();
    }
  });
});

describe("the machines page after a registration link", () => {
  async function pendingCookie() {
    return cookieFrom((await openLink("signed-out", { key: TOKEN })) as Response);
  }

  test("hands the key to a writer once and clears it", async () => {
    const page = outcome(await openMachines("writer", await pendingCookie()));

    expect(page.registrationKey).toBe(normalizeRegistrationKey(KEY));
    expect(page.headers.get("Cache-Control")).toBe("no-store");
    expect(page.headers.get("Set-Cookie")).toMatch(/^__hp_pending_registration=;/);
    expect(page.headers.get("Set-Cookie")).toMatch(/Max-Age=0/i);
  });

  test("offers no key on an ordinary visit", async () => {
    const page = outcome(await openMachines("writer"));

    expect(page.registrationKey).toBeUndefined();
    expect(page.headers.get("Set-Cookie")).toBeNull();
  });

  test("ignores a cookie that wasn't signed by Headplane", async () => {
    const page = outcome(await openMachines("writer", `__hp_pending_registration=${KEY}`));

    expect(page.registrationKey).toBeUndefined();
    expect(page.headers.get("Set-Cookie")).toBeNull();
  });

  test("refuses a read-only account and drops the key", async () => {
    const result = await refusal(openMachines("reader", await pendingCookie()));

    expect(result.status).toBe(403);
    expect(result.headers.get("Set-Cookie")).toMatch(/Max-Age=0/i);
  });
});
