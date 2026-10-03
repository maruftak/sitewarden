import { describe, expect, test } from "vitest";
import { toAuthHeaders, toHostCookies, withResponseCookies } from "../src/lib/cookies.ts";

describe("__Host- cookie shim", () => {
  test("inbound: drops tossed __Secure- cookies, maps __Host- back, keeps others", () => {
    const h = toAuthHeaders(
      new Headers({
        cookie: "__Secure-sa.session_token=evil; __Host-sa.session_token=good; theme=dark",
      }),
    );
    expect(h.get("cookie")).toBe("__Secure-sa.session_token=good; theme=dark");
  });

  test("inbound: removes the header when only tossed cookies were sent", () => {
    expect(toAuthHeaders(new Headers({ cookie: "__Secure-sa.x=1" })).has("cookie")).toBe(false);
    expect(toAuthHeaders(new Headers()).has("cookie")).toBe(false);
  });

  test("outbound: renames, strips Domain and pins Path=/", () => {
    const res = new Response("ok", { headers: new Headers() });
    res.headers.append(
      "set-cookie",
      "__Secure-sa.session_token=v; Domain=app.test; Path=/api; HttpOnly; Secure; SameSite=Lax",
    );
    res.headers.append("set-cookie", "other=1; Path=/");
    const out = toHostCookies(res).headers.getSetCookie();
    expect(out).toEqual([
      "__Host-sa.session_token=v; HttpOnly; Secure; SameSite=Lax; Path=/",
      "other=1; Path=/",
    ]);
  });

  test("outbound: untouched when there is nothing to rename", () => {
    const res = new Response("ok", { headers: { "set-cookie": "a=1" } });
    expect(toHostCookies(res)).toBe(res);
  });

  test("withResponseCookies applies Set-Cookie over the request jar", () => {
    const res = new Response(null);
    res.headers.append("set-cookie", "a=2; Path=/");
    res.headers.append("set-cookie", "c=3");
    res.headers.append("set-cookie", "junk");
    const h = withResponseCookies(new Headers({ cookie: "a=1; b=1; bad" }), res);
    expect(h.get("cookie")).toBe("a=2; b=1; c=3");
  });
});
