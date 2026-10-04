import { expect, test } from "vitest";
import { call, Jar, net, requestMagicLink, uniqueEmail } from "./harness.ts";

const MAC_CHROME =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36";
const WIN_FIREFOX =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:141.0) Gecko/20100101 Firefox/141.0";

/** Magic-link sign-in from a given browser. */
async function signInWith(email: string, ua: string) {
  const sent = net.mail.length;
  await requestMagicLink(email);
  const link = net.mail
    .slice(sent)
    .find((m) => m.to === email)
    ?.text.match(/https:\/\/\S+/)?.[0];
  if (!link) throw new Error("no magic link");
  const url = new URL(link);
  const res = await call(url.pathname + url.search, {
    jar: new Jar(),
    headers: { "user-agent": ua, "cf-connecting-ip": "198.51.100.23" },
  });
  expect(res.status).toBeLessThan(400);
}

const notices = (email: string) =>
  net.mail.filter((m) => m.to === email && m.subject.startsWith("New sign-in"));

test("a sign-in from a new browser and system is emailed; known ones aren't", async () => {
  const email = uniqueEmail("traveller");
  await signInWith(email, MAC_CHROME);
  // The first sign-in has nothing to compare against.
  expect(notices(email)).toHaveLength(0);
  await signInWith(email, MAC_CHROME);
  expect(notices(email)).toHaveLength(0);

  await signInWith(email, WIN_FIREFOX);
  const [notice] = notices(email);
  expect(notice?.subject).toBe("New sign-in from Firefox on Windows");
  expect(notice?.text).toContain("(IP address 198.51.100.23)");
  expect(notice?.text).toContain("sign in at https://app.test");

  await signInWith(email, WIN_FIREFOX);
  expect(notices(email)).toHaveLength(1);
});
