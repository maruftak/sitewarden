import { describe, expect, test, vi } from "vitest";
import { call, me, net, owner, signIn, sql, sqlAll, uniqueEmail, type Jar } from "./harness.ts";

type Owner = Awaited<ReturnType<typeof owner>>;

interface Member {
  userId: string;
  email: string;
  role: string;
  you: boolean;
}

async function invite(o: Owner, email: string, role = "analyst") {
  return call(`/api/orgs/${o.orgId}/invitations`, {
    jar: o.jar,
    csrf: o.csrf,
    body: { email, role },
  });
}

/** The token from the latest invitation mailed to this address. */
function mailedToken(email: string): string {
  const mail = [...net.mail].reverse().find((m) => m.to === email);
  const token = mail?.text.match(/\/invite\/([A-Za-z0-9_-]{43})/)?.[1];
  if (!token) throw new Error(`no invitation mailed to ${email}`);
  return token;
}

async function signedInAs(email: string) {
  const { jar } = await signIn(email);
  const { csrfToken, user } = await me(jar);
  return { jar, csrf: csrfToken, userId: user.id };
}

const accept = (who: { jar: Jar; csrf: string }, token: string) =>
  call("/api/invitations/accept", { jar: who.jar, csrf: who.csrf, body: { token } });

async function members(o: { jar: Jar }, orgId: string): Promise<Member[]> {
  const res = await call(`/api/orgs/${orgId}/members`, { jar: o.jar });
  expect(res.status).toBe(200);
  return ((await res.json()) as { members: Member[] }).members;
}

/** Adds a member directly with the given role. */
async function addMember(o: Owner, role: string) {
  const who = await signedInAs(uniqueEmail(role));
  await sql(
    "INSERT INTO memberships (org_id, user_id, role, created_at) VALUES (?, ?, ?, ?)",
    o.orgId,
    who.userId,
    role,
    Date.now(),
  );
  return who;
}

describe("invitations", () => {
  test("an invited person signs in with that email and joins with the given role", async () => {
    const o = await owner("Bakery");
    const email = uniqueEmail("cook");
    const res = await invite(o, email, "analyst");
    expect(res.status).toBe(201);
    const mail = [...net.mail].reverse().find((m) => m.to === email);
    expect(mail?.text).toContain('invited you to join "Bakery" as an analyst');
    expect(mail?.text).toContain("https://app.test/invite/");
    const token = mailedToken(email);
    const [row] = await sqlAll<{ token_hash: string }>(
      "SELECT token_hash FROM invitations WHERE org_id = ?",
      o.orgId,
    );
    expect(row?.token_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(row?.token_hash).not.toBe(token);

    const listed = await call(`/api/orgs/${o.orgId}/invitations`, { jar: o.jar });
    expect(((await listed.json()) as { invitations: { email: string }[] }).invitations).toEqual([
      expect.objectContaining({ email, role: "analyst" }),
    ]);

    const cook = await signedInAs(email);
    const lookup = await call("/api/invitations/lookup", {
      jar: cook.jar,
      csrf: cook.csrf,
      body: { token },
    });
    expect(await lookup.json()).toEqual({
      invitation: { orgName: "Bakery", role: "analyst", email, emailMatches: true },
    });
    const accepted = await accept(cook, token);
    expect(accepted.status).toBe(200);
    expect(await accepted.json()).toEqual({ org: { id: o.orgId, role: "analyst" } });

    const team = await members(o, o.orgId);
    expect(team.map((m) => [m.email, m.role, m.you])).toEqual(
      expect.arrayContaining([
        [email, "analyst", false],
        [expect.any(String), "owner", true],
      ]),
    );
    // Used once.
    expect((await accept(cook, token)).status).toBe(404);
    const after = await call(`/api/orgs/${o.orgId}/invitations`, { jar: o.jar });
    expect(((await after.json()) as { invitations: unknown[] }).invitations).toEqual([]);
    const audit = await sqlAll<{ action: string }>(
      "SELECT action FROM audit_log WHERE org_id = ? AND action LIKE 'invite.%' ORDER BY ts",
      o.orgId,
    );
    expect(audit.map((a) => a.action)).toEqual(["invite.create", "invite.accept"]);
  });

  test("someone else's account can't use the link", async () => {
    const o = await owner();
    const email = uniqueEmail("invitee");
    await invite(o, email);
    const token = mailedToken(email);
    const stranger = await signedInAs(uniqueEmail("stranger"));
    const lookup = await call("/api/invitations/lookup", {
      jar: stranger.jar,
      csrf: stranger.csrf,
      body: { token },
    });
    expect(((await lookup.json()) as { invitation: { emailMatches: boolean } }).invitation).toEqual(
      expect.objectContaining({ emailMatches: false }),
    );
    const res = await accept(stranger, token);
    expect(res.status).toBe(403);
    expect(((await res.json()) as { code: string }).code).toBe("wrong_account");
    expect((await members(o, o.orgId)).length).toBe(1);
  });

  test("expired, revoked, replaced and malformed links are refused", async () => {
    const o = await owner();
    const email = uniqueEmail("late");
    await invite(o, email);
    const first = mailedToken(email);
    // Inviting again replaces the open invitation.
    await invite(o, email, "viewer");
    const second = mailedToken(email);
    const who = await signedInAs(email);
    expect((await accept(who, first)).status).toBe(404);

    await sql("UPDATE invitations SET expires_at = 1 WHERE org_id = ?", o.orgId);
    expect((await accept(who, second)).status).toBe(404);

    await sql(
      "UPDATE invitations SET expires_at = ? WHERE org_id = ?",
      Date.now() + 60_000,
      o.orgId,
    );
    const [inv] = await sqlAll<{ id: string }>(
      "SELECT id FROM invitations WHERE org_id = ? AND accepted_at IS NULL",
      o.orgId,
    );
    const revoke = await call(`/api/orgs/${o.orgId}/invitations/${inv?.id}`, {
      method: "DELETE",
      jar: o.jar,
      csrf: o.csrf,
    });
    expect(revoke.status).toBe(204);
    expect((await accept(who, second)).status).toBe(404);
    const again = await call(`/api/orgs/${o.orgId}/invitations/${inv?.id}`, {
      method: "DELETE",
      jar: o.jar,
      csrf: o.csrf,
    });
    expect(again.status).toBe(404);

    expect((await accept(who, "not-a-token")).status).toBe(400);
  });

  test("admins invite analysts and viewers; only owners invite owners and admins", async () => {
    const o = await owner();
    const admin = await addMember(o, "admin");
    // Admins need a second factor to act (SPEC §12).
    await sql("UPDATE users SET two_factor_enabled = 1 WHERE id = ?", admin.userId);
    await sql(
      "UPDATE sessions SET mfa_verified_at = ? WHERE user_id = ?",
      Date.now(),
      admin.userId,
    );
    const as = (body: Record<string, string>) =>
      call(`/api/orgs/${o.orgId}/invitations`, { jar: admin.jar, csrf: admin.csrf, body });
    expect((await as({ email: uniqueEmail(), role: "admin" })).status).toBe(403);
    expect((await as({ email: uniqueEmail(), role: "owner" })).status).toBe(403);
    expect((await as({ email: uniqueEmail(), role: "viewer" })).status).toBe(201);

    const analyst = await addMember(o, "analyst");
    const res = await call(`/api/orgs/${o.orgId}/invitations`, { jar: analyst.jar });
    expect(res.status).toBe(403);
  });

  test("existing members aren't invited again, and a failed email leaves nothing behind", async () => {
    const o = await owner();
    const { user } = await me(o.jar);
    const dup = await invite(o, user.email.toUpperCase());
    expect(dup.status).toBe(409);

    vi.mocked(fetch).mockImplementationOnce(async () => new Response(null, { status: 500 }));
    const failed = await invite(o, uniqueEmail("bounce"));
    expect(failed.status).toBe(502);
    const rows = await sqlAll<{ n: number }>(
      "SELECT count(*) AS n FROM invitations WHERE org_id = ?",
      o.orgId,
    );
    expect(rows[0]?.n).toBe(0);
  });

  test("links typed into a workspace name don't reach the invitation email", async () => {
    const o = await owner("Pay now at https://evil.example/login");
    const email = uniqueEmail();
    await invite(o, email);
    const mail = [...net.mail].reverse().find((m) => m.to === email);
    expect(mail?.text).not.toContain("evil.example");
    expect(mail?.text).toContain("[link removed]");
  });
});

describe("team roles", () => {
  test("owners change roles; the last owner can't step down", async () => {
    const o = await owner();
    const { user } = await me(o.jar);
    const analyst = await addMember(o, "analyst");
    const url = (id: string) => `/api/orgs/${o.orgId}/members/${id}`;
    const promote = await call(url(analyst.userId), {
      method: "PATCH",
      jar: o.jar,
      csrf: o.csrf,
      body: { role: "viewer" },
    });
    expect(promote.status).toBe(200);
    const same = await call(url(analyst.userId), {
      method: "PATCH",
      jar: o.jar,
      csrf: o.csrf,
      body: { role: "viewer" },
    });
    expect(same.status).toBe(200);

    const stepDown = await call(url(user.id), {
      method: "PATCH",
      jar: o.jar,
      csrf: o.csrf,
      body: { role: "admin" },
    });
    expect(stepDown.status).toBe(409);
    expect(((await stepDown.json()) as { code: string }).code).toBe("last_owner");

    const missing = await call(url("nobody"), {
      method: "PATCH",
      jar: o.jar,
      csrf: o.csrf,
      body: { role: "viewer" },
    });
    expect(missing.status).toBe(404);
    // With a second owner, stepping down is fine.
    await sql(
      "UPDATE memberships SET role = 'owner' WHERE org_id = ? AND user_id = ?",
      o.orgId,
      analyst.userId,
    );
    const ok = await call(url(user.id), {
      method: "PATCH",
      jar: o.jar,
      csrf: o.csrf,
      body: { role: "admin" },
    });
    expect(ok.status).toBe(200);
  });

  test("only owners change roles", async () => {
    const o = await owner();
    const viewer = await addMember(o, "viewer");
    const res = await call(`/api/orgs/${o.orgId}/members/${viewer.userId}`, {
      method: "PATCH",
      jar: viewer.jar,
      csrf: viewer.csrf,
      body: { role: "owner" },
    });
    expect(res.status).toBe(403);
  });

  test("who can remove whom, and leaving", async () => {
    const o = await owner();
    const { user } = await me(o.jar);
    const admin = await addMember(o, "admin");
    await sql("UPDATE users SET two_factor_enabled = 1 WHERE id = ?", admin.userId);
    await sql(
      "UPDATE sessions SET mfa_verified_at = ? WHERE user_id = ?",
      Date.now(),
      admin.userId,
    );
    const viewer = await addMember(o, "viewer");
    const analyst = await addMember(o, "analyst");
    const remove = (who: { jar: Jar; csrf: string }, id: string) =>
      call(`/api/orgs/${o.orgId}/members/${id}`, {
        method: "DELETE",
        jar: who.jar,
        csrf: who.csrf,
      });

    // Viewers remove nobody but themselves.
    expect((await remove(viewer, analyst.userId)).status).toBe(403);
    // Admins remove analysts and viewers, not owners.
    expect((await remove(admin, user.id)).status).toBe(403);
    expect((await remove(admin, analyst.userId)).status).toBe(204);
    // Anyone can leave.
    expect((await remove(viewer, viewer.userId)).status).toBe(204);
    expect((await call(`/api/orgs/${o.orgId}`, { jar: viewer.jar })).status).toBe(404);
    // The last owner can't.
    const leave = await remove(o, user.id);
    expect(leave.status).toBe(409);
    // Owners remove admins.
    expect((await remove(o, admin.userId)).status).toBe(204);
    expect((await remove(o, admin.userId)).status).toBe(404);
    expect((await members(o, o.orgId)).map((m) => m.role)).toEqual(["owner"]);

    const audit = await sqlAll<{ action: string }>(
      "SELECT action FROM audit_log WHERE org_id = ? AND action LIKE 'member.%' ORDER BY ts",
      o.orgId,
    );
    expect(audit.map((a) => a.action)).toEqual(["member.remove", "member.leave", "member.remove"]);
  });
});
