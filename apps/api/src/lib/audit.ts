import { schema } from "@soc/db";
import { newId } from "@soc/shared";
import { clientIp, type AppContext } from "../context.ts";

/** Records a privileged action in the org's audit log (SPEC §12). */
export async function audit(c: AppContext, action: string, target?: string): Promise<void> {
  await c.var.org.scope.insert(schema.auditLog, {
    id: newId(),
    actorId: c.var.session.user.id,
    action,
    target: target ?? null,
    ip: clientIp(c),
    ts: Date.now(),
  });
}
