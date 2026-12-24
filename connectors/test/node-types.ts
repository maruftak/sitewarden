/**
 * Checked by `pnpm typecheck`, never run: the hand-written types people get
 * with the Node.js package must describe what the package really exports.
 */
import type * as declared from "../node/index.d.ts";
import * as real from "@soc/sdk-node";

export const exportsMatch: typeof declared = real;

type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : never) : never;
export const optionsMatch: Same<declared.MonitorOptions, real.MonitorOptions> = true;
export const authMatch: Same<declared.AuthInput, real.AuthInput> = true;
export const otherMatch: Same<declared.OtherType, real.OtherType> = true;
