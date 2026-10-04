import type * as Main from "../src/index.ts";
import type { Env as ConnectorEnv } from "../src/index.ts";

declare global {
  namespace Cloudflare {
    interface GlobalProps {
      mainModule: typeof Main;
    }
    // eslint-disable-next-line @typescript-eslint/no-empty-object-type -- merges the connector bindings into cloudflare:test env
    interface Env extends ConnectorEnv {}
  }
}
