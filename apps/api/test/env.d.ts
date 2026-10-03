import type { D1Migration } from "@cloudflare/vitest-pool-workers";
import type * as Main from "../src/index.ts";
import type { Env as AppBindings } from "../src/env.ts";

declare global {
  namespace Cloudflare {
    interface GlobalProps {
      mainModule: typeof Main;
    }
    interface Env extends AppBindings {
      TEST_MIGRATIONS: D1Migration[];
    }
  }
}
