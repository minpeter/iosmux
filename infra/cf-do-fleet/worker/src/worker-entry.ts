// MIT License — Copyright (c) 2026 minpeter
//
// Cloudflare Workers (`workerd`) module entrypoint (`main` in `worker/wrangler.jsonc`).
// Wraps `R2Gateway` with Cloudflare's `WorkerEntrypoint` base class so `ctx.exports.R2Gateway`
// binds natively to `container.interceptOutboundHttp("runtime.r2", this.ctx.exports.R2Gateway)`,
// while keeping `index.ts`, `burst-container.ts`, `r2-gateway.ts`, and `scheduler.ts` 100%
// runnable in zero-dependency Node 22+ tests (`node --test`).

import { WorkerEntrypoint } from "cloudflare:workers";
import workerDefault, {
  BurstSimulatorContainer,
  FleetCoordinatorDO,
  handleR2GatewayRequest,
  type FleetWorkerEnv,
} from "./index.ts";

export { BurstSimulatorContainer, FleetCoordinatorDO };

export class R2Gateway extends WorkerEntrypoint<FleetWorkerEnv> {
  async fetch(request: Request): Promise<Response> {
    return handleR2GatewayRequest(request, this.env);
  }
}

export default workerDefault;
