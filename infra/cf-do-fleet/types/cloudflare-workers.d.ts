// MIT License — Copyright (c) 2026 minpeter
//
// Ambient Cloudflare Workers built-in module declarations (`cloudflare:workers`)
// so `tsc --noEmit` validates `worker/src/worker-entry.ts` without installing npm packages.

declare module "cloudflare:workers" {
  export class WorkerEntrypoint<Env = Record<string, unknown>> {
    protected readonly ctx: unknown;
    protected readonly env: Env;
    constructor(ctx: unknown, env: Env);
    fetch?(request: Request): Response | Promise<Response>;
  }
}
