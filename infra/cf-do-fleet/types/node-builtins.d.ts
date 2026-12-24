// MIT License — Copyright (c) 2026 minpeter
//
// Minimal ambient declarations for Node 22+ built-in modules used by `node-agent` and `test/`
// so `tsc --noEmit` succeeds in this zero-dependency package without installing `@types/node`.

declare namespace NodeJS {
  interface ProcessEnv {
    [key: string]: string | undefined;
  }
  interface Timeout {
    unref?: () => this;
    ref?: () => this;
  }
  interface Process {
    readonly env: ProcessEnv;
    readonly argv: string[];
    getuid?: () => number;
    exit(code?: number): never;
    on(event: string, listener: (...args: unknown[]) => void): this;
    off(event: string, listener: (...args: unknown[]) => void): this;
  }
}

declare var process: NodeJS.Process;

interface Buffer extends Uint8Array {
  readonly length: number;
  toString(encoding?: string, start?: number, end?: number): string;
  subarray(start?: number, end?: number): Buffer;
  copy(target: Uint8Array, targetStart?: number, sourceStart?: number, sourceEnd?: number): number;
  readUInt16BE(offset?: number): number;
  readUInt32LE(offset?: number): number;
  readBigUInt64BE(offset?: number): bigint;
  readBigUInt64LE(offset?: number): bigint;
  write(string: string, offset?: number, length?: number, encoding?: string): number;
  writeUInt16BE(value: number, offset?: number): number;
  writeUInt32BE(value: number, offset?: number): number;
  writeUInt32LE(value: number, offset?: number): number;
  writeBigUInt64BE(value: bigint, offset?: number): number;
  writeBigUInt64LE(value: bigint, offset?: number): number;
  indexOf(value: string | Uint8Array | number, byteOffset?: number): number;
}

interface BufferConstructor {
  from(value: string, encoding?: string): Buffer;
  from(value: ArrayBufferView | ArrayLike<number> | ArrayBuffer): Buffer;
  alloc(size: number, fill?: number | string): Buffer;
  allocUnsafe(size: number): Buffer;
  concat(list: ReadonlyArray<Uint8Array>, totalLength?: number): Buffer;
  isBuffer(obj: unknown): obj is Buffer;
  byteLength(string: string | Uint8Array, encoding?: string): number;
}

declare var Buffer: BufferConstructor;

declare module "node:child_process" {
  export interface ChildProcessStdin {
    write(data: string | Uint8Array): boolean;
    end(data?: string | Uint8Array): void;
    on(event: "error", listener: (err: Error) => void): this;
  }
  export interface ChildProcessHandle {
    readonly stdin: ChildProcessStdin | null;
    kill(signal?: string | number): boolean;
  }
  export function execFile(
    file: string,
    args: readonly string[],
    options: { env?: NodeJS.ProcessEnv; timeout?: number; maxBuffer?: number },
    callback: (error: Error | null, stdout: string, stderr: string) => void,
  ): ChildProcessHandle;
}

declare module "node:crypto" {
  export interface Hash {
    update(data: string | Uint8Array): this;
    digest(encoding: "base64" | "hex"): string;
  }
  export function createHash(algorithm: string): Hash;
  export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean;
  export function randomBytes(size: number): Buffer;
}

declare module "node:fs" {
  export const constants: {
    readonly X_OK: number;
    readonly R_OK: number;
    readonly W_OK: number;
    readonly F_OK: number;
  };
  export interface WriteStream {
    readonly closed?: boolean;
    readonly destroyed?: boolean;
    write(chunk: Uint8Array | string): boolean;
    end(cb?: (err?: Error | null) => void): this;
    destroy(error?: Error): this;
    on(event: "drain" | "finish" | "close", listener: () => void): this;
    on(event: "error", listener: (err: Error) => void): this;
    once(event: "drain" | "finish" | "close", listener: () => void): this;
    once(event: "error", listener: (err: Error) => void): this;
    off(event: "drain" | "finish" | "close", listener: () => void): this;
    off(event: "error", listener: (err: Error) => void): this;
    listenerCount(event: string): number;
  }
  export function createWriteStream(
    path: string,
    options?: { flags?: string; mode?: number },
  ): WriteStream;
  export interface Dirent {
    readonly name: string;
    isDirectory(): boolean;
    isFile(): boolean;
    isSymbolicLink(): boolean;
  }
  export interface Stats {
    readonly dev: number;
    readonly ino: number;
    readonly size: number;
    readonly mtimeMs: number;
    isDirectory(): boolean;
    isFile(): boolean;
    isSymbolicLink(): boolean;
  }
  export function openSync(path: string, flags: string | number, mode?: number): number;
  export function readSync(
    fd: number,
    buffer: Uint8Array,
    offset: number,
    length: number,
    position: number | null,
  ): number;
  export function writeSync(
    fd: number,
    buffer: Uint8Array,
    offset?: number,
    length?: number,
    position?: number | null,
  ): number;
  export function closeSync(fd: number): void;
  export function statSync(path: string): Stats;
  export function readdirSync(path: string): string[];
  export function readFileSync(path: string, encoding: "utf8"): string;
  export function readFileSync(path: string): Buffer;
}

declare module "node:zlib" {
  export interface ZlibOptions {
    level?: number;
    memLevel?: number;
    strategy?: number;
  }
  export function deflate(
    buf: Uint8Array | string,
    options: ZlibOptions,
    callback: (err: Error | null, result: Buffer) => void,
  ): void;
  export function deflate(
    buf: Uint8Array | string,
    callback: (err: Error | null, result: Buffer) => void,
  ): void;
  export function deflateSync(buf: Uint8Array | string, options?: ZlibOptions): Buffer;
}

declare module "node:util" {
  export function promisify<T1, T2, R>(
    fn: (arg1: T1, arg2: T2, cb: (err: Error | null, result: R) => void) => void,
  ): (arg1: T1, arg2: T2) => Promise<R>;
  export function promisify<T1, R>(
    fn: (arg1: T1, cb: (err: Error | null, result: R) => void) => void,
  ): (arg1: T1) => Promise<R>;
}

declare module "node:fs/promises" {
  import type { Dirent, Stats } from "node:fs";
  export interface FileHandle {
    read<TBuffer extends Uint8Array>(
      buffer: TBuffer,
      offset?: number | null,
      length?: number | null,
      position?: number | null,
    ): Promise<{ bytesRead: number; buffer: TBuffer }>;
    write<TBuffer extends Uint8Array>(
      buffer: TBuffer,
      offset?: number | null,
      length?: number | null,
      position?: number | null,
    ): Promise<{ bytesWritten: number; buffer: TBuffer }>;
    stat(): Promise<Stats>;
    close(): Promise<void>;
  }
  export function access(path: string, mode?: number): Promise<void>;
  export function chmod(path: string, mode: number): Promise<void>;
  export function lstat(path: string): Promise<Stats>;
  export function mkdir(path: string, options?: { recursive?: boolean }): Promise<string | undefined>;
  export function mkdtemp(prefix: string): Promise<string>;
  export function open(path: string, flags?: string | number, mode?: number): Promise<FileHandle>;
  export function readdir(path: string): Promise<string[]>;
  export function readdir(path: string, options: { withFileTypes: true }): Promise<Dirent[]>;
  export function readFile(path: string, encoding: "utf8"): Promise<string>;
  export function readFile(path: string): Promise<Buffer>;
  export function rm(path: string, options?: { recursive?: boolean; force?: boolean }): Promise<void>;
  export function stat(path: string): Promise<Stats>;
  export function symlink(target: string, path: string, type?: string): Promise<void>;
  export function unlink(path: string): Promise<void>;
  export function utimes(path: string, atime: number | Date, mtime: number | Date): Promise<void>;
  export function writeFile(path: string, data: string | Uint8Array): Promise<void>;
}

declare module "node:stream" {
  export interface Duplex {
    readonly destroyed: boolean;
    write(chunk: string | Uint8Array): boolean;
    end(chunk?: string | Uint8Array): void;
    destroy(error?: Error): void;
    on(event: "data", listener: (chunk: Buffer) => void): this;
    on(event: "close" | "end", listener: () => void): this;
    on(event: "error", listener: (err: Error) => void): this;
  }
}

declare module "node:http" {
  import type { Duplex } from "node:stream";
  export interface IncomingHttpHeaders {
    [header: string]: string | string[] | undefined;
    authorization?: string;
    upgrade?: string;
    connection?: string;
  }
  export interface IncomingMessage extends AsyncIterable<Buffer | string> {
    method?: string;
    url?: string;
    headers: IncomingHttpHeaders;
    resume(): this;
    destroy(error?: Error): this;
  }
  export interface ServerResponse {
    readonly headersSent: boolean;
    readonly destroyed: boolean;
    readonly writableEnded: boolean;
    readonly socket: Duplex | null;
    writeHead(statusCode: number, headers?: Record<string, string | number>): this;
    end(data?: string | Uint8Array): void;
  }
  export interface AddressInfo {
    address: string;
    family: string;
    port: number;
  }
  export interface Server {
    readonly listening: boolean;
    listen(port: number, host?: string, cb?: () => void): this;
    close(cb?: (err?: Error) => void): this;
    closeIdleConnections?(): void;
    closeAllConnections?(): void;
    address(): AddressInfo | string | null;
    once(event: "error", listener: (err: Error) => void): this;
    on(
      event: "upgrade",
      listener: (req: IncomingMessage, socket: Duplex, head: Buffer) => void,
    ): this;
  }
  export function createServer(
    listener: (req: IncomingMessage, res: ServerResponse) => void | Promise<void>,
  ): Server;
}

declare module "node:net" {
  import type { Duplex } from "node:stream";
  export interface Socket extends Duplex {
    setTimeout(timeout: number, callback?: () => void): this;
  }
  export function connect(port: number, host: string, cb?: () => void): Socket;
}

declare module "node:os" {
  export function homedir(): string;
  export function hostname(): string;
  export function tmpdir(): string;
}

declare module "node:path" {
  export function basename(path: string): string;
  export function dirname(path: string): string;
  export function join(...paths: string[]): string;
  export function resolve(...paths: string[]): string;
}

declare module "node:url" {
  export function fileURLToPath(url: string | URL): string;
}

declare module "node:sqlite" {
  export interface StatementSync {
    all(...params: unknown[]): unknown[];
    run(...params: unknown[]): { changes: number | bigint; lastInsertRowid: number | bigint };
  }
  export class DatabaseSync {
    constructor(location: string);
    exec(sql: string): void;
    prepare(sql: string): StatementSync;
    close(): void;
  }
}

declare module "node:assert/strict" {
  interface AssertStrict {
    (value: unknown, message?: string | Error): asserts value;
    ok(value: unknown, message?: string | Error): asserts value;
    equal<T>(actual: unknown, expected: T, message?: string | Error): asserts actual is T;
    notEqual(actual: unknown, expected: unknown, message?: string | Error): void;
    deepEqual(actual: unknown, expected: unknown, message?: string | Error): void;
    throws(fn: () => unknown, error?: RegExp | Function | Error, message?: string): void;
    rejects(fn: Promise<unknown> | (() => Promise<unknown>), error?: RegExp | Function | Error, message?: string): Promise<void>;
  }
  const assert: AssertStrict;
  export default assert;
}

declare module "node:test" {
  export function describe(name: string, fn: () => void | Promise<void>): void;
  export function it(name: string, fn: () => void | Promise<void>): void;
}
