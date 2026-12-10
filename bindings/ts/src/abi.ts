export interface AbiDriver {
  alloc(size: number): number;
  free(address: number, size: number): void;
  view(address: number, size: number): Uint8Array;
  call(method: string, ...args: number[]): number;
}

const OK = 0;
const TOO_SMALL = 2;
export const maxBytes = 8 * 1024 * 1024;

export class CodecError extends Error {
  constructor(public readonly operation: string, public readonly code: number) {
    super(`${operation} failed with codec status ${code}`);
    this.name = "CodecError";
  }
}

export async function loadWasm(bytes: BufferSource): Promise<Codec> {
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const memory = instance.exports.memory;
  if (!(memory instanceof WebAssembly.Memory)) throw new Error("Missing ABI memory");
  function call(name: string, ...args: number[]): number {
    const api = instance.exports[name];
    if (typeof api !== "function") throw new Error(`Missing ABI symbol ${name}`);
    return Number(api(...args));
  }
  return new Codec({
    alloc: size => call("sz_alloc", size) >>> 0,
    free: (address, size) => { call("sz_free", address, size); },
    view: (address, size) => new Uint8Array(memory.buffer, address, size),
    call,
  });
}

export class Codec {
  constructor(private readonly driver: AbiDriver) {
    if (driver.call("sz_version") !== 1) throw new Error("Unsupported Starknet Zig ABI version");
  }

  scope<T>(run: (scope: MemoryScope) => T): T {
    const scope = new MemoryScope(this.driver);
    try { return run(scope); } finally { scope.close(); }
  }
}

class MemoryScope {
  readonly #allocations: Array<{ address: number; size: number; secret: boolean }> = [];

  constructor(private readonly driver: AbiDriver) {}

  alloc(size: number, secret = false): number {
    if (!Number.isSafeInteger(size) || size < 0 || size > maxBytes) throw new RangeError("ABI buffer size");
    if (size === 0) return 0;
    const address = this.driver.alloc(size);
    if (!address) throw new Error("ABI allocation failed");
    this.#allocations.push({ address, size, secret });
    return address;
  }

  copy(bytes: Uint8Array, secret = false): number {
    const address = this.alloc(bytes.byteLength, secret);
    if (address) this.driver.view(address, bytes.byteLength).set(bytes);
    return address;
  }

  output(address: number, size: number): Uint8Array<ArrayBuffer> {
    if (!address) return new Uint8Array();
    return new Uint8Array(this.driver.view(address, size));
  }

  fixed(method: string, size: number, ...args: number[]): Uint8Array<ArrayBuffer> {
    const out = this.alloc(size);
    this.checked(method, ...args, out);
    return this.output(out, size);
  }

  checked(method: string, ...args: number[]): void {
    const status = this.driver.call(method, ...args);
    if (status !== OK) throw new CodecError(method, status);
  }

  variable(method: string, args: number[], initialCapacity: number): Uint8Array<ArrayBuffer> {
    const written = this.alloc(4);
    let capacity = Math.min(initialCapacity, maxBytes);
    for (let attempt = 0; attempt < 2; attempt++) {
      const out = this.alloc(capacity);
      const status = this.driver.call(method, ...args, out, capacity, written);
      if (status !== OK && status !== TOO_SMALL) throw new CodecError(method, status);
      const countBytes = this.driver.view(written, 4);
      const size = new DataView(countBytes.buffer, countBytes.byteOffset, 4).getUint32(0, true);
      if (status === OK) {
        if (size > capacity) throw new Error("Invalid ABI output length");
        return this.output(out, size);
      }
      if (size <= capacity) throw new Error("Invalid ABI sizing response");
      capacity = size;
    }
    throw new CodecError(method, TOO_SMALL);
  }

  close(): void {
    for (const { address, size, secret } of this.#allocations.reverse()) {
      if (secret) this.driver.view(address, size).fill(0);
      this.driver.free(address, size);
    }
    this.#allocations.length = 0;
  }
}
