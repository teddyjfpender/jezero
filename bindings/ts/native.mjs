import { dlopen, FFIType, toArrayBuffer } from "bun:ffi";
import { Codec } from "./dist/index.js";

import { fileURLToPath } from "node:url";
import { signatures } from "./abi-signatures.mjs";

const ffi = { pointer: FFIType.ptr, u32: FFIType.u32, void: FFIType.void };

/** Open a native dylib or shared library built with `zig build abi`. */
export function loadNative(path) {
  const definitions = Object.fromEntries(Object.entries(signatures).map(([name, { args, returns }]) =>
    [name, { args: args.map(arg => ffi[arg]), returns: ffi[returns] }]));
  const library = dlopen(path instanceof URL ? fileURLToPath(path) : path, definitions);
  let closed = false;
  const requireOpen = () => { if (closed) throw new Error("Native Starknet Zig ABI is closed"); };
  try {
    return {
      codec: new Codec({
        alloc(size) { requireOpen(); return Number(library.symbols.sz_alloc(size)); },
        free(address, size) { requireOpen(); library.symbols.sz_free(address, size); },
        view(address, size) { return new Uint8Array(toArrayBuffer(address, 0, size)); },
        call(method, ...args) { requireOpen(); return library.symbols[method](...args); },
      }),
      close() { if (!closed) { closed = true; library.close(); } },
    };
  } catch (error) {
    library.close();
    throw error;
  }
}
