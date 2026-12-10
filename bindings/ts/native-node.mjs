import { dlopen, toArrayBuffer } from "node:ffi";
import { fileURLToPath } from "node:url";
import { Codec } from "./dist/index.js";
import { signatures } from "./abi-signatures.mjs";

/** Open a native dylib or shared library using Node's opt-in FFI. */
export function loadNative(path) {
  const definitions = Object.fromEntries(Object.entries(signatures).map(([name, { args, returns }]) =>
    [name, { parameters: args, result: returns }]));
  const { lib, functions } = dlopen(path instanceof URL ? fileURLToPath(path) : path, definitions);
  let closed = false;
  const requireOpen = () => { if (closed) throw new Error("Native Starknet Zig ABI is closed"); };
  try {
    return {
      codec: new Codec({
        alloc(size) {
          requireOpen();
          const pointer = functions.sz_alloc(size);
          const address = Number(pointer);
          if (!Number.isSafeInteger(address)) {
            functions.sz_free(pointer, size);
            throw new RangeError("Native pointer is outside the JavaScript safe integer range");
          }
          return address;
        },
        free(address, size) { requireOpen(); functions.sz_free(BigInt(address), size); },
        view(address, size) { return new Uint8Array(toArrayBuffer(BigInt(address), size, false)); },
        call(method, ...args) {
          requireOpen();
          const { args: types } = signatures[method];
          return functions[method](...args.map((value, i) => types[i] === "pointer" ? BigInt(value) : value));
        },
      }),
      close() { if (!closed) { closed = true; lib.close(); } },
    };
  } catch (error) {
    lib.close();
    throw error;
  }
}
