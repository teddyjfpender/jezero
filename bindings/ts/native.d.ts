import type { Codec } from "./dist/abi.js";

export function loadNative(path: string | URL): { codec: Codec; close(): void };
