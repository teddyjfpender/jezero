import type { Codec } from "./dist/index.js";

export function loadNative(path: string | URL): { codec: Codec; close(): void };
