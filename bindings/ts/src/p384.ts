import { Codec, CodecError } from "./abi.js";

const digestSize = 48;
const signatureSize = 96;
const uncompressedSize = 97;
const compressedSize = 49;

/** Standalone P-384 ECDSA. Public keys use SEC1 and signatures use raw big-endian r || s. */
export class P384Signer {
  readonly #secret: Uint8Array;
  readonly #publicKey: Uint8Array;
  #destroyed = false;

  constructor(private readonly codec: Codec, secret: Uint8Array) {
    if (secret.length !== digestSize) throw new RangeError("Expected a 48-byte P-384 secret");
    this.#secret = new Uint8Array(secret);
    try {
      this.#publicKey = codec.scope(mem => mem.fixed("sz_p384_public_key", uncompressedSize, mem.copy(this.#secret, true)));
    } catch (error) {
      this.destroy();
      throw error;
    }
  }

  publicKey(): Uint8Array<ArrayBuffer> {
    return new Uint8Array(this.#publicKey);
  }

  async sign(message: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
    return this.signDigest(await sha384(message));
  }

  signDigest(digest: Uint8Array): Uint8Array<ArrayBuffer> {
    if (this.#destroyed) throw new Error("P-384 signer is destroyed");
    if (digest.length !== digestSize) throw new RangeError("Expected a 48-byte SHA-384 digest");
    const entropy = crypto.getRandomValues(new Uint8Array(digestSize));
    try {
      return this.codec.scope(mem => mem.fixed("sz_p384_sign", signatureSize,
        mem.copy(this.#secret, true), mem.copy(digest), mem.copy(entropy, true)));
    } finally { entropy.fill(0); }
  }

  destroy(): void {
    this.#secret.fill(0);
    this.#destroyed = true;
  }
}

export async function verifyP384(codec: Codec, publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean> {
  return verifyP384Digest(codec, publicKey, await sha384(message), signature);
}

export function verifyP384Digest(codec: Codec, publicKey: Uint8Array, digest: Uint8Array, signature: Uint8Array): boolean {
  if ((publicKey.length !== compressedSize && publicKey.length !== uncompressedSize) ||
      digest.length !== digestSize || signature.length !== signatureSize) return false;
  try {
    codec.scope(mem => mem.checked("sz_p384_verify", mem.copy(publicKey), publicKey.length, mem.copy(digest), mem.copy(signature)));
    return true;
  } catch (error) {
    if (error instanceof CodecError && error.code === 1) return false;
    throw error;
  }
}

async function sha384(message: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest("SHA-384", new Uint8Array(message)));
}
