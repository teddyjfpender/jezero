# SLH-DSA contract

The adapter uses the upstream default signing fault checks. Pure SLH-DSA and
HashSLH-DSA have separate signing and verification entry points. Keys and
signatures use the sizes fixed by the selected FIPS 205 parameter set. The
caller owns input and output buffers, randomness, key erasure and enforcement
of the per-key signature limit across all signers.

The package exposes FIPS 205 and its vector coverage. SDK account wiring,
older SPHINCS+ variants and SDK-specific signing side-channel checks remain
separate release gates.

The experimental Suite B BLAKE3 API brands keys and signatures by
parameter set. It owns the raw encodings and the pure framing
`0x00 || context_len:u8 || context || message`. The signer uses the
fastslhdsa FORS and hypertree redundant checks, recomputes the randomizer
and verifies the signature before returning it. A detected fault clears
the signature buffer. Verification checks the context length and the
signature equation. Key import checks length and recomputes the public
root for secret keys.

All six experimental sets use their pinned Suite B transcripts and
vectors. FIPS 205 qualification remains specific to standardized SHA2
and SHAKE. ASN.1 identifiers, a prehash mode, network acceptance and
independent binary side-channel qualification for BLAKE3 are outside the
experimental contract.
