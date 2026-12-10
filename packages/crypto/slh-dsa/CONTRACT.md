# SLH-DSA contract

The adapter uses the upstream default signing fault checks. Pure SLH-DSA and
HashSLH-DSA have separate signing and verification entry points. Keys and
signatures use the sizes fixed by the selected FIPS 205 parameter set. The
caller owns input and output buffers, randomness, key erasure and enforcement
of the per-key signature limit across all signers.

The package exposes FIPS 205 and its vector coverage. SDK account wiring,
older SPHINCS+ variants and SDK-specific signing side-channel checks remain
separate release gates.
