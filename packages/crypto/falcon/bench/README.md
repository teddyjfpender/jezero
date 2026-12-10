# Falcon benchmarks

The [workspace Falcon SHAKE suite](../../../../bench/README.md#falcon-shake-suite)
compares verification of the same Falcon-512 SHAKE signature with PQClean.
Jezero consumes the packed account hint and PQClean consumes a standard
compressed Falcon signature. The benchmark covers the SHAKE transcript
and each implementation's own verifier.
