# Hash vector sources

- `blake3.json` is BLAKE3's official vector file at
  [f3149ec5](https://github.com/BLAKE3-team/BLAKE3/blob/f3149ec5bb5449af877ba20377a11008ff499fa2/test_vectors/test_vectors.json).
  The upstream code and vectors are CC0-1.0, Apache-2.0, or Apache-2.0 WITH
  LLVM-exception. Restore the file with
  `git show f3149ec5bb5449af877ba20377a11008ff499fa2:test_vectors/test_vectors.json`
  from that repository.
- `rfc7693.json` contains the `abc` unkeyed results from Appendices D and E of
  [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693).
  Follow the RFC's IETF Trust terms.
- `nist.json` contains selected short and long byte-aligned records from NIST's
  public CAVP data. Download the [SHA-2, SHA-3 and SHAKE archives](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing),
  save them as `sha2.zip`, `sha3.zip`, and `shake.zip`, then run
  `python3 vectors/hashes/extract_nist.py ARCHIVE_DIR > vectors/hashes/nist.json`.
  The SHA-256 archive digests are recorded below.

```text
929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8  sha2.zip
cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c  sha3.zip
debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7  shake.zip
```
