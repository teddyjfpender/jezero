# SLH-DSA conformance vectors

The ACVP cases come from the National Institute of Standards and Technology (NIST)
[ACVP-Server](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files)
at commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`, in
`SLH-DSA-{keyGen,sigGen}-FIPS205/internalProjection.json`. The generator reads the
per-variant split of these files checked into
[fastslhdsa](https://github.com/gakonst/fastslhdsa/tree/d0f1c3846f02935dab4540b4b61a2571e7b649de/vectors/acvp)
at commit `d0f1c3846f02935dab4540b4b61a2571e7b649de`.

Modified on 2026-12-10 (workspace date) by selecting the first key generation case
and the shortest external pure deterministic and prehash hedged case per
variant. SHA2-128s also includes the shortest pure hedged and prehash deterministic
case. These are all byte-for-byte cases from the NIST source encoded in compact
binary files. The tests compare complete keys and signatures.

Each `.kat` file starts with the two-byte key case ID, one-byte signature case
count, and the expected private and public keys. The first three private-key
fields are the independent seed inputs. Each following case holds its two-byte
case ID, one-byte mode (bit 0 hedged, bit 1 prehash), one-byte prehash OID arc
(0 for pure), two-byte context and message lengths, the private and public keys,
optional additional randomness, signature, context, and message. Integer
fields are big-endian. Key, randomness, and signature sizes follow FIPS 205.

The `perseverance/` directory copies the raw SHA2-128s and signed native Invoke
fixtures from
[Perseverance pq-blockifier](https://github.com/starknet-innovation/perseverance/tree/5343a76c2c725b664b13525823ddb5e19190141b/domains/execution/pq-blockifier/tests/fixtures/slh-sha2-128s)
at commit `5343a76c2c725b664b13525823ddb5e19190141b` (Apache-2.0). The raw fixture
uses a 32-byte message and empty context. The Invoke envelopes carry scheme 3
under each Blake suite and verify with `wallet-public.bin`.

With both pinned revisions checked out locally, regenerate from the repository
root using:

```sh
python3 vectors/slh-dsa/generate.py /path/to/fastslhdsa /path/to/perseverance
```

Tests use the checked-in vectors and require no runtime downloads.

## ACVP-Server license

NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create derivative works of the software or any portion of the software, and you may copy and distribute such modifications or works. Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software.

NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.

You are solely responsible for determining the appropriateness of using and distributing the software and you assume all risks associated with its use, including but not limited to the risks and costs of program errors, compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or interruption of operation. This software is not intended to be used in any situation where a failure could cause risk of injury or damage to property. The software developed by NIST employees is not subject to copyright protection within the United States.
