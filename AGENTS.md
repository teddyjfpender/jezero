# Working in Jezero

- Read [CONTRIBUTING.md](CONTRIBUTING.md) for the workspace map, exact checks and adoption scope.

- [SPEC.md](SPEC.md) is the source of truth. A change that departs from it changes the spec in the
  same commit, with the reason.
- Dependency direction: `crypto` ← `core` ← `transport` ← `sdk` ← `abi` ← `bindings`
  (`scripts/deps-check`). Crypto packages use the Zig standard library only.
- Crypto packages:
  - no allocation; constant time for secret data;
  - every fast path checked against the portable path;
  - hardened signing by default, with the unhardened path only under a name that says so.
- Every value derived under a profile carries the profile in its type. Never add a default profile.
- Vectors are copied into `vectors/` with a `SOURCE.md` (origin, commit, licence, regeneration
  command), never fetched at test time.
- Devnet tests stop only the processes they started and remove only the directories they made.
- `scripts/check` is the gate for every commit.
- Performance claims carry interleaved before/after numbers and the machine.
- Commit messages: `type(scope): summary`, then why, the commands run, and measurements.
- Opening issues or pull requests on other repositories (fastslhdsa, Perseverance, Kundera,
  starknet-devnet) needs the owner's explicit yes.
- Keep workspace acceptance tests under `tests/acceptance` and reusable data under `vectors/`.
  Use `scripts/check-source --staged` to verify indexed source even when the working tree differs.
