# Stark ECDSA side-channel probe

Run this from the package directory with Zig 0.17.1.

```sh
zig build ct-check -Doptimize=ReleaseFast -Dct-samples=10000
```

The probe randomly interleaves a fixed private scalar with pseudorandom
private scalars drawn from the valid range. It measures key derivation and
the fixed-operation secret signing phase, using thread CPU time and the same
message and nonce mode for both classes. It removes the first ten samples in
each class and reports Welch's t-statistic with a failure threshold of 4.5.
Public output verification runs separately because its inputs are declassified.

On an Apple M4 Max under macOS/arm64, ReleaseFast passed 9,990 samples per
class with mean thread CPU times of 305,730 and 305,750 ns and Welch
(t=-0.166). A first run of 990 samples per class gave (t=-0.251).
The measurements are a fixed-versus-random diagnostic for this build.

The x86-64 Linux Valgrind probe cross-compiles. Run the taint check on Linux.

```sh
zig build ct-probe -Doptimize=ReleaseFast
valgrind --error-exitcode=1 --track-origins=yes ./zig-out/bin/stark-ecdsa-ct --memcheck
```

The taint annotations cover ephemeral entropy and private scalar arithmetic,
then declassify the key validity bit, public x-coordinate, and the selected
signature before verification. The Linux taint run remains to be exercised
on a Linux machine with Valgrind.
