# SHA-2

An allocation-free SHA-2 interface backed by the Zig standard library.
The workspace tests compare the four primary variants with NIST CAVP
fixtures. Use `init`, `update`, `final`, or `hash`.
