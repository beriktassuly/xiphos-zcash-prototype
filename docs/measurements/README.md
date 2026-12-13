# Recorded measurements

Output of `make bench` and `make ct`, kept so that the numbers quoted in `FINDINGS.md` can be
traced to a run. Each directory is one machine on one day and contains:

| File | Produced by |
|---|---|
| `env.txt` | `make env-report` (CPU, kernel, compiler, Valgrind) |
| `trial-decryption.txt`, `trial-decryption.json` | `make bench` |
| `ct-xiphos-native-summary.txt`, `ct-xiphos-serial-summary.txt` | `make ct` (the summaries; the full Valgrind logs are CI artifacts and are not committed) |

| Directory | Machine |
|---|---|
| `2026-12-13-dev-vm/` | virtualised x86-64, 2 vCPUs of an Intel Xeon at 2.10 GHz; the machine the code was developed on |

Timings from one machine say little about another. What carries over is the structure: which
row is a multiple of which. CI repeats both commands on every push and keeps the results as
artifacts, and anyone can repeat them with the two `make` targets.
