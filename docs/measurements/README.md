# Recorded measurements

Output of `make bench` and `make ct`, kept so that every figure quoted in `FINDINGS.md` can be
traced to a run.

**[`TABLE.md`](TABLE.md) puts the recorded runs side by side.** It is generated
(`make measurements`); nothing in it is typed by hand.

**[`IMPACT.md`](IMPACT.md) turns them into a day of chain for a scanning wallet**: megabytes
of compact data and seconds of trial decryption at the largest load the consensus rules allow.
It is generated too (`make impact`), from the same recorded runs, from sizes obtained by
serializing an output, and from consensus constants cited in the file. Those figures are
estimates, not measurements of a wallet.

Each directory is one machine and contains:

| File | Produced by |
|---|---|
| `env.txt` | `make env-report` (date, CPU, kernel, compiler, Valgrind) |
| `trial-decryption.txt`, `trial-decryption.json` | `make bench` |
| `ct-xiphos-native-summary.txt`, `ct-xiphos-serial-summary.txt` | `make ct` (the summaries; the full Valgrind logs are CI artifacts and are not committed) |

| Directory | Machine |
|---|---|
| `dev-vm/` | virtualised x86-64, 2 vCPUs of an Intel Xeon at 2.10 GHz; the machine the code was developed on |
| `runner-i5-8300h/` | Intel Core i5-8300H laptop, Docker `ubuntu:24.04` under WSL2 |
| `ci-ubuntu-24.04/` | GitHub Actions hosted runner `ubuntu-24.04` (an AMD EPYC 9V74 at the time; the hosted runner's CPU varies from run to run), from the artifacts of one CI run |

To record a run of your own:

```sh
make bench && make ct
scripts/record-measurements.sh my-machine artifacts artifacts
make measurements
make impact
```

Timings from one machine say little about another, and on one machine they move by several
percent between runs. What carries over is the structure: which row is a multiple of which.
CI repeats both commands on every push and keeps the results as artifacts.
