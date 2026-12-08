# aes-cache-attack

A cross-process Flush+Reload cache attack that recovers the full AES-128 key
from an encryption service using T-table AES, together with a countermeasure
and a comparison with AES-NI.

The victim never leaks its key through its output. It only touches different
cache lines of its lookup tables depending on the key, and an unprivileged
process that shares the AES library with it can see which ones.

## Threat model

**Victim:** a process that holds a secret AES key and encrypts any block a
client sends, like a TLS terminator or a disk encryption service. It uses
T-table AES from a shared library.

**Attacker:** an unprivileged process on the same machine. It can send
plaintexts to the victim and read the ciphertexts, and it can map the same
shared library read-only, so the kernel shares the library's physical pages
between the two processes. It uses only `clflush` and the timestamp counter,
both allowed in user mode. It cannot read the victim's memory or use any
privilege.

**Goal:** the full AES key.

## How it works

### Why T-table AES leaks

Fast software AES turns each round into lookups in four tables `Te0`..`Te3`.
The last round has no MixColumns and uses a fifth table `Te4`, which is just
the S-box:

```
c[j] = S[x] ^ k10[j]        S[x] is read from Te4[x]
```

`Te4` is 1 KB, which is 16 cache lines of 64 bytes, so line `i` holds the
entries for `x = 16i .. 16i + 15`. Which lines the last round reads depends on
the state, and the state depends on the key.

### Flush+Reload

For every encryption the attacker flushes all 16 lines of `Te4`, sends a
plaintext and waits for the ciphertext, then reloads every line and times it.
A fast load means the victim used that line, a slow load means it did not.
The lines are reloaded in a scrambled order so the prefetcher cannot fake a
hit, and the hit/miss threshold is measured at startup.

### From unused lines to the key

For a ciphertext byte `c[j]` and a guess `g` of `k10[j]`, the entry that was
read must have been `x = S^-1[c[j] ^ g]`. If line `x >> 4` was not used, the
guess is wrong, so every unused line is a vote against every guess that points
to it. The right guess only gets votes from measurement errors, so after
enough encryptions it is the one with the fewest votes. This recovers the last
round key, and the key schedule is then run backwards to get the AES key.

### Countermeasure

`libaes_preload.so` is the same code, but before the last round it reads one
entry from each of the 16 lines of `Te4`. After that every line is cached
whatever the key is, so the attacker always sees every line as used and learns
nothing.

## Results

Measured with `make eval` on an Intel Core i7-1165G7 (WSL2).

| target | placement | runs | key recovered | encryptions (median) | time (median) | lines seen as used |
|---|---|---|---|---|---|---|
| T-table | same-core | 10 | 10/10 | 200 | <0.01 s | 81% |
| T-table | cross-core | 10 | 10/10 | 600 | 0.04 s | 91% |
| T-table + preload | same-core | 1 | no (0/16) | 100000 (budget) | - | 100% |
| T-table + preload | cross-core | 1 | no (0/16) | 100000 (budget) | - | 99.5% |

Without measurement errors the share of used lines would be
`1 - (15/16)^16 = 64%` for T-table AES; the measured values are higher
because timing noise marks some unused lines as used. With preload every
line is always cached, so it stays at essentially 100%.

### Speed

`build/bench`, one block at a time, best of 5 runs:

| implementation | cycles/block |
|---|---|
| AES-NI | 22.5 |
| T-table | 125.3 |
| T-table + Te4 preload | 156.5 |

## Limitations

- The preload only protects the last round. `Te0`..`Te3` are still read with
  key-dependent indexes in rounds 1-9, so attacks on the first rounds would
  still work. The real fix is code without secret-dependent memory accesses,
  such as AES-NI or bitsliced constant-time AES.
- The attack needs physical pages shared with the victim, which a shared
  library gives for free between processes. Between VMs it needs page
  deduplication.
- The attacker triggers every encryption and waits for it. A real server does
  more work per request, which adds noise and needs more encryptions.
- Cross-core numbers depend a lot on the CPU, so a shared or virtualized
  machine is much noisier than a bare-metal desktop.

## Build and run

Needs Linux on x86-64, gcc, make and Python 3. matplotlib is optional and only
used for the histogram.

```
make            # libraries, victim, attacker, tests, benchmark
make test       # AES correctness, FIPS-197 and random blocks
make check      # short attack check, same as CI
make eval       # full evaluation, results in results/
```

Running the attack by hand:

```
KEY=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
taskset -c 0 ./build/victim build/libaes_ttable.so $KEY /tmp/aes.sock &
taskset -c 0 ./build/attacker -l build/libaes_ttable.so -s /tmp/aes.sock -c 0 -v 0 -k $KEY
```

`-k` is only used to print how many key bytes are correct. Without it the
attacker just prints the recovered key.

## Layout

```
include/aes.h            common AES interface of the libraries
src/aes_ttable.c         T-table AES, and the preload variant with -DAES_PRELOAD
src/aes_tables.c         generated tables, from tools/gen_tables.py
src/aes_ni.c             AES-NI implementation
src/victim.c             encryption service
src/flush_reload.c       flush, timed reload, calibration
src/key_recovery.c       votes and key guesses
src/aes_inverse.c        S-boxes and the inverted key schedule
src/attacker.c           the attack
tests/                   correctness test, benchmark, calibration demo
scripts/                 evaluation, CI check, plot
```

## References

- Y. Yarom, K. Falkner. FLUSH+RELOAD, a High Resolution, Low Noise, L3 Cache
  Side-Channel Attack. USENIX Security 2014.
- G. Irazoqui, M. S. Inci, T. Eisenbarth, B. Sunar. Wait a minute! A fast,
  Cross-VM attack on AES. RAID 2014.
- D. A. Osvik, A. Shamir, E. Tromer. Cache Attacks and Countermeasures, the
  Case of AES. CT-RSA 2006.

Only run this against your own processes on your own machine.
