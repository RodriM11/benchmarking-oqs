# Methodology

## What is measured

Every Round 3 candidate of the NIST additional signatures process that is still active: FAEST, MAYO, MQOM, QR-UOV, SDitH, SNOVA, SQIsign and UOV, in all parameter sets offered by liboqs. HAWK was withdrawn on 29 July 2026 and is not in liboqs.

Baselines on the same machine: ML-DSA at its three levels and SLH-DSA-SHA2-128s and 128f from liboqs, and ECDSA P-256 from OpenSSL. They are few because every one adds measuring time.

`config/algorithms.csv` is generated from the pinned liboqs and oqs-provider sources, and CI checks that it still matches them. Its `core` set is the parameter sets that oqs-provider enables for TLS by default, plus the baselines. It leaves out UOV at levels 3 and 5.

ECDSA P-256 is listed at level 1 because it is usually compared with that category. It has no post-quantum security.

Three suites build on each other:

| Suite | Measures | Question it answers |
|---|---|---|
| `primitives` | Key generation, signing, verification with liboqs | How fast is the algorithm? |
| `protocols` | X.509, CMS and TLS 1.3 computation in one process, no network | What does it cost a server or a client to use it? |
| `network` | Complete TLS 1.3, QUIC and DTLS 1.3 handshakes between two processes | What does a user notice? |

## Metrics

| Metric | Source |
|---|---|
| Time (ns) | `CLOCK_MONOTONIC_RAW` |
| Core cycles | Linux `perf_event_open`, `PERF_COUNT_HW_CPU_CYCLES`, user space only |
| TSC cycles | `rdtsc`/`rdtscp`, fenced; x86-64 fallback when the previous one is unavailable |
| Sizes | Public key, secret key, maximum signature (liboqs data sheets), largest signature observed |

NIST asks submitters for time or clock cycles per operation together with a description of the processor, memory and operating system [1]. Both units are recorded here for every sample, and `meta.json` describes the platform.

**Core cycles and TSC cycles are different units.** The TSC runs at a constant rate, so with frequency scaling or turbo it counts more or fewer ticks than the core did cycles. The counter in use is named in every report. Results with different counters must not be compared in cycles. If neither counter is available, only time is reported; time is never converted into cycles.

The cost of an empty measurement is recorded with the raw samples and not subtracted.

## Builds

| Build | liboqs | AES, SHA-2, SHA-3 |
|---|---|---|
| `opt` | Tuned for the CPU (`-march=native`), optimised implementations | liboqs with CPU instructions, or OpenSSL |
| `ref` | Portable C, baseline instruction set | liboqs, portable C |

The implementation column matters as much as the number next to it. **liboqs has only portable C code for FAEST and SLH-DSA, whereas the other candidates have AVX2 code.** In `opt` results on x86-64 those two are therefore at a disadvantage that says nothing about the schemes. `ref` compares all candidates on equal terms, but none at its best. Publish both.

In the `protocols` and `network` suites, ML-DSA and SLH-DSA are OpenSSL's own implementations in both builds, since oqs-provider leaves them out when OpenSSL has them. Hashing, key exchange and record protection are OpenSSL's as well; `ref` changes only the signature code from liboqs.

ECDSA always uses OpenSSL's assembly, in `ref` as well. It is a practical reference point, not a portable C comparison.

## Procedure

1. A run consists of several **rounds**. In each round every algorithm runs in a new process, in a freshly shuffled order. Memory layout, cache state and temperature change between processes, and repetitions inside one process cannot show that variation [2, 3].
2. Each process pins itself to one CPU (`--cpu`) and measures key generation, then signing and verification for each message length.
3. Signing and verification use several key pairs, one after the other. The first operation with each key is a warm-up and is discarded.
4. Every signing operation gets a different message, so that schemes with rejection sampling or message-dependent running time are sampled over their whole distribution.
5. Every signature is verified, and one signature per key and message length is checked to be rejected for a modified message. Any error fails the job.
6. Sampling stops at the profile's maximum number of samples, or when the time budget is used up and the minimum has been reached.

Message lengths in the `full` profile are 59 bytes (the short message used by SUPERCOP [4]), 1 KiB, 16 KiB and 1 MiB. All schemes hash the message first, so the long ones show the point from which hashing dominates.

| Profile | Algorithms | Rounds | Samples per primitive operation | Purpose |
|---|---|---:|---:|---|
| `smoke` | all | 2 | 4 | CI, correctness only |
| `preflight` | core | 1 | 2 | Shows that a machine can do a full run |
| `quick` | core | 3 | 24 to 600 | First look |
| `full` | all | 5 | 120 to 10,000 | Publication |

The `network` suite uses the core set and eight more parameter sets at level 1: the smallest or fastest ones of schemes whose default set in oqs-provider is neither. Rounds, warm-up, limits and statistics work the same way in all suites.

## Protocols

All protocols use a chain of root, intermediate and leaf certificate with the same algorithm throughout. The verifier holds the root; leaf and intermediate are sent. The oqs-provider module is built with every parameter set enabled, using its own scripts.

| Operation | Includes |
|---|---|
| `x509-issue` | Encoding and signing a certificate |
| `x509-verify` | Parsing leaf and intermediate and verifying the chain: two signature verifications |
| `cms-sign` | Creating and encoding a SignedData message with signed attributes, the content, the leaf and the intermediate |
| `cms-verify` | Parsing it, verifying the chain and the message: three signature verifications |
| `tls-client`, `tls-server` | All computation of one side of a TLS 1.3 handshake through memory buffers |

The signed attributes of CMS contain a digest of the content: SHA-256 for ECDSA P-256, SHA-512 for all others. `bytes` in `summary.csv` is the size of the issued certificate, of the chain, of the CMS message, or of everything that side of the handshake sends.

TLS uses server authentication, X25519MLKEM768 for every algorithm, so that only the signature varies, a single offered signature scheme, and no session tickets. OpenSSL's 100 kB limit for certificate messages is raised, since several UOV and QR-UOV chains exceed it. The large-key UOV variants that oqs-provider excludes from TLS are measured in X.509 and CMS only.

## Network

A client opens one connection at a time to a server in another process.

| Operation | From before the first packet until |
|---|---|
| `*-handshake` | the client has finished the handshake |
| `*-first-byte` | the client has received one byte, sent by the server when its own handshake is complete |

TLS times include the TCP handshake. **Compare protocols by first byte.** The handshake ends at a different point in DTLS 1.3, where the client waits for its last message to be acknowledged.

Delay and loss are emulated with two network namespaces and netem, adding half the round-trip time in each direction, following Paquin, Stebila and Tamvada [7]. The `full` profile uses the round-trip times of their emulation (5.6, 31.2, 78.7 and 195.7 ms) without loss, and 31.2 ms with 1% loss. Look at the 95th percentile as they do: with loss, a retransmission affects only some handshakes. Segmentation offload is disabled, because netem would otherwise drop whole bundles of segments, and so is the caching of TCP metrics between connections.

What shapes the results for large certificates:

- TCP and QUIC both start with a congestion window of about 10 packets, so longer server flights take more round trips.
- A QUIC server may send at most three times what it has received until the client's address is validated. The server does not use Retry here, as is common. `bench_net --retry` measures the alternative.
- DTLS does not pace its flights the way TCP and QUIC do. Very large ones can overflow the receiver's socket buffer and have to be sent again.

Handshakes that fail or take longer than 30 seconds are counted as failures and are not part of the timings.

## Statistics

No sample is removed as an outlier. `summary.csv` contains, for each operation and unit:

| Columns | Meaning |
|---|---|
| `n`, `rounds` | Samples and rounds |
| `mean`, `stdev` | Mean and sample standard deviation of all samples |
| `ci95_low`, `ci95_high` | 95% confidence interval of the mean, computed from the round means with Student's t |
| `median`, `q1`, `q3` | Median and quartiles |
| `stq1`, `stq2`, `stq3` | Stabilised quartiles: means of the central parts of the distribution around each quartile, as used by SUPERCOP since 2026 [4, 5] |
| `min`, `max`, `p95`, `p99` | Extremes and tail percentiles |
| `round_spread` | Difference between the largest and smallest round median, relative to the median |

How to read them:

- Use the **median** (or `stq2`) to compare algorithms. Interrupts and other disturbances only ever add time, which moves the mean.
- Use the **mean** for throughput, and for schemes whose running time varies by design.
- A large `stdev` with a small `round_spread` is a property of the algorithm. A large `round_spread` is a problem of the machine; reports mark it above 5%.
- The confidence interval is based on rounds because samples within a process are not independent. Treating them as independent makes the interval far too narrow [2].

## Preparing a machine

`python3 -m oqsbench check` lists conditions that disturb measurements. `sudo scripts/tune.sh apply` selects the performance governor, disables turbo and SMT, and lets users count cycles, until `restore` or a reboot. `scripts/run_all.sh` does this by itself, and measures on the fastest CPU with the highest number. eBACS also normally disables overclocking features such as Turbo Boost [6].

Virtual machines and shared CI runners are unsuitable for publication.

## Not covered yet

Memory use, side channels, hybrid signatures, client authentication, concurrent connections, limited bandwidth, and platforms without an operating system.

## References

1. NIST, *Submission Requirements and Evaluation Criteria for the Post-Quantum Cryptography Standardization Process*, sections 2.B.2 and 4.B. <https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/submission-requirements/algo-specs-(pqc)>
2. T. Kalibera, R. Jones, *Rigorous Benchmarking in Reasonable Time*, ISMM 2013. <https://doi.org/10.1145/2464157.2464160>
3. A. Georges, D. Buytaert, L. Eeckhout, *Statistically Rigorous Java Performance Evaluation*, OOPSLA 2007. <https://doi.org/10.1145/1297027.1297033>
4. eBATS: ECRYPT Benchmarking of Asymmetric Systems. <https://bench.cr.yp.to/results-sign.html>
5. D. J. Bernstein, paper on stable and robust replacements for quartiles, 2025. <https://cr.yp.to/papers/rsrst-20250727.pdf>
6. D. J. Bernstein, *eBACS* talk slides, 2024. <https://cr.yp.to/talks/2024.09.09/slides-djb-20240909-ebacs-4x3.pdf>
7. C. Paquin, D. Stebila, G. Tamvada, *Benchmarking Post-Quantum Cryptography in TLS*, PQCrypto 2020. <https://eprint.iacr.org/2019/1447>
