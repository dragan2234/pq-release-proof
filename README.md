# PQ Release Proof

A command-line demo of software release approval with leanXMSS signatures and
a LeanVM aggregate proof. The verifier accepts a file for a project and release
version if the proof covers that manifest for at least two distinct members of a locally
trusted set of three maintainers.

## Run the demo

Use Python 3.11 or later on a platform with a compatible
[py-lean-pq wheel](https://pypi.org/project/py-lean-pq/0.21.0/), such as
macOS on Apple Silicon or Linux x86-64 with AVX2 and PCLMULQDQ.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
printf 'example release\n' > release.txt
python release_proof.py demo release.txt demo --project example --version 1.0.0
python release_proof.py verify release.txt demo/policy.json demo/signers.json demo/proof.bin --project example --version 1.0.0
python release_proof.py verify release.txt demo/policy.json demo/signers.json demo/proof.bin --project other --version 1.0.0
python release_proof.py verify release.txt demo/policy.json demo/signers.json demo/proof.bin --project example --version 1.0.1
printf 'tampered release\n' > release.txt
python release_proof.py verify release.txt demo/policy.json demo/signers.json demo/proof.bin --project example --version 1.0.0
```

Verification exits with status 1 for project `other`, version `1.0.1`, and the
tampered file. Choose a fresh output directory each time you run `demo`.
Both commands require `--project` with a name containing at least one
non-whitespace character and default to version `1` when `--version` is omitted.

## Signed manifest format

1. Hash the raw file bytes with Keccak-256 using `Crypto.Hash.keccak.new(digest_bits=256)`.
   Encode the digest as 64 lowercase hexadecimal characters.
2. Serialize a JSON object with exactly three string fields in this order,
   `artifact_keccak256`, `project`, and `version`. Use Python's `json.dumps` with
   `ensure_ascii=True`, `separators=(",", ":")`, and `sort_keys=True`, then
   encode the result as ASCII. The project and version are the exact `--project`
   and `--version` strings, with JSON escaping and no normalization. The manifest
   has no BOM or trailing newline. For example, an empty file for project
   `example` at version `1.0.0` yields these bytes.

   ```json
   {"artifact_keccak256":"c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470","project":"example","version":"1.0.0"}
   ```

3. Prepend `b"pq-release-proof/v2\x00"` to the manifest bytes. The prefix ends
   with a single NUL byte. Hash the complete byte sequence with Keccak-256 and
   use the 32 raw digest bytes as the leanXMSS message.

Regenerate proofs made with protocol v1 or an earlier v2 manifest without a
project field.

## Verification model

Provision `policy.json` independently of the release. The release producer
can supply the artifact, `signers.json`, and `proof.bin`. The verifier
checks that the signer keys are distinct and authorized and reconstructs the
exact public claims from those keys, the local file, and the expected project
and release version supplied to `verify`. LeanVM verifies the proof against
those claims. The signer identities are public.

The demo generates pruned leanXMSS keys from public test seeds. Use that policy
only with the demo. Real leanXMSS signers need protected keys and durable
tracking of one-time leaf indices. Deployments need a separate policy for
choosing the expected version and preventing rollback.

## Local aggregation benchmark

After installing `requirements.txt` in the virtual environment, run:

```sh
.venv/bin/python -B benchmark_aggregation.py
```

The default batch sizes are 1, 8, 32, and 128 releases. Pass a space-separated
list of positive integers to `--counts` to choose other sizes. The script
generates two fresh test keys and uses `release_message` to prepare enough
messages for the largest batch. Each key uses one distinct leaf index per
release. Each batch reuses the corresponding prefix of these signatures for
both direct verification and one LeanVM aggregate. Use `--low-memory` to trade
proving time for lower peak memory.

The byte counts are compact verification payload sizes. Both include the two
32-byte public keys once per batch and one 32-byte manifest digest per release.
Both keys sign every release in a fixed order, so the verifier can reconstruct
the claims from these shared inputs. The direct payload adds both serialized
signatures per release. The aggregate payload adds the serialized proof once.
The counts exclude transport framing, the trust policy, and the files or
manifests used to reconstruct the digests in a release workflow.

Verification times are medians of nine in-memory runs after two warm-ups per
method and batch. Direct verification calls `xmss_verify` for each signature.
Aggregate verification includes decoding and verifying the serialized proof
with `Aggregate.from_bytes`. Proving time measures one `aggregate` call per
batch after one untimed prover warm-up. Key generation, file hashing, signing,
and proof serialization are outside the timed sections.

Measured on an Apple M1 Pro with 16 GB RAM, macOS 26.2, Python 3.14.2, and
`py-lean-pq` 0.21.0 in the default memory mode. All four batches completed.
Proof sizes can vary across runs.

| Releases | Direct bytes | Aggregate bytes | Direct verify (ms) | Aggregate verify (ms) | Prove (s) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 3208 | 160240 | 0.036 | 7.889 | 0.047 |
| 8 | 25216 | 171592 | 0.273 | 7.855 | 0.061 |
| 32 | 100672 | 159524 | 1.113 | 8.151 | 0.134 |
| 128 | 402496 | 182648 | 4.478 | 8.602 | 0.333 |

### Payload size crossover

On the same Mac and with the same settings, run the benchmark five times in
separate processes with fresh test keys each time:

```sh
for run in 1 2 3 4 5; do
  .venv/bin/python -B benchmark_aggregation.py --counts 48 56 64 80 || break
done
```

Payload sizes include the same public inputs as the baseline. Verification
times are the median of the five per-run medians for each method.

| Releases | Direct bytes | Aggregate median (bytes) | Aggregate range (bytes) | Direct verify (ms) | Aggregate verify (ms) | Aggregate smaller |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 48 | 150,976 | 173,788 | 173,276–174,684 | 1.689 | 8.488 | 0/5 |
| 56 | 176,128 | 176,396 | 175,500–176,844 | 1.973 | 8.528 | 2/5 |
| 64 | 201,280 | 175,948 | 175,180–176,172 | 2.269 | 8.498 | 5/5 |
| 80 | 251,584 | 166,752 | 166,080–167,264 | 2.860 | 8.728 | 5/5 |

**64 releases** was the first tested size where the aggregate payload was
smaller in all five runs. At 56 releases, it was smaller in two of five runs.
