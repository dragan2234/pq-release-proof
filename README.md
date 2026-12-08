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

The script generates two fresh test keys and signs 128 release messages made
with `release_message`. Each key uses leaf indices 0 through 127 once. Each
batch reuses the corresponding prefix of these signatures for both direct
verification and one LeanVM aggregate. Use `--low-memory` to trade proving time
for lower peak memory.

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
