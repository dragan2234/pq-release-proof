# PQ Release Proof

A command-line demo of software release approval with leanXMSS signatures and
a LeanVM aggregate proof. The verifier accepts a file if the proof covers its
SHA-256 digest (with a protocol prefix) for at least two distinct members of a
locally trusted set of three maintainers.

## Run the demo

Use Python 3.11 or later on a platform with a compatible
[py-lean-pq wheel](https://pypi.org/project/py-lean-pq/0.21.0/), such as
macOS on Apple Silicon or Linux x86-64 with AVX2 and PCLMULQDQ.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
printf 'example release\n' > release.txt
python release_proof.py demo release.txt demo
python release_proof.py verify release.txt demo/policy.json demo/signers.json demo/proof.bin
printf 'tampered release\n' > release.txt
python release_proof.py verify release.txt demo/policy.json demo/signers.json demo/proof.bin
```

The last command should exit with status 1. Choose a fresh output directory each
time you run `demo`.

## Verification model

Provision `policy.json` independently of the release. The release producer
can supply the artifact, `signers.json`, and `proof.bin`. The verifier
checks that the signer keys are distinct and authorized and reconstructs the
exact public claims from those keys and the local file. LeanVM verifies the
proof against those claims. The signer identities are public.

The demo generates pruned leanXMSS keys from public test seeds. Use that policy
only with the demo. Real leanXMSS signers need protected keys and durable
tracking of one-time leaf indices. The signed message identifies file contents.
Deployment-specific release identity, version checks, and rollback protection
would require a signed manifest and verifier policy.
