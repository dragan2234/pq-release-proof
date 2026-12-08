"""Demo of 2-of-3 software release approval using leanXMSS proofs."""

import argparse
import json
from pathlib import Path

import py_lean_pq as lpq
from Crypto.Hash import keccak

MANIFEST_PREFIX = b"pq-release-proof/v2\x00"
DEFAULT_RELEASE_VERSION = "1"


def release_manifest(artifact: Path, version: str, *, project: str) -> bytes:
    if not project.strip():
        raise ValueError("Project name must not be empty")
    digest = keccak.new(digest_bits=256)
    with artifact.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return json.dumps(
        {"artifact_keccak256": digest.hexdigest(), "project": project, "version": version},
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")


def release_message(
    artifact: Path, version: str = DEFAULT_RELEASE_VERSION, *, project: str
) -> bytes:
    digest = keccak.new(digest_bits=256)
    digest.update(MANIFEST_PREFIX)
    digest.update(release_manifest(artifact, version, project=project))
    return digest.digest()


def decode_keys(values):
    if not isinstance(values, list) or any(
        not isinstance(value, str) or len(value) != 64 for value in values
    ):
        raise ValueError("Expected a list of 32-byte public keys in hex")
    keys = [bytes.fromhex(value) for value in values]
    if any(len(key) != 32 for key in keys):
        raise ValueError("Expected 32-byte public keys")
    return keys


def approval_claims(trusted, signers, message):
    if len(trusted) != 3 or len(set(trusted)) != 3:
        raise ValueError("Policy must contain three distinct trusted keys")
    if len(set(signers)) != len(signers) or len(signers) < 2:
        raise ValueError("At least two distinct signers are required")
    if not set(signers).issubset(trusted):
        raise ValueError("Unknown signer")
    return [(key, message) for key in signers]


def verify(
    artifact, policy_file, signers_file, proof_file, version=DEFAULT_RELEASE_VERSION, *, project: str
):
    trusted = decode_keys(json.loads(policy_file.read_text(encoding="utf-8")))
    signers = decode_keys(json.loads(signers_file.read_text(encoding="utf-8")))
    message = release_message(artifact, version, project=project)
    claims = approval_claims(trusted, signers, message)
    lpq.Aggregate.from_bytes(proof_file.read_bytes(), xmss_claims=claims)


def make_demo(
    artifact: Path, output: Path, version: str = DEFAULT_RELEASE_VERSION, *, project: str
):
    message = release_message(artifact, version, project=project)
    output.mkdir()
    keys = [lpq.XmssSecretKey.from_seed_pruned(byte * 32, 0, 7)
            for byte in (b"\x01", b"\x02", b"\x03")]
    signers = keys[:2]
    aggregate = lpq.aggregate(xmss=[
        (key.public_key, message, key.sign(message, 0)) for key in signers
    ])

    for filename, group in (("policy.json", keys), ("signers.json", signers)):
        encoded_keys = [key.public_key.hex() for key in group]
        (output / filename).write_text(json.dumps(encoded_keys, indent=2) + "\n",
                                       encoding="utf-8")
    proof = aggregate.to_bytes()
    (output / "proof.bin").write_bytes(proof)
    print(f"Created demo proof ({len(proof):,} bytes)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    demo = commands.add_parser("demo", help="Sign with public test seeds and prove")
    demo.add_argument("artifact", type=Path)
    demo.add_argument("output", type=Path)

    verifier = commands.add_parser("verify", help="Verify using a trusted local policy")
    for field in ("artifact", "policy", "signers", "proof"):
        verifier.add_argument(field, type=Path)
    for command in (demo, verifier):
        command.add_argument("--project", required=True, help="Project name in the signed manifest")
        command.add_argument("--version", default=DEFAULT_RELEASE_VERSION,
                             help="Release version in the signed manifest (default: %(default)s)")
    args = parser.parse_args()

    try:
        if args.command == "demo":
            make_demo(args.artifact, args.output, args.version, project=args.project)
        else:
            verify(args.artifact, args.policy, args.signers, args.proof, args.version,
                   project=args.project)
            print("Verified: at least two trusted maintainers approved this artifact")
    except (OSError, ValueError, lpq.LeanPqError) as error:
        parser.exit(1, f"{args.command} failed: {error}\n")


if __name__ == "__main__":
    main()
