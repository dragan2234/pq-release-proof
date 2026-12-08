"""Compare direct leanXMSS verification with one LeanVM aggregate per batch."""

import argparse
from pathlib import Path
from secrets import token_bytes
from statistics import median
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns

import py_lean_pq as lpq

from release_proof import release_message


RELEASE_COUNTS = (1, 8, 32, 128)
WARMUPS = 2
REPETITIONS = 9


def prepare_releases(count: int):
    keys = [
        lpq.XmssSecretKey.from_seed_pruned(token_bytes(32), 0, count - 1)
        for _ in range(2)
    ]
    public_keys = tuple(key.public_key for key in keys)
    messages = []
    signed_claims = []
    with TemporaryDirectory() as directory:
        for index in range(count):
            artifact = Path(directory) / f"release-{index}.bin"
            artifact.write_bytes(f"Benchmark artifact {index}\n".encode("ascii"))
            message = release_message(artifact, str(index + 1), project="aggregation-benchmark")
            messages.append(message)
            signed_claims.extend(
                (public_key, message, key.sign(message, index))
                for public_key, key in zip(public_keys, keys)
            )
    return public_keys, messages, signed_claims


def verify_direct(signed_claims):
    for public_key, message, signature in signed_claims:
        lpq.xmss_verify(public_key, message, signature)


def median_ms(verify, *args):
    for _ in range(WARMUPS):
        verify(*args)
    elapsed = []
    for _ in range(REPETITIONS):
        start = perf_counter_ns()
        verify(*args)
        elapsed.append(perf_counter_ns() - start)
    return median(elapsed) / 1_000_000


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--counts", nargs="+", type=int, default=RELEASE_COUNTS, metavar="COUNT",
        help="Release counts to benchmark in order (default: %(default)s)",
    )
    parser.add_argument("--low-memory", action="store_true",
                        help="Trade proving time for lower peak memory")
    args = parser.parse_args()
    if min(args.counts) < 1:
        parser.error("--counts requires positive release counts")

    lpq.set_low_memory(args.low_memory)
    public_keys, messages, all_signed_claims = prepare_releases(max(args.counts))

    # Warm up the prover before timing a batch.
    lpq.aggregate(xmss=all_signed_claims[:len(public_keys)])

    print("| Releases | Direct bytes | Aggregate bytes | Direct verify (ms) |"
          " Aggregate verify (ms) | Prove (s) |", flush=True)
    print("| ---: | ---: | ---: | ---: | ---: | ---: |", flush=True)
    for count in args.counts:
        signed_claims = all_signed_claims[:count * len(public_keys)]
        claims = [(public_key, message) for public_key, message, _ in signed_claims]
        public_bytes = sum(map(len, public_keys)) + sum(map(len, messages[:count]))
        direct_bytes = public_bytes + sum(len(signature) for _, _, signature in signed_claims)
        direct_ms = median_ms(verify_direct, signed_claims)

        print(f"Proving {count} releases ({len(claims)} signatures), "
              f"direct verification {direct_ms:.3f} ms", file=sys.stderr, flush=True)
        start = perf_counter_ns()
        aggregate = lpq.aggregate(xmss=signed_claims)
        prove_seconds = (perf_counter_ns() - start) / 1_000_000_000
        proof = aggregate.to_bytes()
        del aggregate

        aggregate_ms = median_ms(lpq.Aggregate.from_bytes, proof, claims)
        print(f"| {count} | {direct_bytes} | {public_bytes + len(proof)} | {direct_ms:.3f} |"
              f" {aggregate_ms:.3f} | {prove_seconds:.3f} |", flush=True)


if __name__ == "__main__":
    main()
