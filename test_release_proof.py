import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from Crypto.Hash import keccak

import release_proof


class ReleaseProofTests(unittest.TestCase):
    def test_manifest_and_message_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "release.bin"
            artifact.touch()
            project = 'project-ž"'
            version = '1.0-č"\n'
            manifest = (
                b'{"artifact_keccak256":"c5d2460186f7233c927e7db2dcc703c0e500'
                b'b653ca82273b7bfad8045d85a470","project":"project-\\u017e\\\"",'
                b'"version":"1.0-\\u010d\\\"\\n"}'
            )
            self.assertEqual(
                release_proof.release_manifest(artifact, version, project=project), manifest
            )
            digest = keccak.new(digest_bits=256, data=b"pq-release-proof/v2\x00" + manifest)
            self.assertEqual(
                release_proof.release_message(artifact, version, project=project), digest.digest()
            )

    def test_proof_binds_artifact_project_and_version(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "release.bin"
            artifact.write_bytes(b"example release\n")
            output = Path(directory) / "demo"
            with contextlib.redirect_stdout(io.StringIO()):
                release_proof.make_demo(artifact, output, version="1.0.0", project="project-a")

            verify_args = (artifact, output / "policy.json", output / "signers.json", output / "proof.bin")
            release_proof.verify(*verify_args, version="1.0.0", project="project-a")
            with self.subTest(project="project-b"):
                with self.assertRaises(release_proof.lpq.LeanPqError):
                    release_proof.verify(*verify_args, version="1.0.0", project="project-b")
            with self.subTest(version="release"):
                with self.assertRaises(release_proof.lpq.LeanPqError):
                    release_proof.verify(*verify_args, version="1.0.1", project="project-a")
            with self.subTest(version="protocol"):
                with patch.object(release_proof, "MANIFEST_PREFIX", b"pq-release-proof/v3\x00"):
                    with self.assertRaises(release_proof.lpq.LeanPqError):
                        release_proof.verify(*verify_args, version="1.0.0", project="project-a")
            with self.subTest(artifact="changed contents"):
                artifact.write_bytes(b"tampered release\n")
                with self.assertRaises(release_proof.lpq.LeanPqError):
                    release_proof.verify(*verify_args, version="1.0.0", project="project-a")

    def test_manifest_rejects_empty_project(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "release.bin"
            artifact.touch()
            for project in ("", " \t"):
                with self.subTest(project=project):
                    with self.assertRaisesRegex(ValueError, "Project name must not be empty"):
                        release_proof.release_manifest(artifact, "1.0.0", project=project)
