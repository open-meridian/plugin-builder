"""The signing job's push and hand-back, run as the workflow writes them,
with docker and curl stubbed.

RecordBuildResults takes an empty image_digest only with a blocked finding
saying why nothing was pushed, and refuses the build on it at once; without
one it answers 422 and the build waits as building until the hand-back limit
expires it (run 48111827279: GHCR answered `unknown blob` to the push).

Run: python3 tests/test_the_hand_back.py (needs PyYAML, bash and jq).
"""

import json
import os
import pathlib
import subprocess
import tempfile
import textwrap
import unittest

import yaml

WORKFLOW = pathlib.Path(__file__).parents[1] / ".github/workflows/build.yaml"
BLOCKED = "BUILD_FINDING_SEVERITY_BLOCKED"
PASSED = "BUILD_FINDING_SEVERITY_PASSED"
DIGEST = "sha256:" + "a" * 64
FINDINGS = [{"check": "size", "severity": PASSED, "detail": "120 MiB of the 1 GiB cap"}]


def sign_steps():
    workflow = yaml.safe_load(WORKFLOW.read_text())
    return workflow["jobs"]["sign"]["steps"]


def step(name):
    [found] = [s for s in sign_steps() if s["name"].startswith(name)]
    return found


def stub(bin_dir, name, body):
    path = bin_dir / name
    path.write_text("#!/bin/bash\n" + textwrap.dedent(body))
    path.chmod(0o755)


def run(script, cwd, env):
    """A step's script, as GitHub runs a `run:` with no shell named."""
    path = cwd / "step.sh"
    path.write_text(script)
    full = {"PATH": f"{cwd / 'bin'}:{os.environ['PATH']}", "HOME": str(cwd)}
    full.update(env)
    return subprocess.run(["bash", "-e", str(path)], cwd=cwd, env=full, capture_output=True, text=True)


def platform_takes(payload):
    """The intake's rule (meridian-platform builds._intake): a digest of its
    form, or an empty one only beside a blocked finding."""
    digest = payload["image_digest"]
    findings = payload["findings"]
    assert isinstance(findings, list), findings
    if digest:
        return len(digest) == 71 and digest.startswith("sha256:")
    return any(f.get("severity") == BLOCKED for f in findings)


class TheHandBack(unittest.TestCase):
    def hand_back(self, *, digest, pushed, built, job, findings=FINDINGS, push_log=None):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = pathlib.Path(tmp)
            (cwd / "bin").mkdir()
            stub(cwd / "bin", "curl", 'cat > "$PWD/payload.json"\n')
            if findings is not None:
                (cwd / "findings.json").write_text(json.dumps(findings))
            if push_log is not None:
                (cwd / "push.log").write_text(push_log)
            done = run(
                step("Hand the results back")["run"],
                cwd,
                {
                    "INTAKE_URL": "https://platform.test/builds/{build_id}/results",
                    "BUILD_ID": "BLD-TEST",
                    "TOKEN": "token",
                    "INTAKE_NONCE": "nonce",
                    "DIGEST": digest,
                    "PUSHED": pushed,
                    "BUILT": built,
                    "JOB_STATUS": job,
                },
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            return json.loads((cwd / "payload.json").read_text())

    def test_the_step_reads_the_push_the_build_and_the_job_s_status(self):
        env = step("Hand the results back")["env"]
        self.assertEqual(env["DIGEST"], "${{ steps.push.outputs.digest }}")
        self.assertEqual(env["PUSHED"], "${{ steps.push.outcome }}")
        self.assertEqual(env["BUILT"], "${{ needs.build.result }}")
        self.assertEqual(env["JOB_STATUS"], "${{ job.status }}")

    def test_a_failed_push_is_handed_back_as_failed_saying_why(self):
        sent = self.hand_back(
            digest="",
            pushed="failure",
            built="success",
            job="failure",
            push_log="Pushing\nunknown blob\n",
        )
        self.assertEqual(sent["image_digest"], "")
        self.assertTrue(platform_takes(sent), sent)
        [push] = [f for f in sent["findings"] if f["check"] == "push"]
        self.assertEqual(push["severity"], BLOCKED)
        short, _, full = push["detail"].partition("\n")
        self.assertLessEqual(len(short), 100)
        self.assertIn("publish the tag again", short)
        self.assertEqual(full, "unknown blob")

    def test_a_push_that_failed_before_it_logged_is_still_handed_back_as_failed(self):
        sent = self.hand_back(digest="", pushed="failure", built="success", job="failure")
        self.assertTrue(platform_takes(sent), sent)
        self.assertIn("push", [f["check"] for f in sent["findings"] if f["severity"] == BLOCKED])

    def test_any_failed_step_before_the_hand_back_is_handed_back_as_failed(self):
        for pushed, built, job, digest in (
            ("success", "success", "failure", DIGEST),  # the attestations, say
            ("skipped", "success", "failure", ""),  # the KMS login, say
            ("success", "failure", "success", DIGEST),  # a build job step
            ("success", "success", "success", ""),  # no image to push
        ):
            sent = self.hand_back(digest=digest, pushed=pushed, built=built, job=job)
            self.assertEqual(sent["image_digest"], digest)
            self.assertTrue(platform_takes(sent), sent)
            blocked = [f for f in sent["findings"] if f["severity"] == BLOCKED]
            self.assertEqual([f["check"] for f in blocked], ["builder"], (pushed, built, job))
            self.assertLessEqual(len(blocked[0]["detail"].partition("\n")[0]), 100)

    def test_findings_the_step_above_did_not_write_are_handed_back_as_failed(self):
        for findings in (None, {"not": "a list"}):
            sent = self.hand_back(
                digest=DIGEST, pushed="success", built="success", job="failure", findings=findings
            )
            self.assertTrue(platform_takes(sent), sent)
            self.assertEqual([f["check"] for f in sent["findings"]], ["builder"])

    def test_a_blocked_finding_already_saying_why_is_not_repeated(self):
        over = [{"check": "size", "severity": BLOCKED, "detail": "1.20 GiB, over the 1 GiB cap"}]
        sent = self.hand_back(digest="", pushed="success", built="success", job="success", findings=over)
        self.assertEqual(sent["findings"], over)

    def test_a_clean_build_is_handed_back_as_it_was_found(self):
        sent = self.hand_back(digest=DIGEST, pushed="success", built="success", job="success")
        self.assertEqual(
            sent,
            {
                "build_id": "BLD-TEST",
                "intake_nonce": "nonce",
                "image_digest": DIGEST,
                "findings": FINDINGS,
            },
        )


class ThePush(unittest.TestCase):
    def push(self, *, pushes, repo_digest):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = pathlib.Path(tmp)
            (cwd / "bin").mkdir()
            (cwd / "image.tar").write_text("layers")
            stub(
                cwd / "bin",
                "docker",
                f"""
                case "$1" in
                  push) echo "Pushing $2"; {'exit 0' if pushes else 'echo "unknown blob" >&2; exit 1'} ;;
                  inspect) echo "{repo_digest}" ;;
                  *) exit 0 ;;
                esac
                """,
            )
            (cwd / "out").write_text("")
            done = run(
                step("Push by digest")["run"],
                cwd,
                {
                    "BUILT_SIZE": "100",
                    "SIZE_CAP_BYTES": "1073741824",
                    "REGISTRY": "community",
                    "GITHUB_TOKEN": "token",
                    "GITHUB_ACTOR": "builder",
                    "IMAGE": "ghcr.io/open-meridian/plugins/open-meridian/alpaca",
                    "TAG": "v0.17.1",
                    "GITHUB_OUTPUT": str(cwd / "out"),
                },
            )
            outputs = dict(
                line.split("=", 1) for line in (cwd / "out").read_text().splitlines() if "=" in line
            )
            log = (cwd / "push.log").read_text() if (cwd / "push.log").exists() else ""
            return done.returncode, outputs.get("digest"), log

    def test_a_refused_push_fails_the_step_with_no_digest_and_keeps_the_registry_s_answer(self):
        status, digest, log = self.push(pushes=False, repo_digest="")
        self.assertNotEqual(status, 0)
        self.assertFalse(digest)
        self.assertEqual(log.strip().splitlines()[-1], "unknown blob")

    def test_a_push_with_no_digest_fails_the_step_and_hands_on_none(self):
        status, digest, _ = self.push(pushes=True, repo_digest="")
        self.assertNotEqual(status, 0)
        self.assertFalse(digest)

    def test_a_push_hands_on_its_digest(self):
        status, digest, _ = self.push(pushes=True, repo_digest=f"ghcr.io/x@{DIGEST}")
        self.assertEqual(status, 0)
        self.assertEqual(digest, DIGEST)


class NoStepReadsAnEmptyDigest(unittest.TestCase):
    def test_every_step_after_the_push_that_reads_its_digest_runs_only_with_one(self):
        """The hand-back alone may send an empty digest, and only beside a
        blocked finding (TheHandBack)."""
        steps = sign_steps()
        after = steps[[s.get("id") for s in steps].index("push") + 1 :]
        readers = [s for s in after if "steps.push.outputs.digest" in json.dumps(s.get("env", {}))]
        self.assertTrue(readers)
        for s in readers:
            if s["name"].startswith("Hand the results back"):
                continue
            self.assertEqual(s.get("if"), "steps.push.outputs.digest != ''", s["name"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
