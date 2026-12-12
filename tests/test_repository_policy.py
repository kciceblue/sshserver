from __future__ import annotations

import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
COORDINATOR_WORKFLOW_URL = (
    "https://github.com/kciceblue/just-another-terminal/blob/main/"
    "PLAN.md#how-agents-should-use-this-file"
)
PUBLIC_ISSUE_URL = "https://github.com/kciceblue/sshserver/issues/new"
PUBLIC_DECISION_IDS = {
    "D2",
    "D3",
    "D4",
    "D6",
    "D7",
    "D10",
    "D12",
    "D14",
    "D16",
    "D18",
    "G2",
}
DECISION_FIELDS = ("Status", "Rationale", "Evidence", "Closing task")
GUARDRAILS = """## Guardrails — non-negotiable, apply to every task

1. Product/runtime dependencies and implementation inputs must be MIT/BSD/Apache/ISC licensed; update NOTICE. Never fetch, read, or paste GPL sources (mosh, Blink, libssh, wolfSSH). Unmodified stock mosh, Dropbear, and tmux binaries/packages may be executed only as non-shipped black-box interoperability targets in tests, including future test harnesses; their source is never an input and they are never linked into or redistributed with the products.
2. SSP work may only use: the USENIX 2012 mosh paper, RFC 7253, and our own black-box captures. Log derivations with dates in the derivation log.
3. Crypto, Keychain, and Network Extension changes require Tom's review before merge.
4. Close any decision or gate you resolve in the coordinator `DECISIONS.md` within the same work item.
5. Ordinary SSH targets are agentless: never install or require a proprietary daemon on them. The only product server is the optional sync server on a user-selected host; SSP is offered only when a stock mosh-server is already present by the user's choice."""


class RepositoryPolicyTests(unittest.TestCase):
    def test_agent_files_end_with_exact_guardrails(self) -> None:
        for filename in ("AGENTS.md", "CLAUDE.md"):
            with self.subTest(filename=filename):
                text = (ROOT / filename).read_text(encoding="utf-8")
                start = text.index("## Guardrails")
                self.assertEqual(text[start:].strip(), GUARDRAILS)

    def test_agent_files_have_identical_policy(self) -> None:
        self.assertEqual(
            (ROOT / "AGENTS.md").read_text(encoding="utf-8"),
            (ROOT / "CLAUDE.md").read_text(encoding="utf-8"),
        )

    def test_dco_workflow_uses_trusted_base_and_full_history(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "dco.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("on:\n  workflow_dispatch:", workflow)
        self.assertIn("pull_request_number:", workflow)
        self.assertNotIn("pull_request_target", workflow)
        self.assertIn("fetch-depth: 0", workflow)
        self.assertIn("ref: ${{ steps.pull_request.outputs.base_sha }}", workflow)
        self.assertIn("python3 scripts/check_dco.py", workflow)
        self.assertIn('context="Signed-off commits"', workflow)
        self.assertIn(
            "validated_head_sha: ${{ steps.pull_request.outputs.head_sha }}",
            workflow,
        )
        self.assertIn(
            "VALIDATED_HEAD_SHA: ${{ needs.commits.outputs.validated_head_sha }}",
            workflow,
        )
        self.assertIn(
            'test "$current_head_sha" = "$VALIDATED_HEAD_SHA"', workflow
        )

    def test_only_local_review_is_automatic(self) -> None:
        workflows = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
        self.assertTrue(workflows)
        for workflow in workflows:
            with self.subTest(workflow=workflow.name):
                text = workflow.read_text(encoding="utf-8")
                if workflow.name == "codex-review.yml":
                    self.assertIn("on:\n  pull_request:", text)
                    self.assertIn("\n  workflow_dispatch:", text)
                    self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", text)
                    self.assertIn("runs-on: [self-hosted, linux, X64, kcice-bastion-review]", text)
                    self.assertIn("github.repository_owner == 'kciceblue'", text)
                    self.assertIn("github.event.pull_request.state == 'open'", text)
                    self.assertIn("persist-credentials: false", text)
                    for trigger in ("push", "schedule", "merge_group", "pull_request_target"):
                        self.assertNotIn(f"\n  {trigger}:", text)
                    continue
                self.assertIn("on:\n  workflow_dispatch:", text)
                for trigger in ("pull_request", "push", "schedule", "merge_group"):
                    self.assertNotIn(f"\n  {trigger}:", text)

    def test_release_publication_is_exact_manual_and_pages_only(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("release_version:", workflow)
        self.assertIn("source_revision:", workflow)
        self.assertIn('test "$(git rev-parse HEAD)" = "$SOURCE_REVISION"', workflow)
        self.assertIn(
            'test "$(git rev-parse refs/remotes/origin/main)" = "$SOURCE_REVISION"',
            workflow,
        )
        self.assertIn("run: make check", workflow)
        self.assertIn('PYTHONDONTWRITEBYTECODE: "1"', workflow)
        self.assertIn("make runtime-release-bundle-check", workflow)
        self.assertIn("DOWNLOAD_BASE: https://kciceblue.github.io/sshserver", workflow)
        self.assertIn("actions/upload-pages-artifact@v4", workflow)
        self.assertIn("actions/deploy-pages@v4", workflow)
        self.assertIn("pages: write", workflow)
        self.assertIn("id-token: write", workflow)
        self.assertIn("--proto '=https'", workflow)
        self.assertIn("--verify-tag", workflow)
        self.assertIn('release_is_prerelease=false', workflow)
        self.assertIn('if [[ "$RELEASE_VERSION" == *-* ]]; then', workflow)
        self.assertIn('release_is_prerelease=true', workflow)
        self.assertIn('release_flags+=(--prerelease)', workflow)
        self.assertIn('"${release_flags[@]}"', workflow)
        self.assertIn(
            "--json assets,body,isDraft,isPrerelease,name,tagName",
            workflow,
        )
        self.assertIn('.tagName == $expected_tag', workflow)
        self.assertIn('.name == $expected_name', workflow)
        self.assertIn('.body == $expected_body', workflow)
        self.assertIn('.isDraft == false', workflow)
        self.assertIn('.isPrerelease == $expected_prerelease', workflow)
        self.assertIn('.assets == []', workflow)
        self.assertNotIn("sudo", workflow)
        self.assertNotIn("curl |", workflow)

    def test_release_dependents_require_success_even_when_not_cancelled(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        for job in ("deploy", "finalize"):
            # Select the job's first condition directly; steps may have their own guards.
            condition = workflow.split(f"\n  {job}:\n", 1)[1].split("    if:", 1)[1].splitlines()[0]
            self.assertIn("success() && !cancelled()", condition, job)

    def test_runtime_build_preserves_absolute_and_whitespace_directories(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn(
            "output_dir=\"$$( $(PYTHON) -c 'import os, sys; "
            "print(os.path.abspath(sys.argv[1]))' \"$(DIST_DIR)\")\"",
            makefile,
        )
        self.assertIn(
            '-o "$$output_dir/sshserver-$(RUNTIME_GOOS)-$(RUNTIME_GOARCH)"',
            makefile,
        )
        self.assertNotIn("$(abspath $(DIST_DIR))", makefile)

        self.assertIn(
            "artifact_dir=\"$$( $(PYTHON) -c 'import os, sys; "
            "print(os.path.abspath(sys.argv[1]))' "
            "\"$(RELEASE_ARTIFACT_DIR)\")\"",
            makefile,
        )
        self.assertIn(
            "bundle_dir=\"$$( $(PYTHON) -c 'import os, sys; "
            "print(os.path.abspath(sys.argv[1]))' "
            "\"$(RELEASE_BUNDLE_DIR)\")\"",
            makefile,
        )
        self.assertNotIn("$(abspath $(RELEASE_ARTIFACT_DIR))", makefile)
        self.assertNotIn("$(abspath $(RELEASE_BUNDLE_DIR))", makefile)

    def test_pages_actions_are_inventoried_and_attributed(self) -> None:
        inventory = json.loads(
            (ROOT / "DEPENDENCIES.json").read_text(encoding="utf-8")
        )
        dependencies = {
            item["selector"]: item for item in inventory["dependencies"]
        }
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        for selector in (
            "actions/upload-pages-artifact@v4",
            "actions/deploy-pages@v4",
        ):
            with self.subTest(selector=selector):
                self.assertEqual(dependencies[selector]["license"], "MIT")
                self.assertEqual(dependencies[selector]["usage"], "ci-action")
                self.assertIn(selector, notice)

    def test_manual_ci_reports_existing_branch_protection_context(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("uses: actions/setup-go@v6", workflow)
        self.assertIn("go-version-file: go.mod", workflow)
        self.assertIn("fetch-depth: 0", workflow)
        self.assertIn("runs-on: [self-hosted, macOS, ARM64, kcice-ci, kcice-build]", workflow)
        self.assertIn("openssl-3.6.3.tar.gz", workflow)
        self.assertIn("243a86649cf6f23eeb6a2ff2456e09e5d77dd9018a54d3d96b0c6bdd6ba6c7f1", workflow)
        self.assertIn("JAT_OPENSSL_BIN=$OPENSSL_PREFIX/bin/openssl", workflow)
        self.assertIn("run: make kat", workflow)
        self.assertIn("needs: [policy, crypto_kat, runtime_matrix]", workflow)
        for runner in (
            "[self-hosted, linux, X64, kcice-ci]",
            "ubuntu-24.04-arm",
            "macos-15-intel",
            "[self-hosted, macOS, ARM64, kcice-ci, kcice-build]",
        ):
            self.assertIn(f"runner: {runner}", workflow)
        self.assertIn("go-version-file: runtime/go.mod", workflow)
        self.assertIn(
            "RUNTIME_VERSION: v0.0.0-ci.${{ needs.policy.outputs.validated_head_sha }}",
            workflow,
        )
        self.assertIn(
            "SOURCE_REVISION: ${{ needs.policy.outputs.validated_head_sha }}",
            workflow,
        )
        self.assertIn('SOURCE_REVISION="$SOURCE_REVISION"', workflow)
        self.assertIn("--execute-native", workflow)
        self.assertIn("TestRuntimeForegroundSSHTunnel", workflow)
        self.assertIn("TestRuntimeUserServiceSSHTunnel", workflow)
        self.assertIn("RUNTIME_RESULT: ${{ needs.runtime_matrix.result }}", workflow)
        self.assertIn("pull_request_number:", workflow)
        self.assertIn('context="Repository policy"', workflow)
        self.assertIn("statuses: write", workflow)
        self.assertIn(
            "VALIDATED_HEAD_SHA: ${{ needs.policy.outputs.validated_head_sha }}",
            workflow,
        )
        self.assertIn(
            "validated_head_sha: ${{ steps.checked_out.outputs.head_sha }}",
            workflow,
        )
        self.assertIn('test "$checked_out_sha" = "$EXPECTED_HEAD_SHA"', workflow)

    def test_complete_check_binds_trimmed_runtime_vendor(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn(
            "check: license-check runtime-vendor-check crypto-evidence-check",
            makefile,
        )
        self.assertIn(
            "runtime-vendor-check:\n\t$(PYTHON) scripts/check_runtime_vendor.py",
            makefile,
        )

    def test_repository_uses_full_apache_2_license(self) -> None:
        license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("Apache License\n                           Version 2.0", license_text)
        self.assertIn("TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION", license_text)
        self.assertIn("END OF TERMS AND CONDITIONS", license_text)

    def test_public_decision_projection_has_only_server_records(self) -> None:
        text = (ROOT / "DECISIONS.md").read_text(encoding="utf-8")
        records: dict[str, str] = {}
        matches = list(re.finditer(r"(?m)^## ((?:D|G)\d+) — .+$", text))
        for index, match in enumerate(matches):
            end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
            records[match.group(1)] = text[match.end() : end]

        self.assertEqual(len(matches), len(PUBLIC_DECISION_IDS))
        self.assertEqual(set(records), PUBLIC_DECISION_IDS)
        for record_id, body in records.items():
            with self.subTest(record_id=record_id):
                for field in DECISION_FIELDS:
                    self.assertRegex(body, rf"(?m)^- \*\*{re.escape(field)}:\*\* \S.+$")
                    self.assertEqual(body.count(f"- **{field}:**"), 1)

    def test_public_decision_projection_excludes_private_product_details(self) -> None:
        text = (ROOT / "DECISIONS.md").read_text(encoding="utf-8")
        for private_detail in (
            "YLJU8C8DN6",
            "Hengyu Xu",
            "Small Business Program",
            "bundle identifier",
            "seven-day preview",
            "$1",
        ):
            with self.subTest(private_detail=private_detail):
                self.assertNotIn(private_detail, text)

    def test_d16_keeps_black_box_peers_outside_products(self) -> None:
        text = (ROOT / "DECISIONS.md").read_text(encoding="utf-8")
        d16 = text.split("## D16 —", 1)[1].split("\n## ", 1)[0]
        self.assertIn("mosh, Dropbear, and tmux", d16)
        self.assertIn("non-shipped black-box interoperability targets", d16)
        self.assertIn("future test harnesses", d16)
        self.assertIn("never an implementation input", d16)
        self.assertIn("never linked into or redistributed", d16)
        self.assertIn("remain restricted to\nthe D6 allowlist", d16)

    def test_public_decision_update_workflow_supports_external_contributors(self) -> None:
        decisions = (ROOT / "DECISIONS.md").read_text(encoding="utf-8")
        pull_request_template = (
            ROOT / ".github" / "pull_request_template.md"
        ).read_text(encoding="utf-8")

        for document in (decisions, pull_request_template):
            with self.subTest(document=document[:40]):
                self.assertIn(COORDINATOR_WORKFLOW_URL, document)
                self.assertIn(PUBLIC_ISSUE_URL, document)
        self.assertIn("Coordinator task ID:", pull_request_template)
        self.assertIn("Public issue:", pull_request_template)


if __name__ == "__main__":
    unittest.main()
