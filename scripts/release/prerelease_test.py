#!/usr/bin/env python3
"""Unit tests for Canary and Nightly prerelease tracks, retention, and consumer pinning:
python3 -m unittest discover -v -s scripts/release -p '*_test.py'
"""

import argparse
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

RELEASE_DIR = Path(__file__).resolve().parent
REPO_ROOT = RELEASE_DIR.parents[1]
sys.path.insert(0, str(RELEASE_DIR))

import build  # noqa: E402
import build_mobile  # noqa: E402
import desktop_test  # noqa: E402
import mobile  # noqa: E402
import mobile_consumer  # noqa: E402
import mobile_test  # noqa: E402
import publish  # noqa: E402
import smoke  # noqa: E402

COMMIT = "0123456789abcdef0123456789abcdef01234567"
OTHER_COMMIT = "fedcba9876543210fedcba9876543210fedcba98"
CANARY_VERSION = "0.2.7-canary.20270101.42"
CANARY_TAG = "canary-" + CANARY_VERSION
NIGHTLY_VERSION = "0.2.7-nightly.20270101.7"
NIGHTLY_TAG = "nightly-" + NIGHTLY_VERSION


def make_result(returncode=0, stdout=b"", stderr=b""):
    return subprocess.CompletedProcess(args=["gh"], returncode=returncode, stdout=stdout, stderr=stderr)


def init_git_repo(root, tags=("v0.2.5", "v0.2.6"), changelog="# Changelog\n\n## 0.2.6\n\n- note\n", abi=3):
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=root, check=True)
    subprocess.run(["git", "config", "commit.gpgsign", "false"], cwd=root, check=True)
    subprocess.run(["git", "config", "tag.gpgsign", "false"], cwd=root, check=True)
    (root / "bindings" / "c").mkdir(parents=True)
    (root / "bindings" / "c" / mobile.HEADER).write_bytes(mobile_test.header(abi))
    if changelog is not None:
        (root / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    subprocess.run(["git", "commit", "-q", "--no-gpg-sign", "-m", "init"], cwd=root, check=True)
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    for tag in tags:
        subprocess.run(["git", "tag", "--no-sign", tag], cwd=root, check=True)
    return head


def build_desktop_candidate(target, version, tag, commit):
    goos, goarch = build.TARGETS[target]
    if target in build.MACOS_MINIMUM:
        minimum = build.MACOS_MINIMUM[target]
        data = desktop_test.executable(goarch, minimum)
    elif target in build.WINDOWS_MINIMUM:
        minimum = build.WINDOWS_MINIMUM[target]
        data = desktop_test.pe(goarch=goarch, minimum=minimum)
    else:
        minimum = None
        data = b"\x7fELF" + bytes(60)
    archive, base_manifest = desktop_test.candidate(target, data, minimum)
    archive_name = "noli-mesh-" + target + ".tar.gz"
    manifest = {
        "schema_version": 1,
        "version": version,
        "tag": tag,
        "source_commit": commit,
        "target": target,
        "contracts": publish.DESKTOP_CONTRACTS,
        "build": {"goos": goos, "goarch": goarch, "go_version": "go1.27.4", "cgo_enabled": "0" if goos == "windows" else "1"},
        "archive": build.inventory(archive_name, archive),
        "executable": base_manifest["executable"],
        "sbom": {"filename": "sbom.spdx.json", "sha256": base_manifest["sbom"]["sha256"]},
        "notices": base_manifest["notices"],
    }
    if minimum is not None:
        manifest["minimum"] = minimum
    return archive_name, archive, "manifest-" + target + ".json", publish.json_bytes(manifest)


def populate_dist(root, desktop_targets, version, tag, commit, abi=mobile_test.ABI):
    (root / "bindings" / "c").mkdir(parents=True, exist_ok=True)
    (root / "bindings" / "c" / mobile.HEADER).write_bytes(mobile_test.header(abi))
    for target in desktop_targets:
        archive_name, archive, manifest_name, raw_manifest = build_desktop_candidate(target, version, tag, commit)
        directory = root / "dist" / target
        directory.mkdir(parents=True, exist_ok=True)
        (directory / archive_name).write_bytes(archive)
        (directory / manifest_name).write_bytes(raw_manifest)
    for platform_name, spec in mobile.PLATFORMS.items():
        manifest, archive = mobile_test.fixture(platform_name, abi=abi, tag=None)
        manifest["version"] = version
        manifest["tag"] = tag
        manifest["source_commit"] = commit
        directory = root / "dist" / platform_name
        directory.mkdir(parents=True, exist_ok=True)
        (directory / spec["manifest"]).write_bytes(mobile.json_bytes(manifest))
        (directory / spec["archive"]).write_bytes(archive)


class NamespaceAndTagTest(unittest.TestCase):
    def test_valid_stable_canary_nightly_and_dry_run_bijection(self):
        self.assertEqual(mobile.tag_for_version("0.2.6"), "v0.2.6")
        self.assertEqual(mobile.tag_for_version("0.2.0-rc.10"), "v0.2.0-rc.10")
        self.assertEqual(mobile.tag_for_version("0.2.7+build-canary"), "v0.2.7+build-canary")
        self.assertEqual(mobile.tag_for_version("0.2.7-canary2.1"), "v0.2.7-canary2.1")
        self.assertEqual(mobile.tag_for_version("0.2.7-canary-foo"), "v0.2.7-canary-foo")
        self.assertEqual(mobile.tag_for_version(CANARY_VERSION), CANARY_TAG)
        self.assertEqual(mobile.tag_for_version(NIGHTLY_VERSION), NIGHTLY_TAG)
        self.assertIsNone(mobile.tag_for_version(mobile.DRY_RUN_VERSION))
        self.assertEqual(mobile.prerelease_track(CANARY_VERSION), "canary")
        self.assertEqual(mobile.prerelease_track(NIGHTLY_VERSION), "nightly")
        self.assertIsNone(mobile.prerelease_track("0.2.6"))
        self.assertIsNone(mobile.prerelease_track("0.2.7-canary.20270230.1"))
        self.assertIsNone(mobile.prerelease_track("0.2.7+build-canary"))

        self.assertEqual(mobile.parse_release_tag("v0.2.6"), ("0.2.6", None))
        self.assertEqual(mobile.parse_release_tag("v0.2.0-rc.10"), ("0.2.0-rc.10", None))
        self.assertEqual(mobile.parse_release_tag("v0.2.7+build-canary"), ("0.2.7+build-canary", None))
        self.assertEqual(mobile.parse_release_tag("v0.2.7-canary2.1"), ("0.2.7-canary2.1", None))
        self.assertEqual(mobile.parse_release_tag(CANARY_TAG, track="canary"), (CANARY_VERSION, "canary"))
        self.assertEqual(mobile.parse_release_tag(NIGHTLY_TAG, track="nightly"), (NIGHTLY_VERSION, "nightly"))

    def test_reserved_track_namespace_never_falls_back_to_stable(self):
        malformed_versions = (
            "0.2.7-canary",
            "0.2.7-canary.1",
            "0.2.7-canary.20270230.1",
            "0.2.7-canary.00270101.1",
            "0.2.7-canary.20270101.0",
            "0.2.7-canary.20270101.01",
            "0.2.7-canary.20270101.42+meta",
            "0.2.7-nightly",
            "0.2.7-nightly.20271301.1",
            "0.2.7-nightly.20270101.0",
            "0.2.7-nightly+meta",
        )
        for version in malformed_versions:
            with self.subTest(version=version):
                with self.assertRaises(mobile.MobileError):
                    mobile.tag_for_version(version)
                self.assertIsNone(build.TAG.fullmatch("v" + version))
                with self.assertRaises(mobile.MobileError):
                    mobile.parse_release_tag("v" + version, track=None)

        for valid_track_version in (CANARY_VERSION, NIGHTLY_VERSION):
            with self.subTest(spoof="v" + valid_track_version):
                self.assertIsNone(build.TAG.fullmatch("v" + valid_track_version))
                self.assertIsNone(publish.TAG_PATTERN.fullmatch("v" + valid_track_version))
                with self.assertRaises(mobile.MobileError):
                    mobile.parse_release_tag("v" + valid_track_version, track=None)

    def test_cross_track_and_stable_mismatches_are_rejected(self):
        for tag, track in (
            (CANARY_TAG, "nightly"),
            (NIGHTLY_TAG, "canary"),
            ("nightly-" + CANARY_VERSION, "nightly"),
            ("canary-" + NIGHTLY_VERSION, "canary"),
            ("v0.2.6", "canary"),
            ("v0.2.6", "nightly"),
            (CANARY_TAG, None),
            (NIGHTLY_TAG, None),
        ):
            with self.subTest(tag=tag, track=track):
                with self.assertRaises(mobile.MobileError):
                    mobile.parse_release_tag(tag, track=track)

    def test_mobile_abi_cli_reports_source_header_abi(self):
        expected = str(publish.source_abi(REPO_ROOT))
        printed = subprocess.check_output([sys.executable, str(RELEASE_DIR / "mobile.py"), "abi"], text=True).strip()
        self.assertEqual(printed, expected)


class BaseVersionAndStampTest(unittest.TestCase):
    def test_base_version_derivation_and_override_rules(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            init_git_repo(root, tags=("v0.2.5", "v0.2.6", "v0.2.7-rc.1", CANARY_TAG),
                          changelog="# Changelog\n\n## 0.2.6\n\n## 0.2.0-rc.10\n")
            self.assertEqual(build.derive_base_version(root=root), "0.2.7")
            self.assertEqual(build.derive_base_version(root=root, override="0.3.0"), "0.3.0")

            # Changelog ahead of latest stable tag wins.
            (root / "CHANGELOG.md").write_text("# Changelog\n\n## 0.3.0\n\n## 0.2.6\n", encoding="utf-8")
            self.assertEqual(build.derive_base_version(root=root), "0.3.0")

            # Missing CHANGELOG.md or changelog without strict X.Y.Z headings works cleanly.
            (root / "CHANGELOG.md").write_text("# Changelog\n\n## 0.2.0-rc.10\n", encoding="utf-8")
            self.assertEqual(build.derive_base_version(root=root), "0.2.7")
            (root / "CHANGELOG.md").unlink()
            self.assertEqual(build.derive_base_version(root=root), "0.2.7")

            # Invalid or non-increasing overrides fail fast.
            for bad in ("0.2.6", "0.2.5", " 0.3.0", "", "v0.3.0", "0.3.0-rc.1"):
                with self.subTest(override=bad):
                    with self.assertRaises(build.ReleaseError):
                        build.derive_base_version(root=root, override=bad)

    def test_zero_stable_tags_fails_fast(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            init_git_repo(root, tags=("v0.2.0-rc.1", CANARY_TAG))
            with self.assertRaisesRegex(build.ReleaseError, "No stable vX.Y.Z"):
                build.derive_base_version(root=root)

    def test_targets_and_stamp_matrices(self):
        self.assertEqual(build.desktop_targets_for(None), tuple(build.TARGETS))
        self.assertEqual(build.desktop_targets_for("nightly"), tuple(build.TARGETS))
        self.assertEqual(build.desktop_targets_for("canary"), ("darwin-arm64", "linux-amd64", "windows-amd64"))
        with self.assertRaises(build.ReleaseError):
            build.desktop_targets_for("beta")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            head = init_git_repo(root, tags=("v0.2.6",), abi=3)

            canary_env = {
                "GITHUB_EVENT_NAME": "push",
                "GITHUB_REF_TYPE": "branch",
                "GITHUB_REF": "refs/heads/canary",
                "GITHUB_SHA": head,
                "GITHUB_RUN_NUMBER": "42",
            }
            with mock.patch.dict(os.environ, canary_env, clear=True):
                stamped = build.stamp_prerelease("canary", root=root, today="20270101")
            self.assertEqual(stamped["version"], "0.2.7-canary.20270101.42")
            self.assertEqual(stamped["tag"], "canary-0.2.7-canary.20270101.42")
            self.assertEqual(stamped["mobile_c_abi"], 3)
            self.assertEqual([item["target"] for item in stamped["build_matrix"]],
                             ["darwin-arm64", "linux-amd64", "windows-amd64", "ios", "android"])
            self.assertEqual([item["target"] for item in stamped["desktop_smoke_matrix"]],
                             ["darwin-arm64", "linux-amd64", "windows-amd64"])

            nightly_env = dict(canary_env, GITHUB_REF="refs/heads/nightly", GITHUB_RUN_NUMBER="7")
            with mock.patch.dict(os.environ, nightly_env, clear=True):
                stamped_nightly = build.stamp_prerelease("nightly", root=root, today="20270101")
            self.assertEqual(stamped_nightly["tag"], "nightly-0.2.7-nightly.20270101.7")
            self.assertEqual([item["target"] for item in stamped_nightly["build_matrix"]],
                             list(build.TARGETS) + ["ios", "android"])
            self.assertEqual([item["target"] for item in stamped_nightly["desktop_smoke_matrix"]],
                             list(build.TARGETS))

            # workflow_dispatch works from any branch (e.g. staging), not from a tag.
            dispatch_env = {
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REF_TYPE": "branch",
                "GITHUB_REF": "refs/heads/staging",
                "GITHUB_SHA": head,
                "GITHUB_RUN_NUMBER": "9",
            }
            with mock.patch.dict(os.environ, dispatch_env, clear=True):
                stamped_dispatch = build.stamp_prerelease("canary", base_override="0.3.0", root=root, today="20270101")
            self.assertEqual(stamped_dispatch["tag"], "canary-0.3.0-canary.20270101.9")

            # Guard rejections for stamp and prerelease_identity.
            bad_envs = [
                dict(canary_env, GITHUB_REF="refs/heads/staging"),
                dict(canary_env, GITHUB_REF_TYPE="tag", GITHUB_REF="refs/tags/v0.2.6"),
                dict(canary_env, GITHUB_EVENT_NAME="pull_request"),
                dict(canary_env, GITHUB_SHA=OTHER_COMMIT),
            ]
            for env in bad_envs:
                with self.subTest(env=env):
                    with mock.patch.dict(os.environ, env, clear=True):
                        with self.assertRaises(build.ReleaseError):
                            build.stamp_prerelease("canary", root=root, today="20270101")
                        with self.assertRaises(build.ReleaseError):
                            build.prerelease_identity("canary", CANARY_TAG, root=root)

    def test_build_and_mobile_cli_guards(self):
        self.assertEqual(build.parse_cli(["darwin-arm64", "--track", "canary", "--tag", CANARY_TAG]),
                         ("build", "darwin-arm64", "canary", CANARY_TAG))
        self.assertEqual(build.parse_cli(["stamp", "nightly", "--base", "0.3.0"]), ("stamp", "nightly", "0.3.0"))
        with self.assertRaises(build.ReleaseError):
            build.parse_cli(["darwin-arm64", "--track", "canary"])
        self.assertEqual(build_mobile.parse_cli(["ios", "--track", "canary", "--tag", CANARY_TAG]),
                         ("ios", "--prerelease", "canary", CANARY_TAG))
        with self.assertRaises(build.ReleaseError):
            build_mobile.parse_cli(["ios", "--track", "canary"])

        # Non-canary desktop target is rejected for --track canary.
        with mock.patch.object(sys, "argv", ["build.py", "darwin-amd64", "--track", "canary", "--tag", CANARY_TAG]):
            with self.assertRaisesRegex(build.ReleaseError, "not enabled for track canary"):
                build.main()


class PublishAndPruneTest(unittest.TestCase):
    def test_prerelease_view_fields_are_valid_gh_release_view_fields(self):
        fields = set(publish.PRERELEASE_VIEW_FIELDS.split(","))
        self.assertEqual(fields, {"isDraft", "isPrerelease", "targetCommitish", "assets"})
        self.assertNotIn("isLatest", fields)

    def test_load_candidates_canary_nightly_and_extra_dir_rejection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            populate_dist(root, build.CANARY_TARGETS, CANARY_VERSION, CANARY_TAG, COMMIT)
            files = publish.load_candidates(root, CANARY_TAG, COMMIT, version=CANARY_VERSION,
                                            desktop=True, desktop_targets=build.CANARY_TARGETS)
            self.assertEqual(len(files), 11)
            self.assertEqual(files[-1][0], "manifest.json")
            combined = publish.parse_json(files[-1][1], "manifest")
            self.assertEqual(combined["version"], CANARY_VERSION)
            self.assertEqual(combined["tag"], CANARY_TAG)
            self.assertEqual({a["target"] for a in combined["artifacts"]},
                             {"darwin-arm64", "linux-amd64", "windows-amd64", "ios", "android"})

            # Extra unexpected desktop target dir in Canary dist/ is rejected.
            (root / "dist" / "darwin-amd64").mkdir()
            with self.assertRaisesRegex(publish.PublishError, "Unexpected candidate entries"):
                publish.load_candidates(root, CANARY_TAG, COMMIT, version=CANARY_VERSION,
                                        desktop=True, desktop_targets=build.CANARY_TARGETS)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            populate_dist(root, tuple(build.TARGETS), NIGHTLY_VERSION, NIGHTLY_TAG, COMMIT)
            files = publish.load_candidates(root, NIGHTLY_TAG, COMMIT, version=NIGHTLY_VERSION,
                                            desktop=True, desktop_targets=tuple(build.TARGETS))
            self.assertEqual(len(files), 17)
            # Dry run (desktop=False) rejects stray desktop directories in dist/.
            with self.assertRaisesRegex(publish.PublishError, "Unexpected candidate entries"):
                publish.load_candidates(root, None, COMMIT, version=mobile.DRY_RUN_VERSION, desktop=False)

    def test_canary_release_notes_list_only_canary_targets(self):
        notes = publish.release_description(build.CANARY_TARGETS, track="canary",
                                            tag=CANARY_TAG, commit=COMMIT, ref_name="canary",
                                            run_url="https://github.com/Noli-HQ/noli-mesh-core/actions/runs/99")
        for present in ("darwin-arm64", "linux-amd64", "windows-amd64", "Uncertified prerelease", CANARY_TAG):
            self.assertIn(present, notes)
        for absent in ("darwin-amd64", "linux-arm64", "windows-arm64"):
            self.assertNotIn(absent, notes)

    def test_remote_tag_commit_handles_lightweight_annotated_prefix_list_and_404(self):
        with mock.patch.object(publish, "gh_api", return_value=make_result(1, stderr=b"HTTP 404 Not Found")):
            self.assertIsNone(publish.remote_tag_commit(CANARY_TAG))

        lightweight = json.dumps({"ref": "refs/tags/" + CANARY_TAG, "object": {"type": "commit", "sha": COMMIT}}).encode()
        with mock.patch.object(publish, "gh_api", return_value=make_result(0, stdout=lightweight)):
            self.assertEqual(publish.remote_tag_commit(CANARY_TAG), COMMIT)

        tag_sha = "a" * 40
        annotated_ref = json.dumps({"ref": "refs/tags/" + CANARY_TAG, "object": {"type": "tag", "sha": tag_sha}}).encode()
        annotated_obj = json.dumps({"object": {"type": "commit", "sha": COMMIT}}).encode()
        with mock.patch.object(publish, "gh_api", side_effect=[make_result(0, stdout=annotated_ref),
                                                               make_result(0, stdout=annotated_obj)]):
            self.assertEqual(publish.remote_tag_commit(CANARY_TAG), COMMIT)

        # Prefix-only list response without exact ref means tag does not exist.
        prefix_list = json.dumps([{"ref": "refs/tags/" + CANARY_TAG + "-extra",
                                   "object": {"type": "commit", "sha": OTHER_COMMIT}}]).encode()
        with mock.patch.object(publish, "gh_api", return_value=make_result(0, stdout=prefix_list)):
            self.assertIsNone(publish.remote_tag_commit(CANARY_TAG))

        # Non-404 API errors fail fast, even if stderr mentions "404" in an ID or timestamp.
        for stderr in (b"HTTP 500 Internal Server Error", b"HTTP 500: request id 40412345 failed",
                       b"HTTP 403: resource not found in policy"):
            with self.subTest(stderr=stderr):
                with mock.patch.object(publish, "gh_api", return_value=make_result(1, stderr=stderr)):
                    with self.assertRaises(publish.PublishError):
                        publish.remote_tag_commit(CANARY_TAG)

    def test_publish_prerelease_end_to_end_and_recovery_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            head = init_git_repo(root, tags=("v0.2.6",), abi=mobile_test.ABI)
            populate_dist(root, build.CANARY_TARGETS, CANARY_VERSION, CANARY_TAG, head)
            expected = dict(publish.load_candidates(root, CANARY_TAG, head, version=CANARY_VERSION,
                                                    desktop=True, desktop_targets=build.CANARY_TARGETS))

            env = {
                "GITHUB_EVENT_NAME": "push",
                "GITHUB_REF_TYPE": "branch",
                "GITHUB_REF": "refs/heads/canary",
                "GITHUB_REF_NAME": "canary",
                "GITHUB_REPOSITORY": publish.REPOSITORY,
                "GITHUB_SHA": head,
                "GITHUB_TOKEN": "tok",
                "GITHUB_RUN_ID": "1234",
                "GITHUB_SERVER_URL": "https://github.com",
            }

            # 1. Fresh publish: create --draft with files, retry once on download lookup lag, edit, verify tag + latest.
            calls = []
            download_attempts = {"count": 0}
            published_state = {"done": False}

            def fake_gh_run(*args):
                calls.append(args)
                if args[:2] == ("release", "view"):
                    self.assertIn(publish.PRERELEASE_VIEW_FIELDS, args)
                    return make_result(1, stderr=b"release not found")
                if args[:2] == ("release", "create"):
                    self.assertIn("--draft", args)
                    self.assertIn("--prerelease", args)
                    self.assertIn("--latest=false", args)
                    self.assertNotIn("--verify-tag", args)
                    return make_result(0)
                if args[:2] == ("release", "download"):
                    download_attempts["count"] += 1
                    if download_attempts["count"] == 1:
                        return make_result(1, stderr=b"release not found")
                    out_dir = Path(args[args.index("--dir") + 1])
                    for name, data in expected.items():
                        (out_dir / name).write_bytes(data)
                    return make_result(0)
                if args[:2] == ("release", "edit"):
                    self.assertIn("--draft=false", args)
                    self.assertIn("--prerelease", args)
                    self.assertIn("--latest=false", args)
                    published_state["done"] = True
                    return make_result(0)
                raise AssertionError("Unexpected gh call: " + repr(args))

            def fake_gh_api(*args):
                if args[0].endswith("/git/ref/tags/" + CANARY_TAG):
                    if not published_state["done"]:
                        return make_result(1, stderr=b"HTTP 404 Not Found")
                    return make_result(0, stdout=json.dumps({
                        "ref": "refs/tags/" + CANARY_TAG, "object": {"type": "commit", "sha": head}
                    }).encode())
                if args[0].endswith("/releases/latest"):
                    return make_result(0, stdout=json.dumps({"tag_name": "v0.2.6"}).encode())
                raise AssertionError("Unexpected gh api call: " + repr(args))

            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(publish, "RETRY_DELAY", 0), \
                    mock.patch.object(publish, "gh_run", side_effect=fake_gh_run), \
                    mock.patch.object(publish, "gh_api", side_effect=fake_gh_api):
                publish.publish_prerelease("canary", CANARY_TAG, root=root)
            self.assertEqual(download_attempts["count"], 2)
            self.assertTrue(any(c[:2] == ("release", "create") for c in calls))
            self.assertTrue(any(c[:2] == ("release", "edit") for c in calls))

            # 2. Conflicting remote tag rejects before release view/create.
            conflict_ref = json.dumps({"ref": "refs/tags/" + CANARY_TAG,
                                       "object": {"type": "commit", "sha": OTHER_COMMIT}}).encode()
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(publish, "gh_api", return_value=make_result(0, stdout=conflict_ref)), \
                    mock.patch.object(publish, "gh_run") as mocked_gh:
                with self.assertRaisesRegex(publish.PublishError, "different commit"):
                    publish.publish_prerelease("canary", CANARY_TAG, root=root)
                mocked_gh.assert_not_called()

            # 3. Empty 0-asset draft recovery skips initial download and uses upload (never create).
            draft_calls = []
            def fake_empty_draft_gh(*args):
                draft_calls.append(args)
                if args[:2] == ("release", "view"):
                    return make_result(0, stdout=json.dumps({
                        "isDraft": True, "isPrerelease": True, "targetCommitish": head, "assets": []
                    }).encode())
                if args[:2] == ("release", "upload"):
                    return make_result(0)
                if args[:2] == ("release", "download"):
                    self.assertIn("--clobber", args)
                    out_dir = Path(args[args.index("--dir") + 1])
                    for name, data in expected.items():
                        (out_dir / name).write_bytes(data)
                    return make_result(0)
                if args[:2] == ("release", "edit"):
                    published_state["done"] = True
                    return make_result(0)
                raise AssertionError("Unexpected gh call: " + repr(args))

            published_state["done"] = False
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(publish, "RETRY_DELAY", 0), \
                    mock.patch.object(publish, "gh_run", side_effect=fake_empty_draft_gh), \
                    mock.patch.object(publish, "gh_api", side_effect=fake_gh_api):
                publish.publish_prerelease("canary", CANARY_TAG, root=root)
            self.assertFalse(any(c[:2] == ("release", "create") for c in draft_calls))
            self.assertTrue(any(c[:2] == ("release", "upload") for c in draft_calls))

            # 4. Already-published idempotent retry skips gh release edit.
            idem_calls = []
            def fake_published_gh(*args):
                idem_calls.append(args)
                if args[:2] == ("release", "view"):
                    return make_result(0, stdout=json.dumps({
                        "isDraft": False, "isPrerelease": True, "targetCommitish": head,
                        "assets": [{"name": name} for name in sorted(expected)]
                    }).encode())
                if args[:2] == ("release", "download"):
                    out_dir = Path(args[args.index("--dir") + 1])
                    for name, data in expected.items():
                        (out_dir / name).write_bytes(data)
                    return make_result(0)
                raise AssertionError("Unexpected gh call: " + repr(args))

            published_state["done"] = True
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(publish, "RETRY_DELAY", 0), \
                    mock.patch.object(publish, "gh_run", side_effect=fake_published_gh), \
                    mock.patch.object(publish, "gh_api", side_effect=fake_gh_api):
                publish.publish_prerelease("canary", CANARY_TAG, root=root)
            self.assertFalse(any(c[:2] == ("release", "edit") for c in idem_calls))

            # 5. Probe non-404 error fails fast (never falls through to create).
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(publish, "gh_api", return_value=make_result(1, stderr=b"HTTP 404 Not Found")), \
                    mock.patch.object(publish, "gh_run", return_value=make_result(1, stderr=b"HTTP 401 Unauthorized")) as mocked_gh:
                with self.assertRaisesRegex(publish.PublishError, "Unable to inspect existing prerelease"):
                    publish.publish_prerelease("canary", CANARY_TAG, root=root)
                self.assertEqual(mocked_gh.call_count, 1)

            # 6. HTTP 403 workflow scope denial produces an actionable static message.
            def fake_403_gh(*args):
                if args[:2] == ("release", "view"):
                    return make_result(1, stderr=b"release not found")
                if args[:2] == ("release", "create"):
                    return make_result(1, stderr=b"HTTP 403: refusing to allow a GitHub App to create or update workflow")
                raise AssertionError("Unexpected call")

            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(publish, "gh_api", return_value=make_result(1, stderr=b"HTTP 404 Not Found")), \
                    mock.patch.object(publish, "gh_run", side_effect=fake_403_gh):
                with self.assertRaisesRegex(publish.PublishError, "promote workflow changes to main first"):
                    publish.publish_prerelease("canary", CANARY_TAG, root=root)

            # 7. Partial existing draft recovery uploads only missing assets; byte conflict rejects.
            existing_name = sorted(expected)[0]
            partial_uploads = []

            def fake_partial_gh(*args):
                if args[:2] == ("release", "view"):
                    return make_result(0, stdout=json.dumps({
                        "isDraft": True, "isPrerelease": True, "targetCommitish": head,
                        "assets": [{"name": existing_name}],
                    }).encode())
                if args[:2] == ("release", "download"):
                    out_dir = Path(args[args.index("--dir") + 1])
                    if "--clobber" in args:
                        for name, data in expected.items():
                            (out_dir / name).write_bytes(data)
                    else:
                        (out_dir / existing_name).write_bytes(expected[existing_name])
                    return make_result(0)
                if args[:2] == ("release", "upload"):
                    partial_uploads.append([Path(p).name for p in args[3:]])
                    return make_result(0)
                if args[:2] == ("release", "edit"):
                    published_state["done"] = True
                    return make_result(0)
                raise AssertionError("Unexpected gh call: " + repr(args))

            published_state["done"] = False
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(publish, "RETRY_DELAY", 0), \
                    mock.patch.object(publish, "gh_run", side_effect=fake_partial_gh), \
                    mock.patch.object(publish, "gh_api", side_effect=fake_gh_api):
                publish.publish_prerelease("canary", CANARY_TAG, root=root)
            self.assertEqual(len(partial_uploads), 1)
            self.assertNotIn(existing_name, partial_uploads[0])
            self.assertEqual(len(partial_uploads[0]), len(expected) - 1)

            # Asset byte conflict on existing prerelease (e.g., "Re-run all jobs") must fail closed.
            def fake_conflict_gh(*args):
                if args[:2] == ("release", "view"):
                    return make_result(0, stdout=json.dumps({
                        "isDraft": False, "isPrerelease": True, "targetCommitish": head,
                        "assets": [{"name": name} for name in sorted(expected)],
                    }).encode())
                if args[:2] == ("release", "download"):
                    out_dir = Path(args[args.index("--dir") + 1])
                    for name, data in expected.items():
                        (out_dir / name).write_bytes(b"tampered" if name == existing_name else data)
                    return make_result(0)
                raise AssertionError("Unexpected gh call: " + repr(args))

            published_state["done"] = True
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(publish, "RETRY_DELAY", 0), \
                    mock.patch.object(publish, "gh_run", side_effect=fake_conflict_gh), \
                    mock.patch.object(publish, "gh_api", side_effect=fake_gh_api):
                with self.assertRaisesRegex(publish.PublishError, "Immutable release asset conflict"):
                    publish.publish_prerelease("canary", CANARY_TAG, root=root)

    def test_select_prunable_releases_isolation_and_draft_safety(self):
        releases = [
            # Stable and rc releases must never be touched.
            {"id": 1, "tag_name": "v0.2.6", "draft": False, "prerelease": False, "published_at": "2027-01-01T00:00:00Z"},
            {"id": 2, "tag_name": "v0.2.0-rc.10", "draft": False, "prerelease": True, "published_at": "2026-12-01T00:00:00Z"},
            # Nightly prereleases must never be touched by Canary pruning.
            {"id": 3, "tag_name": NIGHTLY_TAG, "draft": False, "prerelease": True, "published_at": "2026-12-01T00:00:00Z"},
            {"id": 4, "tag_name": "nightly-0.2.7-nightly.20270101.1", "draft": True, "prerelease": True, "created_at": "2026-12-01T00:00:00Z"},
        ]
        # 12 published Canary releases (run numbers 1..12).
        for run in range(1, 13):
            releases.append({
                "id": 100 + run,
                "tag_name": f"canary-0.2.7-canary.20270101.{run}",
                "draft": False,
                "prerelease": True,
                "published_at": f"2027-01-01T00:{run:02d}:00Z",
            })
        # Orphaned canary draft (no published twin) -> should be deleted by ID.
        releases.append({"id": 901, "tag_name": "canary-0.2.7-canary.20270101.99", "draft": True, "prerelease": True, "created_at": "2027-01-01T00:00:00Z"})
        # Duplicate draft sharing a published tag -> must NOT be deleted while published twin exists!
        releases.append({"id": 902, "tag_name": "canary-0.2.7-canary.20270101.12", "draft": True, "prerelease": True, "created_at": "2027-01-01T00:00:00Z"})
        # Malformed bool ID must be ignored.
        releases.append({"id": True, "tag_name": "canary-0.2.7-canary.20270101.88", "draft": True, "prerelease": True, "created_at": "2027-01-01T00:00:00Z"})

        current = "canary-0.2.7-canary.20270101.12"
        pub_del, draft_del = publish.select_prunable_releases(releases, "canary", 10, current, latest_tag="v0.2.6")
        self.assertEqual(pub_del, ["canary-0.2.7-canary.20270101.2", "canary-0.2.7-canary.20270101.1"])
        self.assertEqual(draft_del, [901])

        # Stale rerun of already-pruned tag (not in published) does nothing.
        self.assertEqual(publish.select_prunable_releases(releases, "canary", 10, "canary-0.2.7-canary.20261201.1", latest_tag="v0.2.6"),
                         ([], []))

        # Stale rerun of an older release outside the newest 10 still enforces newest-10 retention.
        nightly_11 = [
            {"id": 200 + run, "tag_name": f"nightly-0.2.7-nightly.202701{run:02d}.{run}",
             "draft": False, "prerelease": True, "published_at": f"2027-01-{run:02d}T00:00:00Z"}
            for run in range(1, 12)
        ]
        oldest_nightly = "nightly-0.2.7-nightly.20270101.1"
        pub_del_old, _ = publish.select_prunable_releases(nightly_11, "nightly", 10, oldest_nightly, latest_tag="v0.2.6")
        self.assertEqual(pub_del_old, [oldest_nightly])

        # Retention orders newest-first across dates and base versions (YYYYMMDD, then run_number).
        cross_date = [
            {"id": 1, "tag_name": "canary-0.2.7-canary.20261231.99", "draft": False, "prerelease": True, "published_at": "2026-12-31T23:00:00Z"},
            {"id": 2, "tag_name": "canary-0.3.0-canary.20270102.1", "draft": False, "prerelease": True, "published_at": "2027-01-02T01:00:00Z"},
            {"id": 3, "tag_name": "canary-0.2.7-canary.20270101.5", "draft": False, "prerelease": True, "published_at": "2027-01-01T05:00:00Z"},
        ]
        pub_cross, _ = publish.select_prunable_releases(cross_date, "canary", 2, "canary-0.3.0-canary.20270102.1")
        self.assertEqual(pub_cross, ["canary-0.2.7-canary.20261231.99"])

    def test_prune_cli_and_pagination_and_residual_tag_cleanup(self):
        self.assertEqual(publish.parse_cli(["prune", "--track", "canary", "--tag", CANARY_TAG]),
                         ("prune", "canary", CANARY_TAG, 10))
        self.assertEqual(publish.parse_cli(["prune", "--track", "nightly", "--tag", NIGHTLY_TAG, "--keep", "5"]),
                         ("prune", "nightly", NIGHTLY_TAG, 5))
        for bad_args in (
            ["prune", "--track", "canary"],
            ["prune", "--track", "canary", "--tag", CANARY_TAG, "--keep", "0"],
            ["prune", "--track", "canary", "--tag", CANARY_TAG, "--keep", "5", "--keep", "10"],
        ):
            with self.subTest(args=bad_args), self.assertRaises(publish.PublishError):
                publish.parse_cli(bad_args)

        page1 = [{"id": 100 + r, "tag_name": f"canary-0.2.7-canary.20270101.{r}", "draft": False, "prerelease": True,
                  "published_at": f"2027-01-01T00:{r:02d}:00Z"} for r in range(1, 3)]
        page2 = [{"id": 103, "tag_name": "canary-0.2.7-canary.20270101.3", "draft": False, "prerelease": True,
                  "published_at": "2027-01-01T00:03:00Z"},
                 {"id": 500, "tag_name": "canary-0.2.7-canary.20270101.99", "draft": True, "prerelease": True,
                  "created_at": "2027-01-01T00:00:00Z"}]
        slurped = json.dumps([page1, page2]).encode()
        gh_calls = []
        api_calls = []

        # Case 1: gh release delete removes release then fails on tag step; residual DELETE returns 422 "Reference does not exist".
        def fake_gh_run(*args):
            gh_calls.append(args)
            if args[:2] == ("release", "delete"):
                return make_result(1, stderr=b"failed to delete tag")
            if args[:2] == ("release", "view"):
                return make_result(1, stderr=b"release not found")
            raise AssertionError("Unexpected gh call: " + repr(args))

        def fake_gh_api(*args):
            api_calls.append(args)
            if args[:2] == ("--paginate", "--slurp"):
                return make_result(0, stdout=slurped)
            if args[0].endswith("/releases/latest"):
                return make_result(0, stdout=json.dumps({"tag_name": "v0.2.6"}).encode())
            if args[0].endswith("/git/ref/tags/canary-0.2.7-canary.20270101.1"):
                return make_result(0, stdout=json.dumps({
                    "ref": "refs/tags/canary-0.2.7-canary.20270101.1",
                    "object": {"type": "commit", "sha": COMMIT},
                }).encode())
            if args == ("-X", "DELETE", "repos/" + publish.REPOSITORY + "/git/refs/tags/canary-0.2.7-canary.20270101.1"):
                return make_result(1, stderr=b"gh: Reference does not exist (HTTP 422)")
            if args[:2] == ("-X", "DELETE"):
                return make_result(0)
            raise AssertionError("Unexpected api call: " + repr(args))

        env = {
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REF_TYPE": "branch",
            "GITHUB_REF": "refs/heads/canary",
            "GITHUB_REPOSITORY": publish.REPOSITORY,
            "GITHUB_TOKEN": "tok",
        }
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(publish, "gh_run", side_effect=fake_gh_run), \
                mock.patch.object(publish, "gh_api", side_effect=fake_gh_api):
            publish.prune_prereleases("canary", "canary-0.2.7-canary.20270101.3", keep=2)
        self.assertIn(("release", "delete", "canary-0.2.7-canary.20270101.1", "--cleanup-tag", "--yes"), gh_calls)
        self.assertIn(("-X", "DELETE", "repos/" + publish.REPOSITORY + "/git/refs/tags/canary-0.2.7-canary.20270101.1"), api_calls)
        self.assertIn(("-X", "DELETE", "repos/" + publish.REPOSITORY + "/releases/500"), api_calls)

        # Case 2: If release delete failed and the release STILL exists, never delete its git tag.
        api_calls_live = []
        def fake_gh_run_live(*args):
            if args[:2] == ("release", "delete"):
                return make_result(1, stderr=b"HTTP 500")
            if args[:2] == ("release", "view"):
                return make_result(0, stdout=b'{"id":"R_1"}')
            raise AssertionError("Unexpected gh call: " + repr(args))

        def fake_gh_api_live(*args):
            api_calls_live.append(args)
            if args[:2] == ("--paginate", "--slurp"):
                return make_result(0, stdout=slurped)
            if args[0].endswith("/releases/latest"):
                return make_result(0, stdout=json.dumps({"tag_name": "v0.2.6"}).encode())
            raise AssertionError("Unexpected api call: " + repr(args))

        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(publish, "gh_run", side_effect=fake_gh_run_live), \
                mock.patch.object(publish, "gh_api", side_effect=fake_gh_api_live):
            with self.assertRaisesRegex(publish.PublishError, "Unable to delete pruned prerelease"):
                publish.prune_prereleases("canary", "canary-0.2.7-canary.20270101.3", keep=2)
        self.assertFalse(any(c[:2] == ("-X", "DELETE") for c in api_calls_live))


class SmokeAndConsumerTest(unittest.TestCase):
    def test_smoke_manifest_validation_enforces_exact_track_targets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            populate_dist(root, build.CANARY_TARGETS, CANARY_VERSION, CANARY_TAG, COMMIT)
            files = publish.load_candidates(root, CANARY_TAG, COMMIT, version=CANARY_VERSION,
                                            desktop=True, desktop_targets=build.CANARY_TARGETS)
            combined = publish.parse_json(files[-1][1], "manifest")

            manifest = smoke.validate_manifest(combined, "darwin-arm64", "canary", CANARY_VERSION, CANARY_TAG, COMMIT, root)
            self.assertEqual(manifest["version"], CANARY_VERSION)

            # Canary 5-target manifest must fail nightly/stable 8-target check.
            with self.assertRaisesRegex(publish.PublishError, "artifact count mismatch"):
                smoke.validate_manifest(combined, "darwin-arm64", "nightly", CANARY_VERSION, CANARY_TAG, COMMIT, root)

            # Dropping a target or duplicating a target fails.
            tampered = json.loads(json.dumps(combined))
            tampered["artifacts"][-1] = tampered["artifacts"][0]
            with self.assertRaisesRegex(publish.PublishError, "target set mismatch"):
                smoke.validate_manifest(tampered, "darwin-arm64", "canary", CANARY_VERSION, CANARY_TAG, COMMIT, root)

        self.assertEqual(smoke.parse_cli(["darwin-arm64", "--track", "canary", "--tag", CANARY_TAG]),
                         ("remote", "darwin-arm64", "canary", CANARY_TAG))
        with self.assertRaises(publish.PublishError):
            smoke.parse_cli(["darwin-arm64", "--track", "canary"])

    def test_windows_smoke_ps1_forwards_remaining_arguments_via_json(self):
        script = (RELEASE_DIR / "windows-smoke.ps1").read_text(encoding="utf-8")
        self.assertIn("ValueFromRemainingArguments = $true", script)
        self.assertIn("arguments = @($SmokeArgs)", script)
        self.assertIn("smoke.py\" @arguments", script)

    def test_mobile_consumer_supports_canary_nightly_stable_and_dry_run(self):
        self.assertEqual(mobile_consumer.registry_for(mobile.DRY_RUN_VERSION),
                         mobile_consumer.REGISTRY + mobile.DRY_RUN_VERSION)
        self.assertIsNone(mobile_consumer.tag_for(mobile.DRY_RUN_VERSION))
        self.assertEqual(mobile_consumer.tag_for(CANARY_VERSION), CANARY_TAG)
        self.assertEqual(mobile_consumer.registry_for(CANARY_VERSION), mobile_consumer.DOWNLOAD_BASE + CANARY_TAG)
        self.assertEqual(mobile_consumer.tag_for(NIGHTLY_VERSION), NIGHTLY_TAG)
        self.assertEqual(mobile_consumer.registry_for(NIGHTLY_VERSION), mobile_consumer.DOWNLOAD_BASE + NIGHTLY_TAG)

        for version, tag in ((CANARY_VERSION, CANARY_TAG), (NIGHTLY_VERSION, NIGHTLY_TAG)):
            with self.subTest(tag=tag), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                mirror = root / "mirror"
                mirror.mkdir()
                for platform_name, spec in mobile.PLATFORMS.items():
                    manifest, archive = mobile_test.fixture(platform_name, tag=None)
                    manifest["version"] = version
                    manifest["tag"] = tag
                    (mirror / spec["manifest"]).write_bytes(mobile.json_bytes(manifest))
                    (mirror / spec["archive"]).write_bytes(archive)

                buf = io.StringIO()
                with mock.patch.object(sys, "stdout", buf):
                    mobile_consumer.pin_command(argparse.Namespace(
                        version=version, source_commit=COMMIT, mobile_c_abi=mobile_test.ABI,
                        platform=["ios", "android"], mirror=str(mirror), cache=None
                    ))
                lock = mobile.parse_json(buf.getvalue().encode("utf-8"), "lock")
                self.assertEqual(lock["tag"], tag)
                self.assertEqual(lock["registry"], mobile_consumer.DOWNLOAD_BASE + tag)
                mobile_consumer.check_lock(lock)

                for platform_name in mobile.PLATFORMS:
                    _, files = mobile_consumer.verify(lock, platform_name, mobile_consumer.Source(lock["registry"], mirror=mirror))
                    self.assertIn(mobile.HEADER, files)

                # Tampering tag to v-prefix or wrong track must fail.
                bad_tag = dict(lock, tag="v" + version)
                with self.assertRaisesRegex(mobile.MobileError, "Lock tag"):
                    mobile_consumer.check_lock(bad_tag)
                bad_reg = dict(lock, registry=mobile_consumer.REGISTRY + version)
                with self.assertRaisesRegex(mobile.MobileError, "Lock registry"):
                    mobile_consumer.check_lock(bad_reg)

    def test_standalone_two_file_vendoring_for_noli_mobile(self):
        # noli-mobile vendors ONLY mobile.py and mobile_consumer.py (no build.py / publish.py).
        with tempfile.TemporaryDirectory() as directory:
            vendor = Path(directory)
            shutil.copy2(RELEASE_DIR / "mobile.py", vendor / "mobile.py")
            shutil.copy2(RELEASE_DIR / "mobile_consumer.py", vendor / "mobile_consumer.py")
            probe = (
                "import mobile, mobile_consumer\n"
                "assert mobile_consumer.tag_for('0.2.6') == 'v0.2.6'\n"
                "assert mobile_consumer.tag_for('0.0.0-dry-run') is None\n"
                "assert mobile_consumer.registry_for('0.0.0-dry-run').endswith('/v0.0.0-dry-run')\n"
                "assert mobile_consumer.tag_for('0.2.7-canary.20270101.42') == 'canary-0.2.7-canary.20270101.42'\n"
                "assert mobile_consumer.registry_for('0.2.7-nightly.20270101.7').endswith('/nightly-0.2.7-nightly.20270101.7')\n"
            )
            env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            env["PYTHONPATH"] = str(vendor)
            subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, %r); %s" % (str(vendor), probe)],
                           cwd=vendor, env=env, check=True)


class WorkflowSanityTest(unittest.TestCase):
    def test_prerelease_workflows_follow_invariants(self):
        workflows = REPO_ROOT / ".github" / "workflows"
        release_text = (workflows / "release.yml").read_text(encoding="utf-8")
        canary_text = (workflows / "canary.yml").read_text(encoding="utf-8")
        nightly_text = (workflows / "nightly.yml").read_text(encoding="utf-8")
        shared_text = (workflows / "_prerelease.yml").read_text(encoding="utf-8")

        guard = ("runs-on: ${{ matrix.runner == 'macos-15' && github.actor == 'MelonSmasher' "
                 "&& (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository) "
                 "&& vars.APPLE_SILICON_RUNNER && fromJSON(vars.APPLE_SILICON_RUNNER) || matrix.runner }}")
        self.assertIn(guard, release_text)
        self.assertEqual(shared_text.count(guard), 3)

        for name, text, branch in (("canary", canary_text, "canary"), ("nightly", nightly_text, "nightly")):
            self.assertIn("branches: [" + branch + "]", text)
            self.assertIn("workflow_dispatch:", text)
            self.assertNotIn("schedule:", text)
            self.assertNotIn("cron:", text)
            self.assertNotIn("staging", text)
            self.assertIn("group: prerelease-" + name, text)
            self.assertIn("cancel-in-progress: true", text)
            self.assertIn("uses: ./.github/workflows/_prerelease.yml", text)

        # Concurrency lives only in caller workflows, not in the reusable workflow.
        self.assertNotIn("concurrency:", shared_text)
        self.assertNotIn("schedule:", shared_text)
        # Never interpolate workflow inputs or job outputs directly into run: scripts.
        in_run = False
        run_indent = 0
        for line in shared_text.splitlines():
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if stripped.startswith(("run:", "- run:")):
                in_run = True
                run_indent = indent
                self.assertNotIn("${{", stripped, "Expression interpolated directly in run: " + line)
            elif in_run:
                if stripped and indent <= run_indent:
                    in_run = False
                elif stripped:
                    self.assertNotIn("${{", stripped, "Expression interpolated inside run block: " + line)


if __name__ == "__main__":
    unittest.main()
