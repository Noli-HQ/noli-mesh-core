#!/usr/bin/env python3
"""Publish complete desktop helpers and mobile libraries as GitHub Release assets.

  publish.py                                          # tagged push pipeline: upload, verify, link the release
  publish.py --track {canary|nightly} --tag TAG       # prerelease track pipeline: upload, verify, publish prerelease
  publish.py prune --track {canary|nightly} --tag TAG [--keep 10]
  publish.py --dry-run                                # branch pipeline: validate the mobile candidates and
                                                      # print the upload plan; no network, token or tag
"""

import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import subprocess
import tempfile
import tarfile
import time
import urllib.error
import urllib.request

from build import (MACOS_MINIMUM, TARGETS, WINDOWS_MINIMUM, desktop_targets_for, executable_name,
                   macos_executable_minimum, run as run_cmd, windows_executable_minimum)
import mobile


# Desktop archives contain no mobile library, so their mobile_c_abi is null.
DESKTOP_CONTRACTS = {"desktop_ipc": 10, "mesh_wire": 1, "state": 3, "mobile_c_abi": None}
DRY_RUN_VERSION = mobile.DRY_RUN_VERSION


def release_description(desktop_targets=None, track=None, tag=None, commit=None, ref_name=None, run_url=None):
    targets = tuple(TARGETS) if desktop_targets is None else tuple(desktop_targets)
    macos = [(t, MACOS_MINIMUM[t]) for t in targets if t in MACOS_MINIMUM]
    windows = [(t, WINDOWS_MINIMUM[t]) for t in targets if t in WINDOWS_MINIMUM]
    parts = [", ".join(targets)]
    if macos:
        parts.append("minimum macOS " + ", ".join(target + " " + minimum for target, minimum in macos))
    if windows:
        parts.append("minimum Windows " + ", ".join(target + " " + minimum for target, minimum in windows)
                     + ", i.e. Windows 10 or Windows Server 2016")
    core = ("Desktop helpers (" + "; ".join(parts)
            + ") and unsigned mobile libraries (iOS XCFramework: "
            "ios-arm64, ios-arm64-simulator; Android AAR: arm64-v8a, x86_64) from one source commit. "
            "manifest.json records every verified target, contract versions, toolchains and SHA-256 hashes. "
            + mobile.SINGLE_GO_RUNTIME)
    if track is None:
        return core
    header_parts = []
    if commit:
        header_parts.append(track.capitalize() + " prerelease of [`" + commit[:12] + "`](https://github.com/"
                            + REPOSITORY + "/commit/" + commit + ")")
    else:
        header_parts.append(track.capitalize() + " prerelease")
    if ref_name:
        header_parts[-1] += " from `" + ref_name + "`"
    header_parts[-1] += "."
    if run_url:
        header_parts.append("[Build log](" + run_url + ").")
    lines = [
        " ".join(header_parts),
        "",
        "**Uncertified prerelease.** Skips the full 6-platform CI race suite and privileged Linux VPN MTU gate "
        "for fast turnaround; only the newest 10 prereleases per track are retained (pruned tags return HTTP 404 "
        "unless cached—never ship a prerelease pin in a stable consumer release).",
        "",
        core,
    ]
    if tag:
        lines.extend(["", "Download base: `" + DOWNLOAD + tag + "/`"])
    return "\n".join(lines)


RELEASE_DESCRIPTION = release_description(tuple(TARGETS))


def release_contracts(abi):
    return {"desktop_ipc": 10, "mesh_wire": 1, "state": 3, "mobile_c_abi": abi}


TAG_PATTERN = mobile.STABLE_TAG
SHA_PATTERN = re.compile(r"[0-9a-f]{40}")
DIGEST_PATTERN = re.compile(r"[0-9a-f]{64}")
JSON_LIMIT = 4 * 1024 * 1024
PRERELEASE_VIEW_FIELDS = "isDraft,isPrerelease,targetCommitish,assets"
RETRY_ATTEMPTS = 5
RETRY_DELAY = 2.0


class PublishError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise PublishError(message)


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")


def parse_json_any(data, label):
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, label + " contains duplicate JSON keys")
            result[key] = value
        return result

    try:
        return json.loads(data, object_pairs_hook=unique_pairs)
    except (ValueError, UnicodeError):
        raise PublishError(label + " is not valid JSON") from None


def parse_json(data, label):
    value = parse_json_any(data, label)
    require(isinstance(value, dict), label + " must be a JSON object")
    return value


def read_file(path):
    try:
        require(path.is_file() and not path.is_symlink(), "Missing or unsafe release input")
        return path.read_bytes()
    except OSError:
        raise PublishError("Unable to read release input") from None


def check_digest(value, label):
    require(isinstance(value, str) and DIGEST_PATTERN.fullmatch(value), label + " has invalid SHA-256")


def check_blob(record, data, filename, label, size_required=True):
    require(isinstance(record, dict), label + " metadata is missing")
    require(record.get("filename") == filename, label + " filename does not match")
    check_digest(record.get("sha256"), label)
    require(hashlib.sha256(data).hexdigest() == record["sha256"], label + " SHA-256 mismatch")
    if size_required:
        require(type(record.get("size")) is int and record["size"] == len(data), label + " size mismatch")


def validate_archive(data, manifest):
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            members = archive.getmembers()
            names = [member.name for member in members]
            require(len(names) == len(set(names)), "Archive contains duplicate paths")
            target = manifest.get("target")
            require(target in TARGETS, "Archive target is not a desktop target")
            helper = executable_name(target)
            for member in members:
                path = member.name
                require(not path.startswith("/") and ".." not in path.split("/"), "Archive contains unsafe paths")
                require(member.isfile() or member.isdir(), "Archive contains unsupported file types")
                require(path in (helper, "LICENSE", "sbom.spdx.json", "notices") or path.startswith("notices/"), "Archive contains unexpected paths")
            by_name = {member.name: member for member in members}
            for name in (helper, "LICENSE", "sbom.spdx.json"):
                require(name in by_name and by_name[name].isfile(), "Archive lacks a required file")
            require(by_name[helper].mode == 0o755, "Executable archive mode must be 0755")
            require(any(member.isfile() and member.name.startswith("notices/") for member in members), "Archive lacks dependency/toolchain notices")
            executable = archive.extractfile(by_name[helper]).read()
            sbom = archive.extractfile(by_name["sbom.spdx.json"]).read()
            check_blob(manifest.get("executable"), executable, helper, "Executable")
            if target in MACOS_MINIMUM:
                # Re-read from the bytes: the Mach-O must be this architecture and
                # declare exactly the source's minimum macOS, which the manifest repeats.
                require(manifest.get("minimum") == MACOS_MINIMUM[target]
                        and macos_executable_minimum(executable, TARGETS[target][1]) == MACOS_MINIMUM[target],
                        "Executable minimum macOS differs from " + MACOS_MINIMUM[target])
            elif target in WINDOWS_MINIMUM:
                # Likewise the PE header: this architecture's console executable,
                # whose subsystem version is exactly the source's minimum Windows.
                require(manifest.get("minimum") == WINDOWS_MINIMUM[target]
                        and windows_executable_minimum(executable, TARGETS[target][1]) == WINDOWS_MINIMUM[target],
                        "Executable minimum Windows differs from " + WINDOWS_MINIMUM[target])
            else:
                require("minimum" not in manifest, "Only macOS and Windows helpers declare a minimum OS")
            check_blob(manifest.get("sbom"), sbom, "sbom.spdx.json", "SBOM", size_required=False)
            sbom_json = parse_json(sbom, "SBOM")
            require(sbom_json.get("spdxVersion") == "SPDX-2.3", "SBOM must use SPDX 2.3")
            notices = manifest.get("notices")
            require(isinstance(notices, list) and notices, "Candidate notice inventory is missing")
            notice_names = []
            for notice in notices:
                require(isinstance(notice, dict), "Candidate notice metadata is invalid")
                name = notice.get("filename")
                require(isinstance(name, str) and name.startswith("notices/") and name in by_name and by_name[name].isfile(), "Candidate notice path is invalid")
                notice_names.append(name)
                check_blob(notice, archive.extractfile(by_name[name]).read(), name, "Notice")
            archived_notices = {member.name for member in members if member.isfile() and member.name.startswith("notices/")}
            require(len(notice_names) == len(set(notice_names)) and set(notice_names) == archived_notices, "Candidate notice inventory mismatch")
    except (tarfile.TarError, OSError, EOFError):
        raise PublishError("Unable to read candidate archive") from None


def source_abi(root):
    # The published mobile_c_abi is the source header's; never a typed-in number.
    # The header is read from the checkout, whose line endings are the client's:
    # Git for Windows' default core.autocrlf=true writes CRLF, which the
    # Packaged headers are checked as their exact published bytes.
    try:
        return mobile.header_abi(read_file(root / "bindings" / "c" / mobile.HEADER).replace(b"\r\n", b"\n"))
    except mobile.MobileError as error:
        raise PublishError(str(error)) from None


def load_candidates(root, tag, commit, version=None, desktop=True, desktop_targets=None):
    """Validated (name, bytes) uploads ending with the manifest.json completion marker."""
    if version is None:
        require(tag is not None, "Candidate version is required")
        try:
            version, _ = mobile.parse_release_tag(tag, track=None)
        except mobile.MobileError as error:
            raise PublishError(str(error)) from None
    selected_desktop = () if not desktop else (tuple(TARGETS) if desktop_targets is None else tuple(desktop_targets))
    require(len(selected_desktop) == len(set(selected_desktop)) and all(t in TARGETS for t in selected_desktop),
            "Invalid desktop target list")
    dist_dir = Path(root) / "dist"
    expected_dirs = set(selected_desktop) | set(mobile.PLATFORMS)
    if dist_dir.is_dir():
        found_dirs = {entry.name for entry in dist_dir.iterdir()}
        require(found_dirs <= expected_dirs, "Unexpected candidate entries in dist")
    abi = source_abi(root)
    manifests = []
    files = []
    for target in selected_desktop:
        goos, goarch = TARGETS[target]
        directory = root / "dist" / target
        manifest_name = "manifest-" + target + ".json"
        archive_name = "noli-mesh-" + target + ".tar.gz"
        raw_manifest = read_file(directory / manifest_name)
        manifest = parse_json(raw_manifest, "Candidate manifest")
        require(type(manifest.get("schema_version")) is int and manifest["schema_version"] == 1, "Unsupported manifest schema")
        require(manifest.get("version") == version and manifest.get("tag") == tag, "Candidate version/tag mismatch")
        require(manifest.get("source_commit") == commit, "Candidate source commit mismatch")
        require(manifest.get("target") == target, "Candidate target mismatch")
        contracts = manifest.get("contracts")
        require(isinstance(contracts, dict) and set(contracts) == set(DESKTOP_CONTRACTS), "Candidate contracts mismatch")
        require(all(type(contracts[key]) is type(value) and contracts[key] == value for key, value in DESKTOP_CONTRACTS.items()), "Candidate contracts mismatch")
        build = manifest.get("build")
        require(isinstance(build, dict), "Candidate build metadata is missing")
        require(build.get("goos") == goos and build.get("goarch") == goarch, "Candidate build target mismatch")
        require(isinstance(build.get("go_version"), str) and build["go_version"].startswith("go"), "Candidate toolchain metadata is missing")
        require(type(build.get("cgo_enabled")) is str and build["cgo_enabled"] in ("0", "1"), "Candidate CGO metadata is invalid")
        archive = read_file(directory / archive_name)
        check_blob(manifest.get("archive"), archive, archive_name, "Archive")
        validate_archive(archive, manifest)
        manifests.append(manifest)
        files.extend(((archive_name, archive), (manifest_name, raw_manifest)))
    for target, spec in mobile.PLATFORMS.items():
        directory = root / "dist" / target
        raw_manifest = read_file(directory / spec["manifest"])
        archive = read_file(directory / spec["archive"])
        manifest = parse_json(raw_manifest, "Mobile candidate manifest")
        try:
            # Re-derives slice identity, 16 KiB alignment, the header ABI, the declared minimum OS and every file hash.
            mobile.validate(manifest, archive, target, version, tag, commit, abi, mobile.MINIMUM[target])
        except mobile.MobileError as error:
            raise PublishError("Mobile candidate " + target + ": " + str(error)) from None
        manifests.append(manifest)
        files.extend(((spec["archive"], archive), (spec["manifest"], raw_manifest)))
    combined = {"schema_version": 1, "version": version, "tag": tag, "source_commit": commit,
                "contracts": release_contracts(abi), "artifacts": manifests}
    files.append(("manifest.json", json_bytes(combined)))
    return files


REPOSITORY = "Noli-HQ/noli-mesh-core"
DOWNLOAD = "https://github.com/" + REPOSITORY + "/releases/download/"


class GitHub:
    """Public release downloads follow GitHub's asset redirects without credentials."""
    def __init__(self, tag):
        self.base = DOWNLOAD + tag + "/"

    def request(self, method, path):
        require(method == "GET", "Release downloads are read-only")
        try:
            return urllib.request.urlopen(self.base + path, timeout=300)
        except urllib.error.HTTPError as error:
            if error.code == 404:
                error.close()
                return None
            error.close()
            raise PublishError("GitHub asset download failed") from None

    def get_json(self, path):
        response = self.request("GET", path)
        require(response is not None, "Release manifest is missing")
        with response:
            data = response.read(JSON_LIMIT + 1)
        require(len(data) <= JSON_LIMIT, "Release metadata exceeds limit")
        return parse_json(data, "Release manifest")


def gh(*args):
    result = subprocess.run(["gh", *args, "--repo", REPOSITORY], capture_output=True)
    require(result.returncode == 0, "GitHub release operation failed; details withheld")
    return result.stdout


def gh_run(*args):
    return subprocess.run(["gh", *args, "--repo", REPOSITORY], capture_output=True)


def gh_api(*args):
    return subprocess.run(["gh", "api", *args], capture_output=True)


def _stderr_lower(result):
    return result.stderr.decode("utf-8", "replace").lower()


def _is_release_not_found(result):
    return "release not found" in _stderr_lower(result)


def _is_api_not_found(result):
    return re.search(r"\bhttp 404\b", _stderr_lower(result)) is not None


def _is_ref_missing(result):
    return _is_api_not_found(result) or "reference does not exist" in _stderr_lower(result)


def _is_workflow_scope_denied(result):
    stderr = _stderr_lower(result)
    return "403" in stderr and ("workflow" in stderr or "resource not accessible" in stderr or "refusing to allow" in stderr)


def _gh_retry(*args, context="GitHub release operation"):
    for attempt in range(RETRY_ATTEMPTS):
        result = gh_run(*args)
        if result.returncode == 0:
            return result.stdout
        if _is_workflow_scope_denied(result):
            raise PublishError(
                "GitHub refused prerelease tag creation (HTTP 403); if workflow files differ "
                "from the default branch, promote workflow changes to main first"
            )
        if _is_release_not_found(result) and attempt + 1 < RETRY_ATTEMPTS:
            time.sleep(RETRY_DELAY)
            continue
        raise PublishError(context + " failed; details withheld")
    raise PublishError(context + " failed; details withheld")


def remote_tag_commit(tag):
    """Returns the resolved commit SHA for remote git tag `tag`, or None if absent."""
    result = gh_api("repos/" + REPOSITORY + "/git/ref/tags/" + tag)
    if result.returncode != 0:
        if _is_api_not_found(result):
            return None
        raise PublishError("Unable to inspect remote release tag")
    payload = parse_json_any(result.stdout, "Remote tag ref")
    expected_ref = "refs/tags/" + tag
    if isinstance(payload, list):
        entry = next((item for item in payload if isinstance(item, dict) and item.get("ref") == expected_ref), None)
        if entry is None:
            return None
    elif isinstance(payload, dict):
        require(payload.get("ref") == expected_ref, "Remote tag ref response did not match requested tag")
        entry = payload
    else:
        raise PublishError("Remote tag ref response is invalid")
    obj = entry.get("object")
    for _ in range(5):
        require(isinstance(obj, dict), "Remote tag object is invalid")
        obj_type = obj.get("type")
        obj_sha = obj.get("sha")
        require(isinstance(obj_sha, str) and SHA_PATTERN.fullmatch(obj_sha), "Remote tag SHA is invalid")
        if obj_type == "commit":
            return obj_sha
        require(obj_type == "tag", "Remote tag points to an unsupported git object")
        tag_result = gh_api("repos/" + REPOSITORY + "/git/tags/" + obj_sha)
        require(tag_result.returncode == 0, "Unable to dereference annotated remote tag")
        tag_obj = parse_json(tag_result.stdout, "Annotated remote tag")
        obj = tag_obj.get("object")
    raise PublishError("Remote tag indirection limit exceeded")


def latest_release_tag():
    """Returns the repository's current /releases/latest tag_name, or None if unset."""
    result = gh_api("repos/" + REPOSITORY + "/releases/latest")
    if result.returncode != 0:
        if _is_api_not_found(result):
            return None
        raise PublishError("Unable to inspect latest GitHub release")
    release = parse_json(result.stdout, "Latest release")
    tag_name = release.get("tag_name")
    require(isinstance(tag_name, str) and tag_name, "Latest release metadata lacks tag_name")
    return tag_name


def list_all_releases():
    """Returns every release object (published and draft) across all REST pages."""
    result = gh_api("--paginate", "--slurp", "repos/" + REPOSITORY + "/releases?per_page=100")
    require(result.returncode == 0, "Unable to list GitHub releases")
    payload = parse_json_any(result.stdout, "GitHub releases list")
    require(isinstance(payload, list), "GitHub releases list must be a JSON array")
    releases = []
    for item in payload:
        if isinstance(item, list):
            for entry in item:
                require(isinstance(entry, dict), "GitHub release entry must be a JSON object")
                releases.append(entry)
        elif isinstance(item, dict):
            releases.append(item)
        else:
            raise PublishError("GitHub releases list contains an invalid entry")
    return releases


def select_prunable_releases(releases, track, keep, current_tag, latest_tag=None):
    """Pure retention selector for one prerelease track.
    Returns (published_tags_to_delete, orphaned_draft_ids_to_delete)."""
    require(track in mobile.PRERELEASE_TRACKS, "Unsupported prerelease track")
    require(type(keep) is int and keep >= 1, "Retention count must be a positive integer")
    try:
        mobile.parse_release_tag(current_tag, track=track)
    except mobile.MobileError as error:
        raise PublishError(str(error)) from None

    all_published_tags = {
        entry["tag_name"]
        for entry in releases
        if isinstance(entry, dict) and entry.get("draft") is False and isinstance(entry.get("tag_name"), str)
    }

    published = []
    draft_ids = set()
    for entry in releases:
        if not isinstance(entry, dict):
            continue
        tag_name = entry.get("tag_name")
        if not isinstance(tag_name, str) or entry.get("prerelease") is not True:
            continue
        if latest_tag is not None and tag_name == latest_tag:
            continue
        try:
            version, _ = mobile.parse_release_tag(tag_name, track=track)
            _, _, yyyymmdd, run_number = mobile.parse_prerelease_version(version, track=track)
        except mobile.MobileError:
            continue
        draft = entry.get("draft")
        if draft is False:
            timestamp = entry.get("published_at") or entry.get("created_at") or ""
            published.append((yyyymmdd, run_number, str(timestamp), tag_name))
        elif draft is True:
            # Never delete a draft sharing current_tag or any published release's tag_name;
            # duplicate drafts left by probe lag stay skipped while their published twin exists
            # and are cleaned up once that twin ages out.
            release_id = entry.get("id")
            if (tag_name != current_tag and tag_name not in all_published_tags
                    and type(release_id) is int and release_id > 0):
                draft_ids.add(release_id)

    published_tags = {item[3] for item in published}
    if current_tag not in published_tags:
        # Stale rerun of an already-pruned (or absent) release: do not prune newer releases.
        return [], []

    published.sort(reverse=True)
    kept = {item[3] for item in published[:keep]}
    published_to_delete = [item[3] for item in published if item[3] not in kept]
    return published_to_delete, sorted(draft_ids)


def _check_prerelease_env(track, tag):
    require(track in mobile.PRERELEASE_TRACKS, "Unsupported prerelease track")
    event = os.environ.get("GITHUB_EVENT_NAME", "")
    require(event in ("push", "workflow_dispatch"), "Prerelease publication requires push or workflow_dispatch")
    require(os.environ.get("GITHUB_REF_TYPE") == "branch", "Prerelease publication must run from a branch, not a tag")
    if event == "push":
        require(os.environ.get("GITHUB_REF") == "refs/heads/" + track,
                "Prerelease push publication must run from the " + track + " branch")
    require(os.environ.get("GITHUB_REPOSITORY") == REPOSITORY, "Unexpected release repository")
    require(os.environ.get("GITHUB_TOKEN"), "GITHUB_TOKEN is required")
    try:
        version, _ = mobile.parse_release_tag(tag, track=track)
    except mobile.MobileError as error:
        raise PublishError(str(error)) from None
    return version


def publish_prerelease(track, tag, root=None):
    root = Path(__file__).resolve().parents[2] if root is None else Path(root)
    version = _check_prerelease_env(track, tag)
    commit = os.environ.get("GITHUB_SHA", "")
    require(SHA_PATTERN.fullmatch(commit), "Invalid release source commit")
    try:
        head = run_cmd(["git", "rev-parse", "HEAD"], cwd=root).strip()
    except Exception:
        raise PublishError("Unable to verify checked-out commit") from None
    require(head == commit, "CI source commit differs from checked-out source")

    desktop_targets = desktop_targets_for(track)
    files = load_candidates(root, tag, commit, version=version, desktop=True, desktop_targets=desktop_targets)
    expected_names = {name for name, _ in files}

    existing_tag_commit = remote_tag_commit(tag)
    require(existing_tag_commit is None or existing_tag_commit == commit,
            "Remote git tag already points to a different commit")

    probe = gh_run("release", "view", tag, "--json", PRERELEASE_VIEW_FIELDS)
    release_exists = False
    is_draft = True
    existing = set()
    if probe.returncode == 0:
        release_exists = True
        release = parse_json(probe.stdout, "Existing prerelease")
        require(release.get("isPrerelease") is True, "Existing release is not a prerelease")
        is_draft = release.get("isDraft")
        require(type(is_draft) is bool, "Existing prerelease draft state is invalid")
        target_commitish = release.get("targetCommitish")
        require(not target_commitish or target_commitish == commit, "Existing prerelease targets a different commit")
        assets = release.get("assets")
        require(isinstance(assets, list), "Existing release assets are invalid")
        names = [asset.get("name") for asset in assets if isinstance(asset, dict)]
        existing = set(names)
        require(len(names) == len(assets) and len(existing) == len(names), "Existing release asset names are invalid")
        require(existing <= expected_names, "Existing release has unexpected assets")
        if not is_draft:
            require(existing == expected_names, "Published prerelease is incomplete")
            require(latest_release_tag() != tag, "Existing prerelease is unexpectedly marked latest")
    else:
        require(_is_release_not_found(probe), "Unable to inspect existing prerelease; details withheld")

    server_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    run_url = (server_url + "/" + REPOSITORY + "/actions/runs/" + run_id) if re.fullmatch(r"[0-9]+", run_id) else None
    notes = release_description(desktop_targets, track=track, tag=tag, commit=commit,
                                ref_name=os.environ.get("GITHUB_REF_NAME"), run_url=run_url)
    title = track.capitalize() + " " + version

    with tempfile.TemporaryDirectory() as directory:
        paths = []
        for name, data in files:
            path = Path(directory) / name
            path.write_bytes(data)
            paths.append(str(path))
        downloaded = Path(directory) / "verified"
        downloaded.mkdir()
        if not release_exists:
            create = gh_run("release", "create", tag, "--draft", "--target", commit, "--prerelease",
                            "--latest=false", "--title", title, "--notes", notes, *paths)
            if create.returncode != 0:
                if _is_workflow_scope_denied(create):
                    raise PublishError(
                        "GitHub refused prerelease tag creation (HTTP 403); if workflow files differ "
                        "from the default branch, promote workflow changes to main first"
                    )
                raise PublishError("GitHub prerelease creation failed; details withheld")
        else:
            if existing:
                _gh_retry("release", "download", tag, "--dir", str(downloaded),
                          context="Existing prerelease download")
                for name, data in files:
                    if name in existing:
                        require((downloaded / name).read_bytes() == data, "Immutable release asset conflict: " + name)
            missing = [path for path in paths if Path(path).name not in existing]
            if missing:
                _gh_retry("release", "upload", tag, *missing, context="Prerelease asset upload")
        _gh_retry("release", "download", tag, "--dir", str(downloaded), "--clobber",
                  context="Prerelease verification download")
        for name, data in files:
            require((downloaded / name).read_bytes() == data, "Uploaded asset differs: " + name)

    if not release_exists or is_draft:
        _gh_retry("release", "edit", tag, "--draft=false", "--prerelease", "--latest=false", "--target", commit,
                  context="Prerelease publication")

    verified_commit = None
    for attempt in range(RETRY_ATTEMPTS):
        verified_commit = remote_tag_commit(tag)
        if verified_commit == commit:
            break
        if verified_commit is None and attempt + 1 < RETRY_ATTEMPTS:
            time.sleep(RETRY_DELAY)
            continue
        break
    require(verified_commit == commit, "Published prerelease tag does not resolve to the expected commit")
    require(latest_release_tag() != tag, "Published prerelease unexpectedly became the latest release")
    print("Published and verified prerelease " + tag)


def prune_prereleases(track, tag, keep=10):
    _check_prerelease_env(track, tag)
    require(type(keep) is int and keep >= 1, "Retention count must be a positive integer")
    releases = list_all_releases()
    latest_tag = latest_release_tag()
    published_to_delete, draft_ids_to_delete = select_prunable_releases(
        releases, track, keep, tag, latest_tag=latest_tag
    )
    for old_tag in published_to_delete:
        del_rel = gh_run("release", "delete", old_tag, "--cleanup-tag", "--yes")
        release_gone = del_rel.returncode == 0 or _is_release_not_found(del_rel)
        if not release_gone:
            # gh release delete removes the release before its tag; if it failed on
            # the tag step, the release is already gone and we still clean up the ref.
            check = gh_run("release", "view", old_tag, "--json", "id")
            release_gone = check.returncode != 0 and _is_release_not_found(check)
        require(release_gone, "Unable to delete pruned prerelease; details withheld")
        if remote_tag_commit(old_tag) is not None:
            del_ref = gh_api("-X", "DELETE", "repos/" + REPOSITORY + "/git/refs/tags/" + old_tag)
            require(del_ref.returncode == 0 or _is_ref_missing(del_ref), "Unable to delete pruned release tag")
        print("Pruned prerelease " + old_tag)
    for draft_id in draft_ids_to_delete:
        del_draft = gh_api("-X", "DELETE", "repos/" + REPOSITORY + "/releases/" + str(draft_id))
        require(del_draft.returncode == 0 or _is_api_not_found(del_draft), "Unable to delete orphaned prerelease draft")
        print("Deleted orphaned prerelease draft " + str(draft_id))
    print("Prune complete for " + track + " (kept up to " + str(keep) + ", removed "
          + str(len(published_to_delete)) + " releases and " + str(len(draft_ids_to_delete)) + " drafts)")


def parse_cli(argv):
    if not argv:
        return ("stable",)
    if argv == ["--dry-run"]:
        return ("dry-run",)
    if argv[0] == "prune":
        track = tag = None
        keep = None
        index = 1
        while index < len(argv):
            key = argv[index]
            require(index + 1 < len(argv), "Missing value for " + key)
            value = argv[index + 1]
            if key == "--track" and track is None:
                track = value
            elif key == "--tag" and tag is None:
                tag = value
            elif key == "--keep" and keep is None:
                require(re.fullmatch(r"[1-9][0-9]*", value) is not None, "Invalid --keep value")
                keep = int(value)
            else:
                raise PublishError("Invalid prune arguments")
            index += 2
        require(track is not None and tag is not None, "prune requires --track and --tag")
        return ("prune", track, tag, 10 if keep is None else keep)
    if len(argv) == 4:
        opts = {}
        for index in (0, 2):
            key, value = argv[index], argv[index + 1]
            require(key in ("--track", "--tag") and key not in opts, "Invalid publisher arguments")
            opts[key] = value
        return ("prerelease", opts["--track"], opts["--tag"])
    raise PublishError("Publisher accepts no arguments, --dry-run, --track/--tag, or prune")


def dry_run():
    # Branch pipelines build only the mobile packages; desktop builds are tag-only.
    require(not os.environ.get("GITHUB_REF_TYPE") == "tag", "A tag pipeline publishes; it never dry-runs")
    commit = os.environ.get("GITHUB_SHA", "")
    require(SHA_PATTERN.fullmatch(commit), "Dry run requires the full lowercase source commit SHA")
    files = load_candidates(Path(__file__).resolve().parents[2], None, commit, DRY_RUN_VERSION, desktop=False)
    require(files[-1][0] == "manifest.json", "The completion manifest must be uploaded last")
    for name, data in files:
        print("would publish release asset " + DRY_RUN_VERSION + "/" + name + "  sha256 "
              + hashlib.sha256(data).hexdigest() + "  " + str(len(data)) + " bytes")
    print("Dry run: every mobile candidate passed the publisher's checks; nothing was uploaded")


def main():
    parsed = parse_cli(sys.argv[1:])
    if parsed[0] == "dry-run":
        return dry_run()
    if parsed[0] == "prerelease":
        return publish_prerelease(parsed[1], parsed[2])
    if parsed[0] == "prune":
        return prune_prereleases(parsed[1], parsed[2], keep=parsed[3])
    require(os.environ.get("GITHUB_EVENT_NAME") == "push" and os.environ.get("GITHUB_REF_TYPE") == "tag", "Publication requires a tagged push")
    require(os.environ.get("GITHUB_REPOSITORY") == REPOSITORY, "Unexpected release repository")
    tag = os.environ.get("GITHUB_REF_NAME", "")
    commit = os.environ.get("GITHUB_SHA", "")
    try:
        version, _ = mobile.parse_release_tag(tag, track=None)
    except mobile.MobileError:
        raise PublishError("Invalid release identity") from None
    require(SHA_PATTERN.fullmatch(commit), "Invalid release identity")
    require(os.environ.get("GITHUB_TOKEN"), "GITHUB_TOKEN is required")
    files = load_candidates(Path(__file__).resolve().parents[2], tag, commit, version=version)
    # A draft keeps partial uploads out of the public download namespace.
    probe = subprocess.run(["gh", "release", "view", tag, "--repo", REPOSITORY, "--json", "isDraft,assets"], capture_output=True)
    existing = set()
    if probe.returncode == 0:
        release = parse_json(probe.stdout, "Existing release")
        assets = release.get("assets")
        require(isinstance(assets, list), "Existing release assets are invalid")
        names = [asset.get("name") for asset in assets if isinstance(asset, dict)]
        existing = set(names)
        require(len(names) == len(assets) and len(existing) == len(names), "Existing release asset names are invalid")
        require(existing <= {name for name, _ in files}, "Existing release has unexpected assets")
        if not release.get("isDraft"):
            require(existing == {name for name, _ in files}, "Published release is incomplete")
    else:
        args = ["release", "create", tag, "--draft", "--verify-tag", "--target", commit, "--title", tag, "--notes", RELEASE_DESCRIPTION]
        if "-" in tag.split("+", 1)[0]:
            args.append("--prerelease")
        gh(*args)
    with tempfile.TemporaryDirectory() as directory:
        paths = []
        for name, data in files:
            path = Path(directory) / name
            path.write_bytes(data)
            paths.append(str(path))
        downloaded = Path(directory) / "verified"
        downloaded.mkdir()
        if existing:
            gh("release", "download", tag, "--dir", str(downloaded))
            for name, data in files:
                if name in existing:
                    require((downloaded / name).read_bytes() == data, "Immutable release asset conflict: " + name)
        missing = [path for path in paths if Path(path).name not in existing]
        if missing:
            gh("release", "upload", tag, *missing)
        gh("release", "download", tag, "--dir", str(downloaded), "--clobber")
        for name, data in files:
            require((downloaded / name).read_bytes() == data, "Uploaded asset differs: " + name)
    gh("release", "edit", tag, "--draft=false")
    print("Published and verified " + tag)


if __name__ == "__main__":
    try:
        main()
    except (PublishError, mobile.MobileError) as error:
        print("Publication failed: " + str(error), file=sys.stderr)
        sys.exit(1)
    except Exception:
        # Never emit traceback/HTTP response details: they may contain credentials.
        print("Publication failed: unexpected error (details withheld)", file=sys.stderr)
        sys.exit(1)
