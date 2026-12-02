"""Run the pinned OpenCodeReview CLI against an isolated two-commit snapshot."""

import hashlib
from http.client import HTTPException
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import time
from urllib.request import Request, urlopen


VERSION = "v1.14.7"
LINUX_RELEASES = {
    "x86_64": ("amd64", "fbf27b38d4f1afa68fa9a30d001dfa18131edcd315b64d08ef332c6ae8732c99"),
    "aarch64": ("arm64", "21e93ecf62633b13826ed52854b0531c1273cf9b18d8cda75a09840221717fdd"),
}
RELEASE_ROOT = "https://github.com/alibaba/open-code-review/releases/download"
SNAPSHOT_BYTES = 1024 * 1024
MAX_RELEASE_BYTES = 96 * 1024 * 1024
MAX_TRACE_LINE = 2 * 1024 * 1024
MAX_TRACE_BYTES = 48 * 1024 * 1024
PASSTHROUGH = ("PATH", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy")


def binary(root, api):
    if platform.system() != "Linux" or platform.machine() not in LINUX_RELEASES:
        raise api.ReviewError("The ocr gate requires a Linux x86_64 or arm64 runner.")
    arch, expected = LINUX_RELEASES[platform.machine()]
    destination = root / "ocr"
    supplied = os.environ.get("AI_GATES_OCR_BINARY")
    digest = hashlib.sha256()
    deadline = time.monotonic() + 90
    try:
        url = f"{RELEASE_ROOT}/{VERSION}/opencodereview-linux-{arch}"
        source = Path(supplied).open("rb") if supplied else urlopen(
            Request(url, headers={"User-Agent": "ai-ci-gates"}), timeout=35)
        with source, destination.open("xb") as target:
            size = 0
            while chunk := source.read1(1024 * 1024):
                if time.monotonic() > deadline:
                    raise api.ReviewError("Timed out obtaining the pinned OpenCodeReview binary.")
                size += len(chunk)
                if size > MAX_RELEASE_BYTES:
                    raise api.ReviewError("The OpenCodeReview binary exceeds the release size limit.")
                digest.update(chunk)
                target.write(chunk)
    except (OSError, HTTPException) as exc:
        raise api.ReviewError("Could not obtain the pinned OpenCodeReview binary.") from exc
    if digest.hexdigest() != expected:
        raise api.ReviewError("The OpenCodeReview release checksum did not match.")
    destination.chmod(0o700)
    return destination


def git_snapshot(snapshot, env, *args, data=None):
    result = subprocess.run(["git", "-C", str(snapshot), *args], env=env, input=data,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=20)
    return result.stdout.strip()


def build_snapshot(api, args, base, files, snapshot, env, key):
    """Import byte-identical scoped blobs without checking out either commit."""
    snapshot.mkdir()
    git_snapshot(snapshot, env, "init", "--quiet", "--template=", "--initial-branch=review")
    parent = ()
    revisions = []
    excluded = []
    scoped = []
    for file in files:
        path = file["path"]
        parts = path.split("/")
        if any(part.casefold() in ("", ".", "..", ".git") for part in parts) or "\\" in path:
            raise api.ManualReview("A path cannot be safely represented in the OpenCodeReview snapshot.")
        if (any(part.casefold() == ".opencodereview" for part in parts)
                or not {file["old_mode"], file["new_mode"]} <= {"000000", "100644", "100755"}):
            excluded.append({"path": path, "reason": "configuration_or_non_regular_file"})
        else:
            scoped.append(file)
    budget = SNAPSHOT_BYTES
    for revision, mode_key in ((base, "old_mode"), (args.head, "new_mode")):
        git_snapshot(snapshot, env, "read-tree", "--empty")
        entries = []
        for file in scoped:
            mode = file[mode_key]
            if mode == "000000":
                continue
            path = file["path"]
            blob = api.git(args.repo, "cat-file", "blob", f"{revision}:{path}", limit=budget)
            api.verify_safe_text(blob.decode("utf-8"), key)
            budget -= len(blob)
            oid = git_snapshot(snapshot, env, "hash-object", "-w", "--stdin", data=blob)
            entries.append(mode.encode("ascii") + b" " + oid + b"\t" + path.encode("utf-8") + b"\0")
        git_snapshot(snapshot, env, "update-index", "-z", "--index-info", data=b"".join(entries))
        tree = git_snapshot(snapshot, env, "write-tree").decode("ascii")
        commit = git_snapshot(snapshot, env, "commit-tree", tree, *parent, "-m", "Review snapshot").decode("ascii")
        revisions.append(commit)
        parent = ("-p", commit)
    git_snapshot(snapshot, env, "update-ref", "HEAD", revisions[-1])
    (snapshot / ".git" / "index").unlink()
    return revisions, excluded


def trace_content(api, value, key):
    if isinstance(value, str):
        api.verify_safe_text(value, key)
        value.encode("utf-8")
    elif isinstance(value, list):
        for item in value:
            trace_content(api, item, key)
    elif isinstance(value, dict):
        for name, item in value.items():
            trace_content(api, name, key)
            trace_content(api, item, key)


def add_content(api, fields, name, value, key):
    if value is None:
        return
    try:
        trace_content(api, value, key)
    except (api.ManualReview, RecursionError, UnicodeError):
        fields["content_omitted"] = "sensitive_or_unsupported_text"
    else:
        fields[name] = value


def trace_calls(api, state, log, key, model):
    full = os.environ.get("AI_GATES_LLM_TRACE_CONTENT") == "true"
    count = accepted = 0
    remaining = MAX_TRACE_BYTES
    for path in (state / "raw").glob("*/*.jsonl"):
        with path.open("rb") as stream:
            while line := stream.readline(min(remaining, MAX_TRACE_LINE) + 1):
                if len(line) > min(remaining, MAX_TRACE_LINE):
                    raise api.ReviewError("The OpenCodeReview LLM trace exceeds its artifact budget.")
                remaining -= len(line)
                entry = api.read_json(line)
                count += 1
                request, response = entry.get("request_body"), entry.get("response_body")
                status = entry.get("status_code")
                success = (type(status) is int and 200 <= status < 300 and isinstance(response, dict)
                           and isinstance(response.get("choices"), list) and bool(response["choices"]))
                accepted += success
                fields = {"engine": "ocr", "phase": api.provider_label(entry.get("task_type"), key) or "ocr_review",
                          "attempt_id": api.provider_label(entry.get("request_id"), key),
                          "requested_model": model}
                if file_path := entry.get("file_path"):
                    add_content(api, fields, "file", file_path, key)
                request_event = {**fields, "endpoint": api.DEEPSEEK_URL}
                if full and isinstance(request, dict):
                    add_content(api, request_event, "messages", request.get("messages"), key)
                api.record_llm_event(log, "request", **request_event)
                response_event = {**fields, **api.completion_metadata(response, key),
                                  "outcome": "accepted" if success else "api_error"}
                if type(status) is int:
                    response_event["http_status"] = status
                if type(entry.get("duration_ms")) is int:
                    response_event["elapsed_ms"] = entry["duration_ms"]
                if full and success:
                    add_content(api, response_event, "response_body", response, key)
                api.record_llm_event(log, "response", **response_event)
    return count, accepted


def native_assessment(api, payload, report, locations, skipped, key):
    manifest = payload["manifest"]
    if manifest["schema_version"] != "ocr.run-manifest/v1":
        raise api.ReviewError("OpenCodeReview returned an unsupported coverage manifest.")
    status = manifest["terminal_state"]
    if status not in ("complete", "skipped", "partial", "failed"):
        raise api.ReviewError("OpenCodeReview returned an unexpected coverage state.")
    coverage = manifest["coverage"]
    completed = {item["path"] for item in coverage["completed"]}
    selected = {item["path"] for item in coverage["selected"]}
    excluded = [*skipped, *(
        {"path": item["path"], "reason": api.provider_label(item["exclude_reason"], key) or "native_exclusion"}
        for item in coverage["excluded"])]
    excluded_paths = {item["path"] for item in excluded}
    # The scoped diff disables rename detection. OCR reports the same pair as one item.
    rename_sources = {item["old_path"] for item in [*coverage["selected"], *coverage["excluded"]]
                      if item.get("old_path")}
    if (selected | excluded_paths | rename_sources != locations.keys() or selected & excluded_paths
            or not completed <= selected):
        raise api.ReviewError("OpenCodeReview coverage did not match the scoped Git paths.")
    report["ocr"].update(status=status, completed_paths=len(completed), excluded_paths=excluded,
                         session_id=api.provider_label(payload.get("session_id"), key))
    if status == "skipped" and not selected:
        return None
    if status != "complete" or not completed or selected != completed:
        raise api.ReviewError("OpenCodeReview did not complete all selected files.")
    if not report["ocr"]["accepted_requests"]:
        raise api.ReviewError("OpenCodeReview reported coverage without a recorded DeepSeek response.")

    findings = []
    comments = payload["comments"]
    for item in [] if comments is None else comments:
        path, start, end = item["path"], item["start_line"], item["end_line"]
        if type(start) is not int or type(end) is not int or path not in completed or not 1 <= start <= end:
            continue
        # Native comments are positioned on the new side of this range review.
        lines = [line for side, line in locations[path] if side == "head" and start <= line <= end]
        if not lines:
            continue
        content = item["content"]
        suggestion = item.get("suggestion_code") or "Address the behavior described in the finding."
        for value in (content, suggestion):
            api.verify_safe_text(value, key)
        detail = " ".join(content.split())
        severity = item.get("severity") or "low"
        findings.append({"path": path, "side": "head", "line": min(lines), "severity": severity,
                         "confidence": "high" if severity in ("high", "critical") else "medium",
                         "title": detail.split(". ", 1)[0][:140], "detail": detail[:500],
                         "recommendation": " ".join(suggestion.split())[:400]})
    findings.sort(key=lambda item: api.SEVERITIES.index(item["severity"]), reverse=True)
    retained = findings[:api.MAX_REPORT_ITEMS]
    report["ocr"].update(native_comments=len(comments or []), anchored_comments=len(findings))
    summary = (f"OpenCodeReview reviewed {len(completed)} file(s) and reported "
               f"{len(retained)} finding(s) anchored to changed lines.")
    return api.validate_findings({"summary": summary, "findings": retained}, locations, key)


def review(api, args, report, base, files, locations, context, key, log):
    report["ocr"] = {"version": VERSION, "status": "incomplete", "completed_paths": 0, "excluded_paths": []}
    api.LOG.info("Starting OpenCodeReview %s", VERSION)
    with tempfile.TemporaryDirectory(prefix="ai-ci-ocr-") as temporary:
        root = Path(temporary).resolve()
        snapshot, state = root / "snapshot", root / "state"
        env = {name: os.environ[name] for name in PASSTHROUGH if name in os.environ}
        env.update(LANG="C.UTF-8", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_ATTR_NOSYSTEM="1",
                   GIT_AUTHOR_NAME="CI review", GIT_AUTHOR_EMAIL="ci@review.invalid",
                   GIT_COMMITTER_NAME="CI review", GIT_COMMITTER_EMAIL="ci@review.invalid",
                   OCR_HOME=str(state), OCR_RAW_LOGGING="1", OCR_LLM_TIMEOUT="45")
        try:
            (old, new), skipped = build_snapshot(api, args, base, files, snapshot, env, key)
        except subprocess.SubprocessError as exc:
            raise api.ReviewError("Could not create the isolated OpenCodeReview Git snapshot.") from exc
        executable = binary(root, api)
        state.mkdir()
        # The built-in DeepSeek provider reads its key from the process environment.
        # Disable thinking for tool-call compatibility across the supported models.
        config = {"provider": "deepseek", "providers": {"deepseek": {
            "extra_body": {"thinking": {"type": "disabled"}}}}}
        (state / "config.json").write_text(json.dumps(config), encoding="utf-8")
        output = root / "review.json"
        command = [str(executable), "review", "--repo", str(snapshot), "--from", old, "--to", new,
                   "--provider", "deepseek", "--model", args.model, "--format", "json", "--audience", "agent",
                   "--output", str(output), "--concurrency", "3", "--timeout", "2",
                   "--max-tokens", "16000", "--max-tokens-budget", "120000"]
        if context:
            background = root / "context.md"
            background.write_text(context, encoding="utf-8")
            command += ["--background-file", str(background)]
        started = time.monotonic()
        try:
            result = subprocess.run(command, cwd=snapshot, env={**env, "DEEPSEEK_API_KEY": key},
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=310)
        except (OSError, subprocess.SubprocessError) as exc:
            raise api.ReviewError("OpenCodeReview could not start or reached its job timeout.") from exc
        finally:
            try:
                calls, accepted = trace_calls(api, state, log, key, args.model)
            except (OSError, TypeError, ValueError, RecursionError) as exc:
                raise api.ReviewError("Could not read the OpenCodeReview LLM trace.") from exc
            report["ocr"].update(http_attempts=calls, accepted_requests=accepted,
                                 elapsed_ms=round((time.monotonic() - started) * 1000))
        api.LOG.info("OpenCodeReview finished with exit %d, %d DeepSeek HTTP attempt(s), %d accepted",
                     result.returncode, calls, accepted)
        try:
            with output.open("rb") as stream:
                raw = stream.read(SNAPSHOT_BYTES + 1)
            if len(raw) > SNAPSHOT_BYTES:
                raise api.ReviewError("OpenCodeReview JSON exceeds the report budget.")
            assessment = native_assessment(api, api.read_json(raw), report, locations, skipped, key)
        except (OSError, KeyError, TypeError, ValueError, RecursionError) as exc:
            raise api.ReviewError(f"OpenCodeReview did not produce a valid report (exit {result.returncode}).") from exc
        if result.returncode != 0:
            raise api.ReviewError(f"OpenCodeReview exited with an error (exit {result.returncode}).")
        return assessment
