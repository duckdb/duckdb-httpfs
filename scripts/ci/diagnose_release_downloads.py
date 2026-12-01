#!/usr/bin/env python3
"""Compare GitHub release downloads with fresh redirects, without executing downloaded files."""

import argparse
import base64
import datetime
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, urlsplit, urlunsplit
import uuid


HEADERS = {
    "age",
    "cache-control",
    "content-length",
    "content-type",
    "date",
    "expires",
    "retry-after",
    "server",
    "vary",
    "via",
    "x-cache",
    "x-cache-hits",
    "x-github-request-id",
    "x-served-by",
    "x-timer",
}
METRICS = (
    "http_code",
    "http_version",
    "num_redirects",
    "remote_ip",
    "size_download",
    "ssl_verify_result",
    "time_appconnect",
    "time_connect",
    "time_namelookup",
    "time_starttransfer",
    "time_total",
)


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def public_url(url):
    try:
        parts = urlsplit(url)
        return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, "", ""))
    except ValueError:
        return "[invalid URL]"


def redact(text):
    text = re.sub(r"https?://[^\s<>\"']+", lambda match: public_url(match.group()), text)
    text = re.sub(r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", "[REDACTED JWT]", text)
    return re.sub(
        r"(?i)(\b(?:jwt|sig|signature|token|access_token)(?:\s*=\s*|[\"']\s*:\s*)[\"']?)[^\s&<>\"']+",
        r"\1[REDACTED]",
        text,
    )


def jwt_times(url):
    # These claims are diagnostic timestamps, not verified authentication data.
    try:
        token = parse_qs(urlsplit(url).query)["jwt"][0]
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        if not isinstance(claims, dict):
            return {}
        return {
            name: datetime.datetime.fromtimestamp(claims[name], datetime.timezone.utc).isoformat()
            for name in ("iat", "nbf", "exp")
            if isinstance(claims.get(name), (int, float))
        }
    except (KeyError, IndexError, ValueError, TypeError, OverflowError, OSError):
        return {}


def response_headers(text):
    responses = []
    for line in text.splitlines():
        if line.startswith("HTTP/"):
            responses.append({"status_line": redact(line), "headers": {}})
        elif responses and ":" in line:
            name, value = line.split(":", 1)
            name, value = name.lower(), value.strip()
            if name == "location":
                responses[-1]["redirect_url"] = public_url(value)
                responses[-1]["unverified_jwt_times"] = jwt_times(value)
            elif name in HEADERS or name.startswith("x-ratelimit-"):
                responses[-1]["headers"][name] = redact(value)
    return responses


def probe(curl, url, variant, attempt):
    request_url = url
    if variant == "cache-busted":
        parts = urlsplit(url)
        query = parts.query + ("&" if parts.query else "") + "ci_probe=" + uuid.uuid4().hex
        request_url = urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))
    record = {"type": "probe", "url": public_url(url), "variant": variant, "attempt": attempt, "started_at": utc_now()}
    with tempfile.TemporaryDirectory(prefix="release-probe-") as directory:
        headers = Path(directory) / "headers"
        body = Path(directory) / "body"
        command = [
            curl,
            "--disable",
            "--silent",
            "--show-error",
            "--location",
            "--max-redirs",
            "5",
            "--proto",
            "=http,https",
            "--proto-redir",
            "=http,https",
            "--fail-with-body",
            "--retry",
            "0",
            "--connect-timeout",
            "10",
            "--max-time",
            "30",
            "--max-filesize",
            "16777216",
            "--dump-header",
            str(headers),
            "--output",
            str(body),
            "--write-out",
            "%{json}",
            request_url,
        ]
        try:
            result = subprocess.run(
                command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=40
            )
            record["curl_exit_code"] = result.returncode
            record["curl_error"] = redact(result.stderr)
            try:
                metrics = json.loads(result.stdout)
                record.update({name: metrics.get(name) for name in METRICS})
                record["effective_url"] = public_url(metrics.get("url_effective", request_url))
            except (ValueError, TypeError):
                record["metadata_error"] = "curl did not return valid JSON transfer metadata"
        except subprocess.TimeoutExpired:
            record["curl_exit_code"] = None
            record["curl_error"] = "probe exceeded its 40-second wall-clock limit"
        record["finished_at"] = utc_now()
        record["responses"] = (
            response_headers(headers.read_text(encoding="utf-8", errors="replace")) if headers.exists() else []
        )
        record["body_bytes"] = body.stat().st_size if body.exists() else 0
        record["ok"] = record["curl_exit_code"] == 0 and record.get("http_code") == 200
        if not record["ok"] and body.exists():
            with body.open("rb") as source:
                record["error_body_excerpt"] = redact(source.read(8192).decode("utf-8", errors="replace"))[:2048]
    return record


def default_urls():
    vcpkg = "vcpkg.exe" if sys.platform == "win32" else "vcpkg-glibc"
    return [
        f"https://github.com/microsoft/vcpkg-tool/releases/download/2026-05-27/{vcpkg}",
        "https://github.com/ccache/ccache/releases/download/v4.13.3/ccache-4.13.3-windows-x86_64.zip",
        "https://github.com/ninja-build/ninja/releases/download/v1.13.2/ninja-linux.zip",
        "https://github.com/duckdb/duckdb-data/releases/download/v1.0/job_role_type.parquet",
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("download-diagnostics.jsonl"))
    parser.add_argument("--attempts", type=int, choices=range(1, 6), default=3)
    parser.add_argument("--url", action="append", help="Override the default targets, may be repeated")
    args = parser.parse_args()
    curl = shutil.which("curl")
    if not curl:
        parser.error("curl is not available")
    failures = 0
    totals = {variant: {"passed": 0, "failed": 0} for variant in ("original", "cache-busted")}
    with args.output.open("w", encoding="utf-8") as output:

        def emit(record):
            line = json.dumps(record, ensure_ascii=True)
            print(line, flush=True)
            output.write(line + "\n")
            output.flush()

        version = subprocess.run([curl, "--disable", "--version"], capture_output=True, text=True, timeout=10)
        emit(
            {
                "type": "environment",
                "utc": utc_now(),
                "platform": sys.platform,
                "os_version": platform.platform(),
                "runner": os.environ.get("DIAGNOSTIC_RUNNER_LABEL"),
                "curl_path": curl,
                "curl_version": redact(version.stdout),
                "curl_config_files": "disabled for these probes",
                "proxy_env_present": sorted(
                    name
                    for name in os.environ
                    if name.lower() in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")
                ),
                "tls_env_present": sorted(
                    name for name in os.environ if name in ("CURL_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR")
                ),
                "attempts": args.attempts,
            }
        )
        for attempt in range(1, args.attempts + 1):
            for url in args.url or default_urls():
                variants = ("original", "cache-busted") if attempt % 2 else ("cache-busted", "original")
                for variant in variants:
                    record = probe(curl, url, variant, attempt)
                    emit(record)
                    totals[variant]["passed" if record["ok"] else "failed"] += 1
                    failures += not record["ok"]
                time.sleep(1)
        emit({"type": "summary", "totals": totals, "failed_downloads": failures})
    return int(failures > 0)


if __name__ == "__main__":
    sys.exit(main())
