"""Discovery keeps an image only when its registry has the digest that is running.

docs/design/host-built-images.md, step 2. The registry answers come from real requests to the
local server in tests/test_scan_failure.py, or a closed port.
"""

from __future__ import annotations

import asyncio
from urllib.error import HTTPError, URLError

import pytest

from src.config import get_settings
from src.db.connection import get_session
from src.scan import records, runtime_discovery
from src.scan.image_identity import parse_image_reference
from src.scan.registry import has_manifest
from src.scan.runtime_discovery import Classified, classify, running_digests
from tests.test_scan_failure import _closed_port, registry  # noqa: F401 - the fixture

RUNNING = "sha256:" + "c" * 64


def _has(reference: str) -> bool:
    return has_manifest(parse_image_reference(reference), RUNNING, scheme="http")


def test_has_manifest_asks_for_the_digest(registry):  # noqa: F811
    assert _has(f"{registry}/200/app:1") is True
    with pytest.raises(HTTPError) as missing:
        _has(f"{registry}/404/app:1")
    assert missing.value.code == 404
    with pytest.raises(PermissionError):
        _has(f"{registry}/401/app:1")
    with pytest.raises(URLError):
        _has(f"127.0.0.1:{_closed_port()}/app:1")
    with pytest.raises(ValueError):
        has_manifest(parse_image_reference(f"{registry}/200/app:1"), "latest", scheme="http")


def test_in_registry_against_a_real_registry(registry, monkeypatch):  # noqa: F811
    monkeypatch.setenv("LOCAL_REGISTRY_HOST", registry)
    monkeypatch.setenv("REGISTRY_INSECURE", "true")
    assert runtime_discovery.in_registry(f"{registry}/200/app:1", [RUNNING]) is True
    assert runtime_discovery.in_registry(f"{registry}/404/app:1", [RUNNING]) is False
    assert runtime_discovery.in_registry(f"{registry}/401/app:1", [RUNNING]) is False
    assert runtime_discovery.in_registry(f"{registry}/503/app:1", [RUNNING]) is None
    assert runtime_discovery.in_registry(f"127.0.0.1:{_closed_port()}/app:1", [RUNNING]) is None


def test_only_the_image_s_own_repository_digests_count():
    entries = [f"redis@{RUNNING}", f"docker.io/library/redis@{RUNNING}", "mirror.example/redis@sha256:" + "d" * 64]
    assert running_digests("redis:7-alpine", entries) == [RUNNING]
    assert running_digests("registry:5000/shop/api:1", [f"registry:5000/shop/api@{RUNNING}", f"api@{RUNNING}"]) == [
        RUNNING
    ]
    assert running_digests("myapp:dev", [f"redis@{RUNNING}", "not a reference"]) == []


def _digests_of(table):
    async def repo_digests(image):
        return table.get(image)

    return repo_digests


def test_a_pushed_build_is_scannable_and_an_unpushed_one_isn_t(registry, monkeypatch):  # noqa: F811
    monkeypatch.setenv("LOCAL_REGISTRY_HOST", registry)
    monkeypatch.setenv("REGISTRY_INSECURE", "true")
    pushed, unpushed = f"{registry}/200/app:1", f"{registry}/404/app:1"
    table = {pushed: [f"{registry}/200/app@{RUNNING}"], unpushed: [f"{registry}/404/app@{RUNNING}"]}
    result = asyncio.run(
        classify([pushed, unpushed], _digests_of(table), runtime_discovery.in_registry, runtime_discovery.known_digests)
    )
    assert result == Classified(scannable=[pushed], local_only=1)


def test_the_2026_11_27_case_a_scanned_host_build_with_docker_hub_unanswered_isn_t_queued(monkeypatch):
    """The worker's own image had a completed scan by tag, and Docker Hub didn't answer the check."""
    image = "scrutineering-celery-worker:latest"
    with get_session() as session:
        scan = records.create_pending_scan(session, image)
        scan.status = "completed"  # read from the host's Docker, so no registry digest was recorded

    def unanswered(reference, digests):
        return None

    table = {image: [f"scrutineering-celery-worker@{RUNNING}"]}
    result = asyncio.run(classify([image], _digests_of(table), unanswered, runtime_discovery.known_digests))
    assert result == Classified(unverified=1)

    queued = []

    async def collect():
        return [{"image": image}], result, None

    monkeypatch.setattr(runtime_discovery, "save_status", lambda status, url: None)
    status = runtime_discovery.run_discovery(
        get_settings({"SCAN_RUNTIME_DISCOVERY_ENABLED": "true"}), queue=queued.append, collect=collect
    )
    assert queued == [] and status["unverified"] == 1 and status["running_images"] == 0


def test_has_manifest_asks_by_digest_not_by_tag():
    asked = []

    class Response:
        headers = {"Docker-Content-Digest": RUNNING}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def opener(request, timeout):
        asked.append((request.get_method(), request.full_url))
        return Response()

    assert has_manifest(parse_image_reference("registry.example/team/app:1.0"), RUNNING, opener=opener)
    assert asked == [("HEAD", f"https://registry.example/v2/team/app/manifests/{RUNNING}")]
