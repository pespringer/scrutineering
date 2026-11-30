#!/usr/bin/env python3
"""Live golden path against the running Compose stack (make up), with real scanners.

Scan half: build fixtures/images/vulnerable-node, push it to the local registry,
scan it through the dashboard API, and check the targeted lodash finding. A scan of a tag
that doesn't exist must fail and say so in its first line.

Remediation half: connect the image to a git copy of its source under
.local/remediation-sources, propose the lodash fix, approve and execute it (the
worker patches the source with npm, builds the candidate on buildkitd, runs the
source's test command inside it, and scans it), find the candidate in the registry catalog, check what may be deleted,
then publish it as the image's tag, rescan, and expect the remediation to complete. Needs
REMEDIATION_EXECUTION_ENABLED=true.

Deployments: before the fix, a container runs the fixture image (tagged locally under the name
the stack scans). After the fix completes, discovery must show it stale and the remediation
"0 of 1" on the fixed build; recreated from the new tag, "1 of 1". Skipped when discovery is off.

Then: a test notification when a channel is configured, and two runtime discovery runs in the
worker (the stack's own pulled images are found and scanned once; images built here are skipped).
After the fix, an on-demand report for this week must list it and verify with openssl, and a
compliance export of today must hold its evidence, with every file matching the signed manifest, and
the audit log's hash chain must verify.

Environment: E2E_DASHBOARD_URL (default http://localhost:3001),
E2E_PUSH_HOST (localhost:5000), E2E_SCAN_HOST (registry:5000), E2E_TIMEOUT_SECONDS (900).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = os.environ.get("E2E_DASHBOARD_URL", "http://localhost:3001").rstrip("/")
PUSH_HOST = os.environ.get("E2E_PUSH_HOST", "localhost:5000")
SCAN_HOST = os.environ.get("E2E_SCAN_HOST", "registry:5000")
TIMEOUT = int(os.environ.get("E2E_TIMEOUT_SECONDS", "900"))
REPO = "fixtures/vulnerable-node:e2e"
TARGET_CVE, TARGET_PACKAGE, FIXED = "CVE-2021-23337", "lodash", "4.17.21"
# Runs inside the candidate image: the patched lodash is the one installed.
TEST_COMMAND = ["node", "-e", f"process.exit(require('lodash/package.json').version === '{FIXED}' ? 0 : 1)"]
# A container of the fixture image, for the deployment checks (docs/design/deployment-observation.md).
DEPLOYED = "e2e-deployed-vulnerable-node"
# An admin's "Build report now": this week so far (src/reports/weekly.py).
REPORT_RUN = (
    "from src.reports.weekly import ON_DEMAND, build, week_start; from src.scan.deployments import utcnow; "
    "now = utcnow(); report = build(ON_DEMAND, week_start(now), now, now); print(report.id if report else '')"
)
# The evidence sweep beat runs every minute (src/remediation/evidence.py).
EVIDENCE_RUN = "from src.remediation.evidence import build_due; print(build_due())"


def step(message: str) -> None:
    print(f"==> {message}", flush=True)


def fail(message: str) -> None:
    print(f"FAIL: {message}", file=sys.stderr)
    sys.exit(1)


def request(method: str, path: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        f"{DASHBOARD}{path}", data=data, method=method, headers={"content-type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            return json.loads(response.read().decode())
    except urllib.error.HTTPError as error:
        fail(f"{method} {path} returned {error.code}: {error.read().decode()[:300]}")
    raise AssertionError("unreachable")


def download(path: str) -> bytes:
    """A file from the dashboard, byte for byte."""
    try:
        with urllib.request.urlopen(f"{DASHBOARD}{path}", timeout=30) as response:
            return response.read()
    except urllib.error.HTTPError as error:
        fail(f"GET {path} returned {error.code}: {error.read().decode()[:300]}")
    raise AssertionError("unreachable")


def verify_with_openssl(name: str, data: bytes, signature_path: str, key_id: str) -> None:
    """Check a signature the way a reviewer would: openssl, the downloaded file and the public PEM, nothing else."""
    import base64
    import tempfile

    if shutil.which("openssl") is None:
        print(f"    {name}: signature not checked, openssl is not installed")
        return
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        (work / "file").write_bytes(data)
        (work / "sig.der").write_bytes(base64.b64decode(download(signature_path)))
        (work / "key.pem").write_bytes(download(f"/api/signing-keys/{key_id.removeprefix('sha256:')}.pem"))
        result = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", "key.pem", "-signature", "sig.der", "file"],
            cwd=work,
            capture_output=True,
            text=True,
        )
    if result.returncode != 0:
        fail(f"{name}: openssl could not verify the signature: {result.stdout.strip()} {result.stderr.strip()}")
    print(f"    {name}: signature verified by openssl ({key_id[:19]}...)")


def wait_for_scan(scan_id: str) -> dict:
    deadline = time.monotonic() + TIMEOUT
    while True:
        scan = request("GET", f"/api/scans/{scan_id}")
        if scan["status"] in {"completed", "partial", "failed", "cancelled"}:
            return scan
        if time.monotonic() > deadline:
            fail(f"scan {scan_id} still {scan['status']} after {TIMEOUT}s")
        time.sleep(3)


def scan_image(image: str) -> dict:
    scan = wait_for_scan(request("POST", "/api/scans", {"image_name": image, "priority": "high"})["scan_id"])
    if scan["status"] != "completed":
        fail(f"scan ended {scan['status']}: {scan.get('error_message')}")
    return scan


def missing_tag_check(image: str) -> None:
    """A failed scan says why in its first line (docs/design/scan-errors.md), from the real scanners."""
    step(f"scan {image}, which doesn't exist")
    scan = wait_for_scan(request("POST", "/api/scans", {"image_name": image, "priority": "high"})["scan_id"])
    lines = (scan.get("error_message") or "").split("\n")
    expected = f"{image} isn't in the registry: no such tag or repository."
    if scan["status"] != "failed" or lines[0] != expected:
        fail(f"a scan of a missing tag ended {scan['status']} with {lines[0]!r}, not {expected!r}")
    if sorted(line.split(":")[0] for line in lines[1:]) != ["grype", "trivy"]:
        fail(f"a failed scan should list each scanner's error after its reason: {lines[1:]}")
    request("POST", "/api/images/bulk-archive", {"ids": [scan["image_id"]]})
    print(f"    failed: {lines[0]}")


def prepare_source() -> str:
    """A fresh git repository of the fixture source, where the worker mounts sources from."""
    name = "vulnerable-node-e2e"
    repository = ROOT / ".local" / "remediation-sources" / name
    shutil.rmtree(repository, ignore_errors=True)
    shutil.copytree(ROOT / "fixtures/images/vulnerable-node", repository)
    for args in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "fixture"]):
        subprocess.run(
            ["git", "-c", "user.name=e2e", "-c", "user.email=e2e@example.invalid", *args], cwd=repository, check=True
        )
    return name


def start_deployed() -> bool:
    """Run a container of the image under the name the stack scans, and let discovery record it."""
    subprocess.run(["docker", "rm", "-f", DEPLOYED], capture_output=True)
    scanned_name = f"{SCAN_HOST}/{REPO}"
    subprocess.run(["docker", "tag", f"{PUSH_HOST}/{REPO}", scanned_name], check=True)
    # The fixture's server prints a line and exits; keep the container up for discovery to see.
    run = ["docker", "run", "-d", "--name", DEPLOYED, "--entrypoint", "sleep", scanned_name, "3600"]
    subprocess.run(run, check=True, stdout=subprocess.DEVNULL)
    status = run_discovery()
    if status["status"] == "disabled":
        print("    skipped: runtime discovery is disabled")
        return False
    if status["status"] != "ok" or not status.get("deployments"):
        fail(f"discovery did not record containers: {status}")
    return True


def deployed_state(image_id: int) -> str:
    containers = request("GET", f"/api/images/{image_id}/deployments")["containers"]
    states = [item["state"] for item in containers if item["name"] == DEPLOYED]
    if len(states) != 1:
        fail(f"{DEPLOYED} is not among the image's containers: {[item['name'] for item in containers]}")
    return states[0]


def deployment_check(remediation_id: int, image_id: int) -> None:
    """The old container is stale and not on the fixed build; recreated from the new tag, it is."""
    run_discovery()
    deployment = request("GET", f"/api/remediations/{remediation_id}").get("deployment")
    if deployed_state(image_id) != "stale" or not deployment or DEPLOYED not in deployment["not_fixed"]:
        fail(f"the container started before the fix should be stale and not fixed: {deployment}")
    print(f"    before recreating: {deployment['fixed']} of {deployment['containers']} on the fixed build; stale")
    subprocess.run(["docker", "rm", "-f", DEPLOYED], check=True, stdout=subprocess.DEVNULL)
    start_deployed()
    deployment = request("GET", f"/api/remediations/{remediation_id}")["deployment"]
    if deployed_state(image_id) != "current" or DEPLOYED in deployment["not_fixed"]:
        fail(f"the recreated container should be current and fixed: {deployment}")
    print(f"    recreated: {deployment['fixed']} of {deployment['containers']} on the fixed build; current")


def report_check(remediation_id: int) -> None:
    """A report built now lists the completed fix, and its signature verifies."""
    result = subprocess.run(
        ["docker", "compose", "exec", "-T", "celery-worker", "python", "-c", REPORT_RUN],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    report_id = result.stdout.strip().splitlines()[-1] if result.stdout.strip() else ""
    if not report_id:
        fail("no report was built")
    report = request("GET", f"/api/reports/{report_id}")
    listed = {item["id"]: item["outcome"] for item in report["document"]["remediations"]}
    if listed.get(remediation_id) != "completed":
        fail(f"the report does not list remediation {remediation_id} as completed: {listed}")
    print(f"    report {report_id}: lists remediation {remediation_id}; {len(listed)} fix(es) this week")
    if not report["signed"]:
        fail("the report is not signed")
    data = download(f"/api/reports/{report_id}/report.json")
    verify_with_openssl("report", data, f"/api/reports/{report_id}/report.json.sig", report["key_id"])


def export_check(remediation_id: int) -> None:
    """A compliance export of today holds the fix's evidence, and its signed manifest covers every file."""
    import hashlib
    import io
    import zipfile
    from datetime import datetime, timezone

    today = datetime.now(timezone.utc).date().isoformat()
    for item in request("GET", "/api/compliance/exports")["items"]:
        if item["status"] in {"pending", "building"}:
            fail(f"compliance export {item['id']} is still {item['status']}; wait for it, then run again")
    export_id = request("POST", "/api/compliance/exports", {"since": today, "until": today})["id"]
    deadline = time.monotonic() + 120
    while True:
        item = next(row for row in request("GET", "/api/compliance/exports")["items"] if row["id"] == export_id)
        if item["status"] in {"ready", "failed"}:
            break
        if time.monotonic() > deadline:
            fail(f"compliance export {export_id} still {item['status']} after 120s")
        time.sleep(2)
    if item["status"] != "ready":
        fail(f"compliance export {export_id} failed: {item['error']}")
    archive = zipfile.ZipFile(io.BytesIO(download(f"/api/compliance/exports/{export_id}/download")))
    manifest = json.loads(archive.read("manifest.json"))
    for entry in manifest["files"]:
        if hashlib.sha256(archive.read(entry["path"])).hexdigest() != entry["sha256"]:
            fail(f"{entry['path']} does not match its SHA-256 in the manifest")
    paths = {entry["path"] for entry in manifest["files"]}
    if not any(path.startswith(f"evidence/{remediation_id}-") for path in paths):
        fail(f"the export does not hold remediation {remediation_id}'s evidence")
    if shutil.which("openssl") is None:
        print("    export: manifest signature not checked, openssl is not installed")
        return
    import base64
    import tempfile

    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        archive.extractall(work)
        (work / "manifest.der").write_bytes(base64.b64decode((work / "manifest.json.sig").read_text()))
        key = work / "keys" / f"{manifest['key_id'].removeprefix('sha256:')}.pem"
        result = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(key), "-signature", "manifest.der", "manifest.json"],
            cwd=work,
            capture_output=True,
            text=True,
        )
    if result.returncode != 0:
        fail(f"openssl rejected the export manifest: {result.stdout.strip()} {result.stderr.strip()}")
    print(f"    export {export_id}: {len(paths)} files match the manifest; manifest signature verified by openssl")


def catalog_check(remediation: dict) -> None:
    """The registry catalog shows the candidate, its remediation, and its real (layer) size."""
    tags = {item["image_name"]: item for item in request("GET", "/api/registry")["tags"]}
    candidate = tags.get(remediation["candidate_image"])
    if not candidate or candidate["digest"] != remediation["candidate_digest"]:
        fail(f"the registry catalog does not show the candidate: {candidate}")
    if candidate["candidate"] != {"remediation_id": remediation["id"], "status": "ready", "unmatched": False}:
        fail(f"the catalog does not name the candidate's remediation: {candidate['candidate']}")
    unreadable = sorted(name for name, item in tags.items() if item["error"])
    if unreadable:
        fail(f"tags the catalog can't read: {unreadable}")
    detail = request("GET", f"/api/registry/tags/detail?repository={candidate['repository']}&tag={candidate['tag']}")
    layers = sum(layer["size"] for image in detail["images"] for layer in image["layers"])
    if candidate["size"] != layers or layers < 1_000_000:
        fail(f"the candidate's size is {candidate['size']}, but its layers are {layers} bytes")
    print(f"    {candidate['tag']}: {candidate['size'] / 1e6:.1f} MB, {len(tags)} tags readable")


def delete_tag(repository: str, tag: str) -> dict:
    """Ask the dashboard to delete one tag, as the catalog lists it now."""
    tags = {(item["repository"], item["tag"]): item for item in request("GET", "/api/registry")["tags"]}
    item = {"repository": repository, "tag": tag, "digest": tags[(repository, tag)]["digest"]}
    return request("POST", "/api/registry/tags/delete", {"items": [item]})["results"][0]


def deletion_check(remediation: dict) -> None:
    """A candidate its remediation needs is refused; one of two tags of an image goes, and the other still pulls."""
    repository, _, tag = remediation["candidate_image"].removeprefix(f"{SCAN_HOST}/").rpartition(":")
    result = delete_tag(repository, tag)
    if result["deleted"] or result["code"] != "remediation_active":
        fail(f"deleting a ready remediation's candidate should be refused: {result}")
    print(f"    {tag}: refused ({result['reason']})")
    candidate = remediation["candidate_image"].replace(SCAN_HOST, PUSH_HOST, 1)
    subprocess.run(["docker", "pull", "-q", candidate], check=True, stdout=subprocess.DEVNULL)
    repository, names = "fixtures/e2e-delete", ("one", "two")
    for name in names:
        reference = f"{PUSH_HOST}/{repository}:{name}"
        subprocess.run(["docker", "tag", candidate, reference], check=True)
        subprocess.run(["docker", "push", "-q", reference], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["docker", "image", "rm", reference], check=True, stdout=subprocess.DEVNULL)
    result = delete_tag(repository, "one")
    if not result["deleted"]:
        fail(f"the first tag was not deleted: {result}")
    kept = f"{PUSH_HOST}/{repository}:two"
    if subprocess.run(["docker", "pull", "-q", kept], stdout=subprocess.DEVNULL).returncode != 0:
        fail("deleting one tag broke another tag of the same image")
    subprocess.run(["docker", "image", "rm", kept], check=True, stdout=subprocess.DEVNULL)
    left = [item["tag"] for item in request("GET", "/api/registry")["tags"] if item["repository"] == repository]
    if left != ["two"] or not delete_tag(repository, "two")["deleted"]:
        fail(f"expected only the second tag to be left, and then deleted: {left}")
    print("    one of two tags of an image deleted; the other still pulled")


def remediation_half(scan: dict, target: dict, deployed: bool) -> None:
    image_id = scan["image_id"]
    if target.get("remediation_id"):
        # A previous run's remediation may still hold the finding.
        previous = request("GET", f"/api/remediations/{target['remediation_id']}")
        if previous["status"] not in {"completed", "cancelled"}:
            request("POST", f"/api/remediations/{previous['id']}/cancel")

    step("connect the image to its source")
    request("PUT", f"/api/images/{image_id}/source", {"repository": prepare_source(), "test_command": TEST_COMMAND})

    step(f"propose, approve and execute the {TARGET_PACKAGE} fix")
    body = {"image_id": image_id, "finding_ids": [target["id"]]}
    preview = request("POST", "/api/remediations/preview", body)
    if preview["actionable_count"] != 1:
        fail(f"expected one actionable finding, preview: {preview}")
    remediation_id = request("POST", "/api/remediations", body)["id"]
    request("POST", f"/api/remediations/{remediation_id}/approve")
    request("POST", f"/api/remediations/{remediation_id}/execute")
    deadline = time.monotonic() + TIMEOUT
    while True:
        remediation = request("GET", f"/api/remediations/{remediation_id}")
        if remediation["status"] not in {"building", "verifying"}:
            break
        if time.monotonic() > deadline:
            fail(f"remediation {remediation_id} still {remediation['status']} after {TIMEOUT}s")
        time.sleep(5)
    if remediation["status"] != "ready":
        fail(f"remediation {remediation_id} ended {remediation['status']}: {remediation.get('error_message')}")
    verification = remediation["verification"]
    print(f"    ready: {remediation['candidate_image']}@{remediation['candidate_digest'][:19]}…")
    events = [event["event_type"] for event in request("GET", f"/api/remediations/{remediation_id}/events")["events"]]
    if "tested" not in events:
        fail(f"the test command did not run: events {events}")
    print("    the source's test command passed inside the candidate")
    print(f"    candidate has {verification['candidate_findings']} findings, none of the targeted ones")

    step("check the candidate in the registry catalog")
    catalog_check(remediation)

    step("delete tags from the registry")
    deletion_check(remediation)

    step("publish the candidate as the image's tag and rescan it")
    candidate = remediation["candidate_image"].replace(SCAN_HOST, PUSH_HOST, 1)
    for command in (["pull", "-q", candidate], ["tag", candidate, f"{PUSH_HOST}/{REPO}"]):
        subprocess.run(["docker", *command], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["docker", "push", "-q", f"{PUSH_HOST}/{REPO}"], check=True, stdout=subprocess.DEVNULL)
    scan_image(f"{SCAN_HOST}/{REPO}")
    remediation = request("GET", f"/api/remediations/{remediation_id}")
    if remediation["status"] != "completed" or remediation["resolved_finding_count"] != 1:
        fail(f"expected remediation {remediation_id} completed, got {remediation['status']}")
    print(f"    remediation {remediation_id} completed; {TARGET_CVE} resolved")

    step("download and verify the remediation's evidence")
    subprocess.run(  # what beat runs every minute
        ["docker", "compose", "exec", "-T", "celery-worker", "python", "-c", EVIDENCE_RUN],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    summary = request("GET", f"/api/remediations/{remediation_id}").get("evidence")
    if not summary or not summary.get("signed"):
        fail(f"remediation {remediation_id} has no signed evidence bundle: {summary}")
    bundle_bytes = download(f"/api/remediations/{remediation_id}/evidence")
    bundle = json.loads(bundle_bytes)
    if bundle["scans"]["after"] is None or bundle["scans"]["after"]["targets_present"]:
        fail(f"the evidence does not show the targets gone after the rescan: {bundle['scans']['after']}")
    if TARGET_CVE not in {target["cve_id"] for target in bundle["targets"]}:
        fail(f"the evidence does not list {TARGET_CVE} as a target")
    verify_with_openssl("evidence", bundle_bytes, f"/api/remediations/{remediation_id}/evidence.sig", summary["key_id"])

    if deployed:
        step("check the fix's deployment")
        deployment_check(remediation_id, image_id)

    step("build a report for this week and verify it")
    report_check(remediation_id)

    step("export today's records and verify the zip")
    export_check(remediation_id)
    step("verify the audit hash chain")
    chain = request("GET", "/api/audit/verify")
    if not chain.get("intact"):
        fail(f"the audit hash chain is broken at record {chain.get('first_broken_id')}")
    print(f"    {chain['records']} audit records chain intact")


DISCOVERY_RUN = (
    "import json; from src.scan.tasks import discover_runtime_scans; print(json.dumps(discover_runtime_scans()))"
)


def run_discovery() -> dict:
    """One runtime discovery run in the worker: what beat triggers every 15 minutes."""
    result = subprocess.run(
        ["docker", "compose", "exec", "-T", "celery-worker", "python", "-c", DISCOVERY_RUN],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout.strip().splitlines()[-1])


def discovery_check() -> None:
    """Discovery lists this stack's containers through docker-proxy, records them, and scans each once.

    Only images whose registry has the running digest count (docs/design/host-built-images.md), so the
    stack's own builds are never recorded as running.
    """
    first = run_discovery()
    if first["status"] == "disabled":
        print("    skipped: runtime discovery is disabled")
        return
    if first["status"] != "ok":
        fail(f"runtime discovery failed: {first.get('error')}")
    second = run_discovery()
    if second["queued"]:
        fail(f"a second discovery run queued {second['queued']} scans; each running image should be queued once")
    if request("GET", "/api/system-status").get("discovery", {}).get("checked_at") != second["checked_at"]:
        fail("the system status does not show the last discovery run")
    running = {item["name"] for item in request("GET", "/api/images?running=true&limit=100")["items"]}
    if "postgres:16-alpine" not in running:
        fail(
            f"the stack's postgres:16-alpine is not marked running; running images: {sorted(running)}; "
            f"{second.get('unverified', 0)} couldn't be checked against their registry"
        )
    built_here = sorted(name for name in running if name.startswith("scrutineering-"))
    if built_here:
        fail(f"images built on this host were recorded as scannable: {built_here}")
    print(
        f"    {second['running_images']} running images; skipped {second['local_only']} built here and "
        f"{second['id_only']} shown only by image ID; {second['unverified']} couldn't be checked; "
        f"first run queued {first['queued']}, second run queued 0"
    )


def notifications_check() -> None:
    """Send a test notification to each configured channel and wait for it to be delivered."""
    page = request("GET", "/api/notifications")
    configured = [channel["name"] for channel in page["channels"] if channel["configured"]]
    if not configured:
        print("    skipped: no notification channel is configured")
        return
    step(f"send a test notification to {', '.join(configured)}")
    ids = {item["id"] for item in request("POST", "/api/notifications/test")["queued"]}
    for _ in range(30):
        rows = [item for item in request("GET", "/api/notifications")["deliveries"] if item["id"] in ids]
        if rows and all(row["status"] == "sent" for row in rows):
            print(f"    delivered to {', '.join(row['channel'] for row in rows)}")
            return
        refused = [row for row in rows if row["status"] == "failed" or row["attempts"]]
        if refused:
            fail("; ".join(f"{row['channel']} refused the test: {row['last_error']}" for row in refused))
        time.sleep(1)
    fail("the test notification was not delivered within 30 seconds; does the worker consume the notify queue?")


def main() -> None:
    step(f"build and push {PUSH_HOST}/{REPO}")
    subprocess.run(
        ["docker", "build", "-q", "-t", f"{PUSH_HOST}/{REPO}", str(ROOT / "fixtures/images/vulnerable-node")],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    subprocess.run(["docker", "push", "-q", f"{PUSH_HOST}/{REPO}"], check=True, stdout=subprocess.DEVNULL)

    image = f"{SCAN_HOST}/{REPO}"
    step(f"scan {image} through the dashboard")
    scan = scan_image(image)
    scan_id = scan["scan_id"]
    print(f"    completed: {scan['findings']} findings")

    missing_tag_check(f"{SCAN_HOST}/{REPO.split(':')[0]}:no-such-tag")

    step(f"check {TARGET_CVE} in {TARGET_PACKAGE}")
    findings, offset = [], 0
    while True:
        page = request("GET", f"/api/scans/{scan_id}/findings?limit=200&offset={offset}")
        findings += page["items"]
        offset += page["count"]
        if offset >= page["total"] or not page["count"]:
            break
    target = [f for f in findings if f["cve_id"] == TARGET_CVE and f["package_name"] == TARGET_PACKAGE]
    if len(target) != 1:
        fail(f"expected one {TARGET_CVE} finding, found {len(target)}")
    if target[0]["fixed_version"] != FIXED:
        fail(f"expected fixed version {FIXED}, got {target[0]['fixed_version']}")
    print(f"    found: {TARGET_PACKAGE} {target[0]['package_version']} -> {FIXED}")

    step("download the scan's SBOM")
    summary = request("GET", f"/api/scans/{scan_id}").get("sbom")
    if not summary:
        fail("the scan has no SBOM (see the worker log for the SBOM step)")
    sbom = request("GET", f"/api/scans/{scan_id}/sbom")
    if sbom.get("bomFormat") != "CycloneDX" or len(sbom.get("components") or []) < 1:
        fail("the downloaded SBOM is not a CycloneDX document with components")
    versions = {c.get("version") for c in sbom["components"] if c.get("name") == TARGET_PACKAGE}
    if target[0]["package_version"] not in versions:
        fail(f"the SBOM lists {TARGET_PACKAGE} {sorted(versions)}, not the scanned {target[0]['package_version']}")
    print(f"    CycloneDX {sbom['specVersion']}: {summary['components']} components, includes {TARGET_PACKAGE}")
    if not summary.get("signed"):
        fail("the SBOM is not signed (see the worker log: 'could not sign an SBOM')")
    verify_with_openssl(
        "SBOM", download(f"/api/scans/{scan_id}/sbom"), f"/api/scans/{scan_id}/sbom.sig", summary["key_id"]
    )

    step(f"start {DEPLOYED} from the unfixed image")
    try:
        deployed = start_deployed()
        remediation_half(scan, target[0], deployed)
        step("check notifications")
        notifications_check()
        step("check runtime discovery")
        discovery_check()
    finally:
        # The container, and the local tag it was started from under the scanned name.
        subprocess.run(["docker", "rm", "-f", DEPLOYED], capture_output=True)
        subprocess.run(["docker", "image", "rm", f"{SCAN_HOST}/{REPO}"], capture_output=True)
    print(
        "PASS: golden path (scan, fix, build, verify, delete, rescan, complete, deployed, report, export, notify, "
        "discover)"
    )


if __name__ == "__main__":
    main()
