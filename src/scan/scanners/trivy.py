"""Async CLI wrapper for Trivy container image vulnerability scanning.

Provides an async interface to the `trivy image` command with:
- JSON output parsing and normalization
- CVSS score extraction from NVD, Red Hat, Debian vendors
- Configurable severity filtering
- Timeout handling and graceful error recovery
- Support for private registries via registry credentials
"""

import asyncio
import json
import logging
import os
from typing import Optional

from .base import ScannerAdapter, ScannerFinding, ScannerError, error_line
from src.scan.models import FindingSource, Severity
from src.scan.source_target import filesystem_path, relative_source_path

logger = logging.getLogger(__name__)

# Where Trivy's stderr names the cause: the registry's answer, else the fatal error.
ERROR_MARKERS = ("remote error:", "run error:", "Fatal error")
# Images are read from their registry only, never from a Docker daemon that DOCKER_HOST points at.
REMOTE_ONLY = ["--image-src", "remote"]
# Only this scan's credentials and transport apply, and no daemon is reachable.
DROPPED_ENV = {"TRIVY_USERNAME", "TRIVY_PASSWORD", "TRIVY_INSECURE", "DOCKER_HOST"}

# Map Trivy severity strings to our canonical enum
SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.UNKNOWN,
}


class TrivyScanner(ScannerAdapter):
    """Adapter for Aqua Trivy container image scanning.

    Args:
        severity: Comma-separated severity levels to include (default: all)
        timeout: Max seconds to allow the scan to run (default: 600)
        cache_dir: Directory for Trivy's vulnerability cache
        registry_username: Optional username for registry auth (passed as TRIVY_USERNAME)
        registry_password: Optional password/token for registry auth (passed as TRIVY_PASSWORD)
        insecure: Allow plain HTTP / unverified TLS for this scan's registry
    """

    @property
    def source(self) -> FindingSource:
        return FindingSource.TRIVY

    def __init__(
        self,
        severities: str = "CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN",
        timeout: int = 600,
        trivy_cmd: str = "trivy",
        cache_dir: str = "/tmp/trivy-cache",
        registry_username: Optional[str] = None,
        registry_password: Optional[str] = None,
        max_output_bytes: int = 50_000_000,
        max_findings: int = 100_000,
        insecure: bool = False,
    ):
        if timeout < 1:
            raise ValueError("timeout must be positive")
        if max_output_bytes < 1:
            raise ValueError("max_output_bytes must be positive")
        if max_findings < 1:
            raise ValueError("max_findings must be positive")
        self.severities = ",".join(part.strip().upper() for part in severities.split(",") if part.strip())
        self.timeout = timeout
        self.trivy_cmd = trivy_cmd
        self.cache_dir = cache_dir
        self.insecure = insecure
        self.registry_username = registry_username
        self.registry_password = registry_password
        self.max_output_bytes = max_output_bytes
        self.max_findings = max_findings

    async def scan(self, image_name: str) -> list[ScannerFinding]:
        """Run Trivy scan on a container image.

        Args:
            image_name: Container image reference (e.g., 'nginx:1.25')

        Returns:
            List of normalized ScannerFinding objects with CVSS scores.

        Raises:
            ScannerError: If Trivy fails to run or produces malformed output.
        """
        root = filesystem_path(image_name)
        mode = "fs" if root is not None else "image"
        scan_target = str(root) if root is not None else image_name
        cmd = [
            self.trivy_cmd,
            mode,
            "--format",
            "json",
            "--scanners",
            "vuln",
            "--severity",
            self.severities,
            "--cache-dir",
            self.cache_dir,
            scan_target,
        ]
        if root is not None and (ignore_file := root / ".trivyignore").is_file():
            cmd[1:1] = ["--ignorefile", str(ignore_file)]
        if root is None:
            # Only the registry: never the host's Docker daemon (docs/design/host-built-images.md).
            cmd[2:2] = REMOTE_ONLY
        if root is None and self.insecure:
            cmd.insert(2, "--insecure")

        # Only this scan's credentials and transport apply; inherited TRIVY_* auth or
        # insecure settings from a global .env are dropped.
        env = {key: value for key, value in os.environ.items() if key not in DROPPED_ENV}
        if root is None and self.registry_username and self.registry_password:
            env.update({"TRIVY_USERNAME": self.registry_username, "TRIVY_PASSWORD": self.registry_password})

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
        except FileNotFoundError:
            raise ScannerError("trivy", f"Trivy binary not found at '{self.trivy_cmd}'", "")

        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=self.timeout)
        except asyncio.TimeoutError:
            proc.kill()
            raise ScannerError("trivy", f"Scan timed out after {self.timeout}s", "")

        if proc.returncode != 0:
            # Without --exit-code, Trivy exits 0 whatever it finds; anything else is an error.
            stderr_text = stderr.decode(errors="replace").strip()
            raise ScannerError("trivy", error_line(stderr_text, ERROR_MARKERS), stderr_text)

        if len(stdout) > self.max_output_bytes:
            raise ScannerError("trivy", "scan output exceeds size limit")
        findings = self._parse_trivy_output(stdout.decode(errors="replace"), root_path=root)
        if len(findings) > self.max_findings:
            raise ScannerError("trivy", "scan findings exceed size limit")
        return findings

    async def sbom(self, image_name: str) -> str:
        """The image's CycloneDX SBOM (docs/design/sbom-evidence.md).

        Runs after the scan on the same reference, so Trivy reads the layers from the cache the scan
        just filled instead of pulling the image again. Same credentials and transport as the scan.
        """
        cmd = [
            self.trivy_cmd,
            "image",
            *REMOTE_ONLY,
            "--format",
            "cyclonedx",
            "--cache-dir",
            self.cache_dir,
            image_name,
        ]
        if self.insecure:
            cmd.insert(2, "--insecure")
        env = {key: value for key, value in os.environ.items() if key not in DROPPED_ENV}
        if self.registry_username and self.registry_password:
            env.update({"TRIVY_USERNAME": self.registry_username, "TRIVY_PASSWORD": self.registry_password})
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env=env
            )
        except FileNotFoundError:
            raise ScannerError("trivy", f"Trivy binary not found at '{self.trivy_cmd}'", "")
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=self.timeout)
        except asyncio.TimeoutError:
            proc.kill()
            raise ScannerError("trivy", f"SBOM timed out after {self.timeout}s", "")
        if proc.returncode != 0:
            stderr_text = stderr.decode(errors="replace").strip()
            raise ScannerError("trivy", f"SBOM failed: {error_line(stderr_text, ERROR_MARKERS)}", stderr_text)
        if len(stdout) > self.max_output_bytes:
            raise ScannerError("trivy", "SBOM exceeds size limit")
        document = stdout.decode(errors="replace")
        try:
            parsed = json.loads(document)
        except json.JSONDecodeError as exc:
            raise ScannerError("trivy", f"SBOM is not JSON: {exc}", "")
        if not isinstance(parsed, dict) or parsed.get("bomFormat") != "CycloneDX":
            raise ScannerError("trivy", "SBOM is not a CycloneDX document", "")
        return document

    def _parse_trivy_output(self, raw_json: str, root_path=None) -> list[ScannerFinding]:
        """Parse Trivy JSON output into normalized ScannerFinding list.

        Trivy output structure:
        {
            "Results": [
                {
                    "Target": "alpine:3.14",
                    "Type": "pip",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2021-1234",
                            "Severity": "HIGH",
                            "Title": "...",
                            "Description": "...",
                            "PkgName": "openssl",
                            "InstalledVersion": "1.1.1",
                            "FixedVersion": "1.1.2",
                            "CVSS": {
                                "nvd": {"V3Score": 9.8, "V3Vector": "CVSS:3.1/..."},
                                "redhat": {"V3Score": 8.6, "V3Vector": "..."}
                            }
                        }
                    ]
                }
            ]
        }
        """
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError as e:
            raise ScannerError("trivy", f"Failed to parse JSON output: {e}", raw_json[:500])

        findings = []
        results = data.get("Results", [])

        for result in results:
            vulns = result.get("Vulnerabilities", [])
            result_type = result.get("Type", "")

            for vuln in vulns:
                severity_str = vuln.get("Severity", "UNKNOWN").upper()
                severity = SEVERITY_MAP.get(severity_str, Severity.UNKNOWN)

                # Extract CVSS scores from multiple vendors
                cvss = self._extract_cvss(vuln.get("CVSS", {}))

                finding = ScannerFinding(
                    package_name=vuln.get("PkgName", ""),
                    package_version=vuln.get("InstalledVersion"),
                    package_type=result_type,
                    cve_id=vuln.get("VulnerabilityID"),
                    title=vuln.get("Title", "") or self._default_title(vuln),
                    description=vuln.get("Description"),
                    severity=severity,
                    fixed_version=vuln.get("FixedVersion"),
                    file_path=(
                        relative_source_path(vuln.get("PkgPath") or vuln.get("FilePath"), root_path)
                        or relative_source_path(result.get("Target"), root_path)
                    )
                    if root_path
                    else None,
                    cvss_scores=cvss["scores"],
                    cvss_vector=cvss.get("vector"),
                )
                findings.append(finding)

        return findings

    @staticmethod
    def _extract_cvss(cvss_data: dict) -> dict:
        """Extract CVSS scores from multiple vendor sections.

        Returns dict with:
            scores: dict of vendor -> score (float)
            vector: highest severity CVSS v3 vector string
            max_score: highest CVSS v3 score across all vendors
        """
        scores = {}
        vector = None
        max_score = 0.0

        vendor_order = ["nvd", "redhat", "debian", "ubuntu", "alpine", "ghsa", "osv", "amazon", "oracle"]

        for vendor in vendor_order:
            vendor_data = cvss_data.get(vendor, {})
            if not vendor_data:
                continue

            score = vendor_data.get("V3Score") or vendor_data.get("V31Score")
            if score is not None:
                scores[vendor] = float(score)
                if float(score) > max_score:
                    max_score = float(score)
                    vector = vendor_data.get("V3Vector", "") or vendor_data.get("V31Vector", "")

        return {"scores": scores, "vector": vector or "", "max_score": max_score}

    @staticmethod
    def _default_title(vuln: dict) -> str:
        """Generate a fallback title if none exists."""
        cve = vuln.get("VulnerabilityID", "UNKNOWN")
        pkg = vuln.get("PkgName", "unknown")
        return f"Vulnerability {cve} in {pkg}"

    async def version(self) -> str:
        """Get Trivy version string."""
        try:
            proc = await asyncio.create_subprocess_exec(
                self.trivy_cmd,
                "version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await proc.communicate()
            return stdout.decode().strip()
        except (FileNotFoundError, Exception):
            return "unknown"
