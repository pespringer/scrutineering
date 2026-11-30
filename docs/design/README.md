# Design Notes

Each Phase 6 feature ([RESET-PLAN.md](../RESET-PLAN.md#phase-6--bring-back-one-at-a-time))
starts here: a short note, reviewed and merged before any code. When the feature
ships, the note is updated to match what was built, and the operator docs take
over the details.

A note answers:

- **Problem:** what the operator can't do today, in one paragraph.
- **Scope:** what's in, and what's explicitly out.
- **Design:** the data, the code paths, and how it fits the loop.
- **Configuration:** every new setting, with its default.
- **Security:** secrets, trust boundaries, and what an attacker gains.
- **Testing:** unit tests, and what the golden path checks.
- **Rollout:** the PRs, in order.
- **Open questions:** decisions for the reviewer.

## Notes

- [notifications.md](notifications.md): Slack and webhook notifications (built)
- [deployment-observation.md](deployment-observation.md): which containers run which build, and stale ones (built)
- [forward-auth.md](forward-auth.md): sign-in through a forward-auth proxy (OIDC) (built)
- [gitlab-publishing.md](gitlab-publishing.md): GitLab merge requests (step 1 built; paused, no GitLab to test)
- [multi-user-roles.md](multi-user-roles.md): one role matrix, who did what, separation of duties, and people (built)
- [runtime-discovery.md](runtime-discovery.md): runtime discovery on by default (built)
- [sbom-evidence.md](sbom-evidence.md): signed SBOMs and remediation evidence (built)
- [reports-compliance.md](reports-compliance.md): weekly reports and a signed compliance export (built)
- [security-hardening.md](security-hardening.md): approved sources, a tamper-evident audit log, local ports (built)
- [dependency-pinning.md](dependency-pinning.md): pinned, hash-checked Python dependencies (built)
- [registry-management.md](registry-management.md): browse, delete and clean up the registry's images (built)
- [scan-alerts.md](scan-alerts.md): alerts for new critical findings and failing scans (built)
- [scan-errors.md](scan-errors.md): failed scans that say why in plain words (built)
- [host-built-images.md](host-built-images.md): discovery and scans that never read images built on the host (step 1 built)
