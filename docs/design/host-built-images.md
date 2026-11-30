# Images built on the host

Status: accepted · 2026-11-29 · Phase 6 · step 1 built

## Problem

Runtime discovery is meant to skip images built on the host, since only an image in a
registry can be tracked, fixed and rescanned. It doesn't do this reliably. During the
golden path on 2026-11-27, discovery recorded the stack's own
`scrutineering-celery-worker` image as running, and its scan completed with 1,571
findings. Earlier runs had skipped it. Two faults combine:

- **The check is let through when unanswered.** Docker's containerd image store gives a
  local build a registry digest too (`scrutineering-celery-worker@sha256:8c11…`), so
  `classify` asks the image's registry whether the tag exists. For this image that's
  Docker Hub, which normally answers 401, and the image is skipped. When the lookup gets
  no answer (a timeout, or a DNS resolver that answers for names that don't exist), the
  image is kept "and the scan decides".
- **The scan decides wrongly, because it reads the host's own images.**
  [runtime-discovery.md](runtime-discovery.md) assumes "the scanners pull from a
  registry and have no daemon". They don't, quite:

  - The worker has `DOCKER_HOST=tcp://docker-proxy:2375`.
  - Trivy's default image source is `docker,containerd,podman,remote`, and Grype also
    tries the Docker daemon first, except for local-registry images, which are already
    given as `registry:`.
  - The proxy allows every `GET` under `/images`, including `/images/{name}/get`, a full
    export of the image. Checked from the worker: the export of
    `scrutineering-celery-worker:latest` answers 200 and streams the image.

  So a host-built image that reaches the scanners is read straight from the daemon and
  "succeeds".

- **Once scanned, it's never checked again.** An image with a completed scan is
  `known`, and skips the registry check for good. Archiving the image didn't help,
  because the next run brought it back. The record had to be deleted.

The same daemon read affects images that were pulled: a scan of `redis:7-alpine` reads
the host's copy, not the registry's. That's usually the same image, but the findings are
then tied to a digest the registry may never have served.

## Scope

**In:**

- **The scanners read only from registries**, never from the Docker daemon.
- **Discovery's rule:** an image is scannable only when its registry has the exact
  digest that is running.
- **No answer means not this run.** An image whose registry can't be asked is skipped
  for that run and counted as "couldn't check". The next run asks again.
- **The `known` shortcut** is kept, but keyed on the running digest.
- **The status panel** shows the new count.

**Out:**

- **Scanning images that exist only on the host.** As in
  [runtime-discovery.md](runtime-discovery.md), that would need a read grant on the
  daemon. This note removes the one that slipped in.
- **Narrowing the proxy** to image inspection only. `docker-socket-proxy` allows or
  refuses `/images` as a whole, so the export stays reachable from the worker. See
  Decisions.
- **Scanning the running digest instead of the tag.** When a pulled tag has moved in the
  registry since it was pulled, discovery still queues the tag, as today. The
  deployments view already shows which build each container runs.
- **Existing records** of host-built images stay. They stop being marked as running and
  leave the Running filter within 30 minutes. The operator can archive them.

## Design

### 1. The scanners read only from registries

- **Trivy:** `trivy image --image-src remote …`, for both the vulnerability scan and the
  SBOM run.
- **Grype:** every image is given as `registry:{image}`, not just local-registry ones.
- **Filesystem scans** (`fs`, `dir:`) are unchanged.
- **As built,** both scanners also run without `DOCKER_HOST`, so a later default can't
  reach the daemon either.

A scan of an image that's only on the host now fails, and the reason from
[scan-errors.md](scan-errors.md) says why, for example "isn't in the registry", or, for
an unqualified name, "Docker Hub refused to serve … without credentials".

Docker Hub images the host already has are now fetched from Docker Hub. Trivy caches
layers in its cache directory, so a rescan fetches the manifest and config. Each manifest
fetch counts against Docker Hub's pull limit, which is lower for anonymous pulls. A
rate-limited scan says so and names `DOCKERHUB_USERNAME`.

### 2. Discovery checks the running digest

For each named image, `classify` takes its `RepoDigests` entries whose repository
matches the running name, then asks:

1. **Has a completed or partial scan recorded one of these digests?** If so, it's
   scannable and no registry call is made. With step 1, such a scan read that digest
   from the registry. A scan's `image_digest` is only ever the digest the worker
   resolved from the registry.
2. **Otherwise, does the registry have one of them?** That's a manifest `HEAD` by
   digest, with the worker's credentials and transport, as a scan would make. It's a new
   `has_manifest(identity, digest)` next to `resolve_digest` in `src/scan/registry.py`.
   - **200:** scannable.
   - **401, 403 or 404:** local-only, built on the host. A local build that was later
     pushed has the same digest in the registry, so it's scannable.
   - **No answer**, or any other status: **unverified**. It's skipped for this run and
     not recorded as running.

An image with no `RepoDigests` (the classic image store) is local-only without asking,
as today. With containerd there is no digest lookup; named images are kept, as today.

The status gains `unverified`. The panel shows it next to the skips, for example
"Discovery: 6 running images, 3 built here, 1 couldn't be checked". The containers of an
unverified image aren't observed that run, and aren't marked gone, because "gone" is
judged against every listed container.

There's no migration, and no new setting.

### Where

- `src/scan/scanners/trivy.py` and `grype.py`: the image source.
- `src/scan/registry.py`: `has_manifest`.
- `src/scan/runtime_discovery.py`: `classify`, `in_registry` (asks by digest),
  `known_images` (by digest), and the `unverified` count.
- `dashboard/src/components/SystemStatusPanel.tsx` and `useSystemStatus.ts`: the count.

## Configuration

None.

## Security

- **Less is read from the host.** No scan reads an image through the daemon. Discovery
  still reads containers and image metadata, as decided in
  [runtime-discovery.md](runtime-discovery.md).
- **What remains:** the proxy still serves `/images/{name}/get`. Anyone who takes over
  the worker can export any image on the host, including files baked into it. Nothing
  in Scrutineering uses it after step 1. See Decisions.
- **Registry requests:** the discovery check is a `HEAD` by digest to the image's own
  registry, with the credentials a scan would use. Its host comes from the parsed image
  name, as today.
- **What a registry learns:** that a digest is running here. A scan already reveals as
  much.

## Testing

- **Unit tests:**
  - Each scanner's command: `--image-src remote`, and `registry:` for a Docker Hub image.
  - `has_manifest` against the local test registry server from
    `tests/test_scan_failure.py`: 200, 401, 404, and a closed port.
  - `classify`:
    - the running digest is in the registry;
    - it isn't (built here);
    - it was built and then pushed;
    - the registry doesn't answer (unverified, not recorded);
    - a completed scan of the digest makes no registry call;
    - a completed scan of the same tag at another digest doesn't count.
  - The 2026-11-27 case: a host-built image with an earlier completed scan, and Docker
    Hub not answering, is not queued.
- **Golden path:** the second discovery run must not record any of the stack's own
  built images (`scrutineering-*`) as running.
- **Live:**
  - A scan of a host-only image fails with its reason.
  - Discovery skips the stack's builds with Docker Hub blocked by the DNS resolver.
  - A pushed build is scanned.

## Rollout

1. **The scanners read only from registries.** On its own, this stops a host-built
   image from being scanned, and the scan's failure says why.
2. **Discovery checks the running digest:** `has_manifest`, `classify`, the `unverified`
   count and the status panel (with a screenshot), the golden-path assertion, and the
   operator guide.

Each step keeps the golden path green.

## Decisions

These were open questions on the proposal; all three were decided as recommended.

1. **The scanners no longer read from the Docker daemon.** It's an access the
   runtime-discovery design ruled out, and findings should describe what the registry
   serves. The cost is Docker Hub pulls for images the host already has.
2. **An image whose registry doesn't answer is skipped for that run,** not kept. With
   step 1 its scan would fail anyway, and a `discovery` scan failure raises a
   `scan_failed` alert. The cost is that a new image is found one run later when its
   registry is briefly unreachable.
3. **The proxy's image export is left for a later note.** Refusing it needs our own
   proxy configuration instead of the image's section switches. Until then, the
   operator guide says the worker can read every image on the host.
