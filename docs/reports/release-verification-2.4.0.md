# Release artifact verification for v2.4.0

Checked the [published release](https://github.com/mazixs/S5Core/releases/tag/v2.4.0)
against commit `43e04ab757d6392eba0a998dbaf74628a1264ba2`. No release
artifact was executed, rebuilt or republished during this inspection.

| Check | Result |
| --- | --- |
| SHA256SUMS | All 12 binaries and SBOM.spdx.json matched |
| Signed provenance | 14 subjects verified, including SHA256SUMS and the binary SBOM |
| Signed SPDX 2.3 | All 12 binaries verified against the bundled SBOM attestation |
| Binary inventory | 12 files and 222 package entries in the published document |
| OCI index | Signed provenance verified against the same source, workflow and tag |
| Image components | Both platform manifests have a matching subject in the SPDX 2.3 and SLSA v1 layers. Each inventory lists 36 package entries. |

The image index is `sha256:4aadbdd89e504e4a3f98e3b46183a10c0dd5b9f15a98cf8e4c228c79bf67a610`.
The verified index references these two platform manifests.

| Platform | SHA-256 |
| --- | --- |
| linux/amd64 | `5d268dbd01a6a676d00a269c95fa8058c2c0bc2684182a31c13c8d09967a4d38` |
| linux/arm64 | `fb183163675ad455bf5c6d7483afd9fe18ee6bfd0b17114af47dcad8b49d8a51` |

Both provenance statements reference
[run 44276830944](https://github.com/mazixs/S5Core/actions/runs/44276830944/attempts/1).
The run and jobs APIs returned 404 during this check. The
[tagged workflow](https://github.com/mazixs/S5Core/blob/v2.4.0/.github/workflows/release.yml)
requires checks before the two builds and both builds before publication.
Actual job timestamps for that run remain unconfirmed. The older
[rc5 run](https://github.com/mazixs/S5Core/actions/runs/36616780802)
retains successful jobs in the order checks, Docker build, release. Its
workflow predates the separate binary build job.

## Follow-up with an accessible workflow run

[Run 50911200607](https://github.com/mazixs/S5Core/actions/runs/50911200607)
used `workflow_dispatch` at
[`e2f9199`](https://github.com/mazixs/S5Core/blob/e2f9199ac1e6e31d706fd4d3b2248ff99bd78a9e/.github/workflows/release.yml).
The jobs API reported the following UTC times on 2026-12-21.

| Job | Start | End | Conclusion |
| --- | --- | --- | --- |
| [Checks](https://github.com/mazixs/S5Core/actions/runs/50911200607/job/157156069079) | 22:10:12 | 22:17:35 | success |
| [Binaries](https://github.com/mazixs/S5Core/actions/runs/50911200607/job/157160846039) | 22:17:38 | 22:19:50 | success |
| [Container](https://github.com/mazixs/S5Core/actions/runs/50911200607/job/157162270690) | 22:19:53 | 22:22:15 | success |
| GitHub release | 22:22:15 | 22:22:15 | skipped |

The binary job waited for the checks, and the container job waited for
both. This dry run built the artifacts with registry push disabled.
Signing, verification of new attestations and publication require a tag
push. The table establishes the order on this revision only. The original
v2.4.0 job timestamps remain unavailable.

## Reproduce the file and index checks

Run in a new empty directory with Bash and an authenticated GitHub CLI.
Version 2.108.0 accepted an abbreviated SPDX predicate for the online
lookup, while the downloaded bundle required the exact versioned value.

```bash
set -euo pipefail
repo=mazixs/S5Core
tag=v2.4.0
revision=43e04ab757d6392eba0a998dbaf74628a1264ba2
image=ghcr.io/mazixs/s5core
digest=sha256:4aadbdd89e504e4a3f98e3b46183a10c0dd5b9f15a98cf8e4c228c79bf67a610
verify=(--repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml"
        --source-ref "refs/tags/$tag" --source-digest "$revision")
gh release download "$tag" --repo "$repo"
for file in SHA256SUMS SBOM.spdx.json s5*; do
  gh attestation verify "$file" "${verify[@]}" --bundle provenance.sigstore.json
done
sha256sum --check SHA256SUMS
for file in s5*; do
  gh attestation verify "$file" "${verify[@]}" --bundle sbom.sigstore.json \
    --predicate-type https://spdx.dev/Document/v2.3
done
gh attestation verify "oci://$image@$digest" "${verify[@]}"
```

For each platform, inspect the index's attestation manifest whose
`vnd.docker.reference.digest` is the platform digest. Verify the manifest
and blob digests, then compare the subject of each in-toto statement to
the platform digest. The image signature covers the index. This inspection
does not establish which binary or image is running on any server.
