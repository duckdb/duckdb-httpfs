# About this fork

`tnoff/duckdb-httpfs` is a fork of [`duckdb/duckdb-httpfs`](https://github.com/duckdb/duckdb-httpfs), DuckDB's
`httpfs` extension, that adds an **`oci://` filesystem** for Oracle Object Storage's native API. It is **not** a
general-purpose distribution; use the upstream extension unless you read OCI buckets with an OCI profile.
What it adds and how to use it is in [OCI.md](OCI.md).

## Why it exists

OCI's S3-compatibility endpoint only accepts a customer secret key: a separate long-lived credential to create,
store and rotate. The native API signs requests with the OCI profile a person already has (an API key or an
`oci session authenticate` token). Stock DuckDB cannot sign for it, so this fork teaches `httpfs` to. It exists for
querying the telemetry archive (tnoff/docker-apps#2050) with `scripts/archive_query.py`, which loads this build.

## What differs from upstream

| Change | Why |
|---|---|
| `src/oci/`, `src/include/oci/`: the `oci://` filesystem, request signing, the `oci` secret type | the feature. New files only; modelled on `hffs.cpp` (`hf://`) |
| Registration lines in `src/httpfs_extension.cpp` and `src/CMakeLists.txt` | the only edits to upstream's files, so a rebase stays cheap |
| `test/oci/`: a fake OCI server that verifies every signature, and the end-to-end tests | upstream's tests need MinIO; these need nothing but Python |
| `OCI.md`, `FORK.md`, `catalog-info.yaml`, `renovate.json`, `.fork-base`, `.duckdb-version`, `.fork-branch` | docs and fleet conventions |
| Own `ci.yml`, `build.yml`, `release.yml`, `upstream-watch.yml`, `scheduled.yml`, `mirror.yml`, `notify-failure.yml` | fleet conventions. Upstream's workflows (the DuckDB distribution pipeline, MinIO integration tests, the `*-forward` relays) are removed: they are specific to DuckDB's org and infrastructure |
| `main` is upstream's **`v2.0-cyanoptera`** branch plus the above, **not** upstream's `main` | an extension only loads into the exact DuckDB release it was built for, and `main` is the unreleased development line. When DuckDB moves to a new minor release the base moves to that release branch |

## Workflows

- **CI** (`ci.yml`, pull requests): builds the extension on linux_amd64 and runs `test/oci/` against the **loadable
  extension in the pip `duckdb` it was built for** (the way users load it), plus a secret scan and the fleet's workflow
  contract check. `CI result` aggregates them and is the one required check. A cold build takes about an hour;
  ccache and vcpkg's binary cache make later ones much shorter.
- **Release** (`release.yml`): pushing a tag `v<DuckDB release>+oci.<n>` builds linux_amd64 and linux_arm64 and publishes
  them to a GitHub release with `SHA256SUMS` and a build-provenance attestation. The tag is checked against
  `.duckdb-version`. It then copies the same files into the public `duckdb_extensions` bucket (below). A manual run
  builds and tests both targets and uploads them as workflow artifacts without publishing.
- **Upstream watch** (`upstream-watch.yml`, weekly): fails, and so pings Discord through `notify-failure.yml`, if
  upstream's release branch has commits past `.fork-base`, or if DuckDB's latest release is newer than `.duckdb-version`.
  The summary lists the upstream commits and the files both sides changed, which is where conflicts will be.
- **Scheduled** (`scheduled.yml`, weekly): Renovate, limited by `renovate.json` to the workflow pins, and a dry-run
  branch cleanup. The C++ and the submodules are deliberately not managed, so the code stays "upstream's release
  branch plus our filesystem". Nothing automerges.
- **Mirror** and **Notify on failure**: the fleet's GitLab mirror dispatch and Discord alert for non-PR failures.

## Verifying a release

The extensions are unsigned (DuckDB signs only its own), so load them with `allow_unsigned_extensions`. Provenance,
checked on the downloaded `.gz`:

```bash
gh attestation verify httpfs-v2.0.1-linux_amd64.duckdb_extension.gz --repo tnoff/duckdb-httpfs
sha256sum -c SHA256SUMS --ignore-missing
```

## Installing from the bucket (no GitHub)

The release job also publishes to a public Oracle bucket laid out as a DuckDB custom extension repository
(`<DuckDB release>/<platform>/httpfs.duckdb_extension.gz`), which DuckDB downloads, unpacks and names correctly itself:

```python
import duckdb
con = duckdb.connect(config={"allow_unsigned_extensions": "true"})
con.execute("SET custom_extension_repository = 'https://objectstorage.us-sanjose-1.oraclecloud.com/n/tnoff/b/duckdb_extensions/o'")
con.execute("FORCE INSTALL httpfs")   # FORCE: replaces the stock httpfs; installs into ~/.duckdb/extensions/<release>/<platform>/
con.execute("LOAD httpfs")
```

The bucket is defined in tnoff/terraform (`duckdb_extensions` in `oci/oci.tf`, the writer in
`oci/extension-publishers.tf`). Only this repo's `release` environment can write to it, with create and overwrite and no
delete. The files carry no checksum or attestation of their own: verify against the GitHub release when it matters.

## Using a release

Each asset is a gzip, `httpfs-<DuckDB release>-<platform>.duckdb_extension.gz`. **Unpack it to a file named exactly
`httpfs.duckdb_extension`**: DuckDB takes a loadable extension's entry point from the file name (everything before the
first dot), so keeping the release-and-platform name makes the load fail with "did not contain the expected entrypoint
function 'httpfs-v2_duckdb_cpp_init'".

```bash
mkdir -p ~/.cache/duckdb-httpfs/v2.0.1
gunzip -c httpfs-v2.0.1-linux_amd64.duckdb_extension.gz > ~/.cache/duckdb-httpfs/v2.0.1/httpfs.duckdb_extension
pip install duckdb==2.0.1          # the release in the file name; a different DuckDB refuses the extension
```

```python
import os
con = duckdb.connect(config={"allow_unsigned_extensions": "true"})
con.execute("LOAD '" + os.path.expanduser("~/.cache/duckdb-httpfs/v2.0.1/httpfs.duckdb_extension") + "'")
```

## Rebasing onto upstream

`.fork-base` holds the upstream commit this fork is based on and `.fork-branch` the upstream branch. `main` is that
commit plus our commits, so taking upstream is a rebase of ours:

```bash
git remote add upstream https://github.com/duckdb/duckdb-httpfs.git   # once
git fetch upstream "$(cat .fork-branch)"
git checkout -b rebase-upstream main
git rebase --onto "upstream/$(cat .fork-branch)" "$(cat .fork-base)" rebase-upstream
git rev-parse "upstream/$(cat .fork-branch)" > .fork-base && git commit -am "chore: rebase onto upstream $(cut -c1-9 .fork-base)"
```

Expect conflicts, if any, in `src/httpfs_extension.cpp` and `src/CMakeLists.txt` (our registration lines). Then build
and test (OCI.md, "Building the extension"), open a PR into `main`, and tag a release. Merge the PR with
**rebase or squash**: it is our commits only, so there is no upstream history to keep.

## A new DuckDB release

- **Patch release** (2.0.1 to 2.0.2): upstream bumps the `duckdb` submodule on its release branch. Rebase as above
  (that brings the bump), set `.duckdb-version` to the new release, and tag `v2.0.2+oci.1`. Bump the pin in
  `scripts/archive_query.py`'s docs (`pip install duckdb==...`) in tnoff/docker-apps.
- **Minor release** (2.0 to 2.1): upstream cuts a new release branch (`v2.1-<name>`). Rebase our commits onto it, set
  `.fork-branch`, `.fork-base` and `.duckdb-version`, and expect a bigger conflict surface than a patch release.

## Version numbers

Tag releases `v<DuckDB release>+oci.<n>`: `v2.0.1+oci.1`, then `v2.0.1+oci.2` for a change of ours on the same
DuckDB release, and `v2.0.2+oci.1` after moving to 2.0.2. The `+oci.N` part is semver *build metadata*.

## Retiring the fork

If upstream gains an OCI filesystem (or one is merged there), delete this repo, its `catalog-info.yaml` entity and
its blocks in `infra/repos.tf` in tnoff/terraform, and point `scripts/archive_query.py` at the stock extension.
We have not proposed this upstream: the filesystem reads only, with API-key and session-token profiles, which may
be narrower than upstream would want. A pull request is the way to find out.
