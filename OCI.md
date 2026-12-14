# oci:// — Oracle Object Storage through its native API

Read objects in an OCI bucket with DuckDB, signed with an OCI API key or session token, so a local
`~/.oci/config` profile is enough. OCI's S3-compatibility endpoint only accepts a customer secret key, which is
a separate long-lived credential to create, store and rotate; the native API takes the profile you already have.

```sql
CREATE SECRET (TYPE oci, PROFILE 'DEFAULT', REGION 'us-sanjose-1', NAMESPACE 'my-namespace');

SELECT count(*) FROM read_parquet('oci://my-bucket/data/*.parquet');
SELECT * FROM read_json('oci://my-bucket/logs/*/year=*/month=*/day=13/*/*.json.gz', hive_partitioning = true);
```

Paths are `oci://<bucket>/<key>`. Globs work as for `s3://` (`*` stays inside a path segment, `**` crosses them),
reads are ranged, so Parquet only fetches the row groups and columns it needs. It is **read-only**.

## Credentials

`CREATE SECRET (TYPE oci, ...)` with one of two providers (the default is `credential_chain`):

| Provider | Options |
|---|---|
| `credential_chain` | `PROFILE` (default `$OCI_CLI_PROFILE`, else `DEFAULT`), `CONFIG_FILE` (default `$OCI_CONFIG_FILE`, else `~/.oci/config`), and `REGION`, `NAMESPACE`, `ENDPOINT` |
| `config` | `TENANCY`, `USER`, `FINGERPRINT`, `KEY_FILE` (or `SECURITY_TOKEN_FILE`), `REGION`, `NAMESPACE`, `ENDPOINT` |

- `REGION` is the **bucket's** region. A profile's own `region` is where the CLI works by default, which need not be
  where the bucket is, so set it when they differ. `NAMESPACE` is the tenancy's Object Storage namespace
  (`oci os ns get`); it is not in the config file.
- A profile with `security_token_file` (from `oci session authenticate`) signs as that session token; one with
  `tenancy`/`user`/`fingerprint` signs as the API key. Both need `key_file`, an **unencrypted** PEM private key.
- The secret holds file paths, not key material. The key and the token file are read on every request, so a
  refreshed token or a replaced key is picked up without recreating the secret.
- With **no secret**, the same default profile is used, with `OCI_REGION`, `OCI_NAMESPACE` and `OCI_ENDPOINT_URL`
  filling in the rest, as for the OCI CLI.
- `ENDPOINT` replaces `https://objectstorage.<region>.oraclecloud.com`; the tests use it for a local fake server.

## How it works

Requests are `GET`/`HEAD` on `<endpoint>/n/<namespace>/b/<bucket>/o/<url-encoded key>`, signed with
draft-cavage-http-signatures-12 (`rsa-sha256` over `date`, `(request-target)`, `host`). Object keys are
percent-encoded whole, `/` included, as the OCI SDKs do. A glob lists `/o?prefix=...` (1000 objects a page,
following `nextStartWith`) under the literal prefix before the first wildcard, then matches client-side, so put
literal path segments before the first wildcard where you can: the whole prefix is listed.

The code is in `src/oci/` (`oci_auth.cpp` signing and profiles, `ocifs.cpp` the filesystem, `oci_secret.cpp`
the secret). It follows `hffs.cpp` (the `hf://` filesystem), and stays out of the existing files except for
registration in `httpfs_extension.cpp`, so merging upstream stays cheap.

## Building the extension

Or skip the build: `SET custom_extension_repository` to the public bucket and `FORCE INSTALL httpfs` (FORK.md, "Installing from the bucket"), or take it from a release: each release has the extension for linux_amd64 and linux_arm64 as a gzip (FORK.md, "Using a release"; unpack it to a file named `httpfs.duckdb_extension`).

The extension is built against one DuckDB release and refuses to load into any other, so build the one you run
(`main` is upstream's `v2.0-cyanoptera` release branch plus this filesystem, DuckDB 2.0.1; see FORK.md). You need cmake, ninja, a C++ compiler,
and curl/zip/unzip/tar/perl/pkg-config for vcpkg (which builds OpenSSL and curl).

```bash
git clone --recurse-submodules https://github.com/tnoff/duckdb-httpfs && cd duckdb-httpfs
git -C duckdb fetch --depth 1 origin tag v2.0.1          # so the build knows its release
make setup-vcpkg
OVERRIDE_GIT_DESCRIBE=v2.0.1 VCPKG_TOOLCHAIN_PATH=$PWD/vcpkg/scripts/buildsystems/vcpkg.cmake GEN=ninja make release
# -> build/release/extension/httpfs/httpfs.duckdb_extension  (and build/release/duckdb, with it built in)
```

`OVERRIDE_GIT_DESCRIBE` must be exactly the release tag. Without it a shallow checkout stamps the build as a
dev version and a released DuckDB refuses it ("built specifically for DuckDB version ..."); with the full
`git describe` string (`v2.0.1-0-g8d78114e90`) it refuses it for the same reason. The first build takes
about half an hour on 12 cores, later ones a few minutes.

Load it in Python, where an unsigned extension has to be allowed:

```python
con = duckdb.connect(config={"allow_unsigned_extensions": "true"})
con.execute("LOAD '/path/to/httpfs.duckdb_extension'")
```

## Tests

```
python3 test/oci/run_oci_tests.py [build/release/duckdb]
```

starts `test/oci/fake_oci_server.py`, which **verifies the signature of every request** with the public key (so the
signing is checked against an independent implementation), and runs the filesystem against it: both credential kinds,
the default-profile fallback, Parquet range reads, paged listings, `**` globs, hive partitions, keys with reserved
and non-ASCII characters, and the errors. Needs the `cryptography` package.

## Not done

Writes (`COPY ... TO 'oci://...'`), resource-principal auth (what a pod uses), encrypted private keys, and a
cache of the parsed private key between requests.
