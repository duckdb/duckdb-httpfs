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
