# DuckDB HTTPFS extension

The httpfs extension is an autoloadable extension implementing a file system that allows reading remote/writing remote files. For plain HTTP(S), only file reading is supported. For object storage using the S3 API, the httpfs extension supports reading/writing/globbing files.

## Building & Loading the Extension

The DuckDB submodule must be initialized prior to building.
```bash
git submodule init
git pull --recurse-submodules
```

To build, type:
```
make setup-vcpkg
VCPKG_TOOLCHAIN_PATH=$pwd/vcpkg/scripts/buildsystems/vcpkg.cmake GEN=ninja make
```
Consider adding `GEN=ninja` and having `ccache` installed to speed up recompilations.

### VCPKG
`vcpkg`, a package manager for C++, it's highly reccomended to generate reproducible and stable builds, in particular here it serves to build the `openssl` and `curl` dependencies.
Without the `VCPKG_TOOLCHAIN_PATH` option, locally available libraries will be used from default search paths.

## Running
The resulting binary, that will also statically link and load the `httfps`, it's available like:
```
./build/release/duckdb
```
```sql
FROM read_blob('https://duckdb.org/');
```

## Query profile metrics
With profiling enabled, the extension adds these metrics to the profile of a query.

| Metric | Counts |
|---|---|
| `httpfs.get_size.<bucket>` | GET requests by the bytes they received. The buckets are `0_le_4kib`, `1_le_16kib`, `2_le_64kib`, `3_le_256kib`, `4_le_1mib`, `5_le_4mib`, `6_le_16mib`, `7_le_64mib` and `8_gt_64mib`. |
| `httpfs.get_time.<bucket>` | GET requests by the time they took. The buckets are `0_le_1ms`, `1_le_4ms`, `2_le_16ms`, `3_le_64ms`, `4_le_256ms`, `5_le_1s`, `6_le_4s` and `7_gt_4s`. |
| `httpfs.retries` | Requests of any method that are sent again after an earlier attempt, also after an S3 region redirect or refreshed credentials. |

Ranged reads, full downloads and the pages of an S3 listing are GET requests. A GET is counted when it completes with the status 200 or 206, once for each attempt. The time is that of the attempt, so it leaves out the wait between retries and includes reading the body.

These cases are not counted.
- HEAD, PUT, POST and DELETE requests, except in `httpfs.retries`.
- A GET whose body is not read to the end because the extension stops it, as for a server that ignores the `Range` header. This is only seen when the response has a `Content-Length`.
- Requests that are made outside a client context.

A bucket without requests is missing from the profile. A file handle counts for the connection that opened it. A query that fails before it is planned writes no metrics. The bucket names start with a digit, so a JSON path quotes them, for example `$.httpfs.get_size."0_le_4kib"`. In a bucket name, `le` stands for "up to" and `gt` stands for "more than".

## Testing
Some tests querying remote resources can be run already without further setup:
```
./build/release/test/unittest
```
Further integration testing uses a local MinIO setup using Docker. See the [testing documentation for more information on how to set this up locally](test).
