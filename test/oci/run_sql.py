#!/usr/bin/env python3
"""Run SQL statements in the pip `duckdb` with a built httpfs extension loaded, printing the last result as CSV.

    run_sql.py path/to/httpfs.duckdb_extension 'STATEMENT' ['STATEMENT' ...]

The output is what `duckdb -csv -noheader -c ...` would print for the same last statement (values joined by commas,
NULL empty), so run_oci_tests.py can check both ways with the same expectations. An error goes to stderr, exit 1.
The loadable extension is the artifact the release ships, loaded the way users load it, so this is the test that
matters; the CLI mode only needs a build.
"""
import sys

import duckdb


def main():
    extension, statements = sys.argv[1], sys.argv[2:]
    con = duckdb.connect(config={'allow_unsigned_extensions': 'true'})
    con.execute(f"LOAD '{extension}'")
    rows = []
    try:
        for statement in statements:
            cursor = con.execute(statement)
            rows = cursor.fetchall() if cursor.description else []
    except duckdb.Error as err:
        print(f'{type(err).__name__}: {err}', file=sys.stderr)
        sys.exit(1)
    for row in rows:
        print(','.join('' if value is None else str(value) for value in row))


if __name__ == '__main__':
    main()
