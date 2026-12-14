#!/usr/bin/env python3
"""End-to-end tests of the oci:// filesystem against fake_oci_server.py (which verifies every signature).

    python3 test/oci/run_oci_tests.py [path/to/duckdb]                    the CLI built with httpfs (default: build/release/duckdb)
    python3 test/oci/run_oci_tests.py --extension path/to/httpfs.duckdb_extension
                                                                          the loadable extension, in the pip `duckdb`
                                                                          it was built for (what the release ships)

Needs the `cryptography` package, for the fake server and to generate a throwaway key; `--extension` also needs
`duckdb` at the release the extension was built for. Exits non-zero on a failure.
"""
import contextlib
import gzip
import os
import pathlib
import subprocess
import sys
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
API_KEY_ID = 'ocid1.tenancy.test/ocid1.user.test/aa:bb:cc'
TOKEN = 'tok-123'


def write_key(path, key):
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))


class Engine:
    """How a statement list is run: the CLI, or the pip duckdb with the extension loaded"""

    def __init__(self, cli=None, extension=None):
        self.cli, self.extension = cli, extension

    def command(self, statements):
        if self.extension:
            return [sys.executable, str(HERE / 'run_sql.py'), self.extension, *statements]
        command = [self.cli, '-csv', '-noheader']
        for statement in statements:
            command += ['-c', statement]
        return command

    def run(self, statements, env, cwd):
        return subprocess.run(self.command(statements), capture_output=True, text=True, env=env, cwd=cwd)


def build_fixtures(root, engine):
    bucket = root / 'bkt'
    (bucket / 'data').mkdir(parents=True)
    (bucket / 'data' / 'people.csv').write_text('id,name\n1,ada\n2,grace\n3,edsger\n', encoding='utf-8')
    (bucket / 'weird').mkdir()
    (bucket / 'weird' / 'a b+c é&=%.csv').write_text('x\n41\n', encoding='utf-8')
    for service, day, hour, value in [('svc-a', 13, 22, 1), ('svc-a', 13, 23, 2), ('svc-b', 13, 22, 3),
                                      ('svc-a', 12, 22, 4)]:
        directory = bucket / 'logs' / service / 'year=2026' / 'month=12' / f'day={day}' / f'hour={hour}'
        directory.mkdir(parents=True)
        with gzip.open(directory / f'logs_{value}.json.gz', 'wt', encoding='utf-8') as out:
            out.write(f'{{"v": {value}}}\n')
    # Big enough that DuckDB reads it with ranged requests, not one download
    copy = ("COPY (SELECT range AS i, repeat('x', 40) AS s FROM range(300000)) TO '"
            f"{bucket / 'data' / 'numbers.parquet'}' (FORMAT parquet, ROW_GROUP_SIZE 20000)")
    result = engine.run([copy], dict(os.environ), root)
    if result.returncode != 0:
        sys.exit(f'could not write the parquet fixture: {result.stderr}')


class Case:
    def __init__(self, name, statements, expect=None, expect_error=None, env=None):
        self.name, self.statements, self.expect, self.expect_error, self.env = name, statements, expect, expect_error, env


def main():
    args = sys.argv[1:]
    if args[:1] == ['--extension']:
        engine = Engine(extension=os.path.abspath(args[1]))
    else:
        engine = Engine(cli=os.path.abspath(args[0] if args else ROOT / 'build' / 'release' / 'duckdb'))
    failures = []
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        tmp = pathlib.Path(tmp)
        key, wrong_key = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))
        write_key(tmp / 'key.pem', key)
        write_key(tmp / 'wrong.pem', wrong_key)
        (tmp / 'key.pub.pem').write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        (tmp / 'token').write_text(TOKEN + '\n', encoding='utf-8')
        build_fixtures(tmp / 'objects', engine)

        log = tmp / 'requests.log'
        server = subprocess.Popen(
            [sys.executable, str(HERE / 'fake_oci_server.py'), '--root', str(tmp / 'objects'), '--public-key',
             str(tmp / 'key.pub.pem'), '--namespace', 'ns', '--key-id', API_KEY_ID, '--key-id', 'ST$' + TOKEN,
             '--log', str(log)], stdout=subprocess.PIPE, text=True)
        stack.callback(server.terminate)
        endpoint = f'http://127.0.0.1:{server.stdout.readline().strip()}'

        profile = tmp / 'config'
        profile.write_text(f"""[DEFAULT]
tenancy=ocid1.tenancy.test
user=ocid1.user.test
fingerprint=aa:bb:cc
key_file={tmp / 'key.pem'}
region=us-test-1

[SESSION]
tenancy=ocid1.tenancy.test
fingerprint=aa:bb:cc
key_file={tmp / 'key.pem'}
security_token_file={tmp / 'token'}
region=us-test-1
""", encoding='utf-8')

        api_secret = (f"CREATE SECRET (TYPE oci, PROVIDER config, TENANCY 'ocid1.tenancy.test', USER 'ocid1.user.test', "
                      f"FINGERPRINT 'aa:bb:cc', KEY_FILE '{tmp / 'key.pem'}', REGION 'us-test-1', NAMESPACE 'ns', "
                      f"ENDPOINT '{endpoint}')")
        chain = lambda name: (f"CREATE SECRET (TYPE oci, PROFILE '{name}', CONFIG_FILE '{profile}', NAMESPACE 'ns', "
                              f"ENDPOINT '{endpoint}')")
        fallback_env = {'OCI_CONFIG_FILE': str(profile), 'OCI_NAMESPACE': 'ns', 'OCI_ENDPOINT_URL': endpoint}

        cases = [
            Case('api key secret reads a csv', [api_secret, "SELECT count(*), max(name) FROM read_csv('oci://bkt/data/people.csv')"],
                 expect='3,grace'),
            Case('a key with spaces, plus, unicode and reserved characters', [api_secret,
                 "SELECT x FROM read_csv('oci://bkt/weird/a b+c é&=%.csv')"], expect='41'),
            Case('parquet is read with ranged requests', [api_secret,
                 "SELECT count(*), sum(i) FROM read_parquet('oci://bkt/data/numbers.parquet')"],
                 expect='300000,44999850000'),
            Case('glob crosses listing pages and matches segment-wise', [api_secret,
                 "SELECT count(*) FROM glob('oci://bkt/logs/*/year=2026/month=12/day=13/*/*.json.gz')"], expect='3'),
            Case('** crosses directories', [api_secret, "SELECT count(*) FROM glob('oci://bkt/logs/**/*.json.gz')"],
                 expect='4'),
            Case('hive partitions from a globbed layout like the archiver\'s', [api_secret,
                 "SELECT sum(v), count(*) FROM read_json('oci://bkt/logs/*/year=*/month=*/day=*/hour=*/*.json.gz', "
                 "hive_partitioning=true, columns={v: 'INTEGER'}) WHERE day = 13"], expect='6,3'),
            Case('credential_chain: an API key profile', [chain('DEFAULT'),
                 "SELECT count(*) FROM read_csv('oci://bkt/data/people.csv')"], expect='3'),
            Case('credential_chain: a session token profile', [chain('SESSION'),
                 "SELECT count(*) FROM read_csv('oci://bkt/data/people.csv')"], expect='3'),
            Case('no secret: the default profile and OCI_* variables', [
                 "SELECT count(*) FROM read_csv('oci://bkt/data/people.csv')"], expect='3', env=fallback_env),
            Case('a signature from the wrong key is refused', [
                 api_secret.replace(str(tmp / 'key.pem'), str(tmp / 'wrong.pem')),
                 "SELECT count(*) FROM read_csv('oci://bkt/data/people.csv')"], expect_error='403'),
            Case('missing credentials say what is missing', [
                 "SELECT count(*) FROM read_csv('oci://bkt/data/people.csv')"], expect_error='missing',
                 env={'OCI_CONFIG_FILE': str(tmp / 'absent'), 'OCI_NAMESPACE': '', 'OCI_REGION': ''}),
            Case('a missing object is a 404', [api_secret,
                 "SELECT * FROM read_csv('oci://bkt/data/nope.csv')"], expect_error='404'),
            # DuckDB asks the filesystem for DirectoryExists before it writes, which no read-only httpfs
            # filesystem (http://, hf://) implements, so the generic "not implemented" is what a write says
            Case('writing is refused', [api_secret, "COPY (SELECT 1 AS a) TO 'oci://bkt/out.csv'"],
                 expect_error='implemented'),
            Case('an unknown profile is named', [
                 "CREATE SECRET (TYPE oci, PROFILE 'NOPE', CONFIG_FILE '" + str(profile) + "', NAMESPACE 'ns')"],
                 expect_error='no profile [NOPE]'),
        ]
        for case in cases:
            env = dict(os.environ)
            env.update(case.env or {})
            result = engine.run(case.statements, env, tmp)
            output = result.stdout.strip().splitlines()
            problem = None
            if case.expect_error:
                if result.returncode == 0 or case.expect_error not in result.stderr + result.stdout:
                    problem = f'expected an error containing {case.expect_error!r}, got rc={result.returncode}: {(result.stderr + result.stdout)[:300]!r}'
            elif result.returncode != 0 or not output or output[-1] != case.expect:
                problem = f'expected {case.expect!r}, got rc={result.returncode}: {(result.stdout + result.stderr)[:300]!r}'
            print(('FAIL ' if problem else 'ok   ') + case.name + (f'\n     {problem}' if problem else ''))
            if problem:
                failures.append(case.name)

        requests = log.read_text(encoding='utf-8') if log.exists() else ''
        if 'numbers.parquet' not in requests or ' 206' not in requests:
            print('FAIL the request log shows no ranged (206) request for the parquet file')
            failures.append('range requests')
        else:
            print('ok   the request log shows ranged (206) requests')
    print(f'\n{len(failures)} failed' if failures else '\nall passed')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
