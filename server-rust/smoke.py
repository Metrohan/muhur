"""Local release-binary smoke test and RSS sample. Uses synthetic data only."""
from base64 import b64decode, b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import sleep
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from record_v1 import open_record, seal

binary = Path(sys.argv[1]).resolve()


def call(path, body=None, token=None, status=200):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = Request("http://127.0.0.1:8732" + path, headers=headers,
                      data=None if body is None else json.dumps(body).encode())
    try:
        with urlopen(request, timeout=2) as response:
            assert response.status == status
            raw = response.read()
            return json.loads(raw) if raw else None
    except HTTPError as error:
        assert error.code == status, error.code


def rss(pid, label):
    line = next(item for item in Path(f"/proc/{pid}/status").read_text().splitlines()
                if item.startswith(label + ":"))
    return int(line.split()[1])


@contextmanager
def running(db):
    with subprocess.Popen([binary, "serve", db]) as server:
        try:
            for _ in range(50):
                if server.poll() is not None:
                    raise RuntimeError("Server failed to start")
                try:
                    call("/health", status=204)
                    break
                except URLError:
                    sleep(.05)
            else:
                raise RuntimeError("Server did not become ready")
            yield server
        finally:
            server.terminate()


with TemporaryDirectory() as temp:
    db = Path(temp) / "vault.db"
    backup = Path(temp) / "backup.db"
    first = subprocess.check_output([binary, "bootstrap", db], text=True).strip()
    with running(db) as server:
        idle = rss(server.pid, "VmRSS")
        code = call("/v1/pair", {}, first)["code"]
        second = call("/v1/join", {"code": code})["token"]
        call("/v1/join", {"code": code}, status=401)
        key = bytes(range(32))
        vault_id, record_id, rev = ("a"*32, "b"*32, "c"*32)
        payload = b"synthetic credential"
        envelope = seal(key, payload, vault_id, record_id, rev)
        body = {"record": record_id, "revision": rev, "envelope": b64encode(envelope).decode()}
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(call, "/v1/append", body, t) for t in (first, second)]
            assert jobs[0].result() == jobs[1].result() == {"seq": 1}
            jobs = [pool.submit(call, "/v1/pull", {"after": 0}, t) for t in (first, second)]
            for job in jobs:
                [received] = job.result()
                assert received == dict(body, seq=1)
                assert open_record(key, b64decode(received["envelope"]), vault_id, record_id, rev) == payload
        changed = dict(body, envelope=b64encode(seal(key, payload, vault_id, record_id, rev)).decode())
        call("/v1/append", changed, first, status=409)
        assert call("/v1/pull", {"after": 1}, second) == []
        for index in range(16):
            large_rev = f"{index:032x}"
            large = seal(key, bytes(65536), vault_id, record_id, large_rev)
            call("/v1/append", {
                "record": record_id, "revision": large_rev, "envelope": b64encode(large).decode(),
            }, first)
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(call, "/v1/pull", {"after": 1}, t) for t in (first, second)]
            assert all(len(job.result()) == 16 for job in jobs)
        call("/v1/revoke-self", {}, second, status=204)
        call("/v1/pull", {"after": 0}, second, status=401)
        assert payload not in db.read_bytes()
        fields = Path(f"/proc/{server.pid}/stat").read_text().rsplit(")", 1)[1].split()
        cpu_ms = (int(fields[11]) + int(fields[12])) * 1000 / os.sysconf("SC_CLK_TCK")
        print(
            f"HTTP smoke PASS | idle RSS {idle} KiB | peak RSS {rss(server.pid, 'VmHWM')} KiB"
            f" | CPU {cpu_ms:.0f} ms | binary {binary.stat().st_size} bytes"
            f" | database {db.stat().st_size} bytes"
        )
        subprocess.run([binary, "backup", db, backup], check=True)
        assert backup.stat().st_mode & 0o777 == 0o600
        original = backup.read_bytes()
        refused = subprocess.run([binary, "backup", db, backup], capture_output=True)
        assert refused.returncode and backup.read_bytes() == original
        assert not list(Path(temp).glob(".parola-backup-*"))

    for path in (db, backup):
        with running(path):
            [received, *_] = call("/v1/pull", {"after": 0}, first)
            assert received == dict(body, seq=1)
            assert open_record(key, b64decode(received["envelope"]), vault_id, record_id, rev) == payload
            assert len(call("/v1/pull", {"after": 1}, first)) == 16
            call("/v1/pull", {"after": 0}, second, status=401)
    print("Restart and live SQLite snapshot restore PASS")
