"""POST /parse: one file parses as before; 2 to 10 downloads of the same board
merge into one log; more than 10 files, a repeated name and a refused merge
give a JSON error. Invented VINs, names and token only.

Run with the parser installed (pip install -e .) and flask and flask-compress:
python -m pytest docker/test_app.py
"""
import gzip
import io
import json
import os
import struct
import sys
import tempfile

import pytest

pytest.importorskip("flask")
pytest.importorskip("flask_compress")

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import app as app_module  # noqa: E402
from zero_log_parser import parse_log  # noqa: E402

VIN_A = "538TESTA4NAB00001"     # invented, check digit valid
VIN_B = "538TESTB5NAB00002"     # invented, check digit valid
TOKEN = "test-token"            # invented
T0 = 1_700_000_000


def rev0_file(entries_bytes):
    """A minimal legacy MBB log: MBB magic, an a1a1a1a1 fencepost and an
    a2a2a2a2 event-log header pointing at the framed entries."""
    header = bytearray(0x600)
    header[0:4] = b"MBB\x00"
    header[0x26:0x2a] = b"\xa1\xa1\xa1\xa1"
    header[0x2a:0x2a + 20] = b"Jan  1 2020 00:00:00"
    start = 0x610
    header += b"\xa2\xa2\xa2\xa2"
    header += struct.pack("<III", start + len(entries_bytes), start, len(entries_bytes))
    header += b"\x00" * (start - len(header))
    return bytes(header) + bytes(entries_bytes)


def battery_status(t, event):
    """A type 0x33 entry at raw time t."""
    payload = bytearray(0x14)
    payload[0] = event
    payload[1] = 3
    struct.pack_into("<IIII", payload, 2, 350_000, 400_000, 300_000, 340_000)
    struct.pack_into("<h", payload, 0x12, 50)
    body = bytes([0x33]) + struct.pack("<I", t) + bytes(payload) + b"SN123\x00"
    assert b"\xb2" not in body and b"\xfe" not in body
    return bytes([0xb2, len(body) + 2]) + body


def log_bytes(*times):
    return rev0_file(b"".join(battery_status(t, (t // 60) % 3) for t in times))


# two downloads of one board: the second repeats the last two entries of the first
FIRST = log_bytes(T0, T0 + 60, T0 + 120, T0 + 180)
SECOND = log_bytes(T0 + 120, T0 + 180, T0 + 240)
NAME_1 = VIN_A + "_MBB_2026-01-01.bin"
NAME_2 = VIN_A + "_MBB_2026-02-01.bin"


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(app_module, "TOKEN", TOKEN)
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    tempfile.tempdir = None
    yield app_module.app.test_client()
    tempfile.tempdir = None


def post(client, files, fmt="json", gz=False, **form):
    """files: [(field, name, bytes)]"""
    data = dict(form, format=fmt)
    for field, name, content in files:
        data.setdefault(field, []).append((io.BytesIO(content), name))
    headers = {"X-Auth-Token": TOKEN}
    if gz:
        headers["Accept-Encoding"] = "gzip"
    return client.post("/parse", data=data, headers=headers, content_type="multipart/form-data")


def body_json(resp):
    raw = resp.get_data()
    if resp.headers.get("Content-Encoding") == "gzip":
        raw = gzip.decompress(raw)
    return json.loads(raw)


def without_run_fields(doc):
    """A JSON log without the fields that differ from run to run."""
    doc["metadata"].pop("generated_at", None)
    doc["metadata"].pop("source_file", None)
    return doc


def test_one_file_parses_as_the_parser_does(client, tmp_path):
    resp = post(client, [("file", NAME_1, FIRST)])
    assert resp.status_code == 200
    assert resp.mimetype == "application/json"
    assert resp.headers["X-Parse-Partial"] == "0"
    src = tmp_path / "ref" / NAME_1
    src.parent.mkdir()
    src.write_bytes(FIRST)
    parse_log(bin_file=str(src), output_file=str(tmp_path / "ref.json"), output_format="json",
              tz_code="America/New_York")
    ref = json.loads((tmp_path / "ref.json").read_text(encoding="utf-8"))
    got = body_json(resp)
    assert "source_files" not in got["log_info"]
    assert got["metadata"]["source_file"].endswith("/" + NAME_1)
    assert without_run_fields(got) == without_run_fields(ref)


def test_one_file_errors_are_unchanged(client):
    resp = post(client, [("file", "x.bin", b"not a log")])
    assert resp.status_code == 422
    assert resp.get_json()["error"] == "parse failed"
    assert post(client, []).get_json() == {"error": "no file field"}
    assert post(client, [("file", NAME_1, FIRST)], fmt="xml").status_code == 400


def test_one_numbered_field_is_one_file(client):
    one = body_json(post(client, [("file", NAME_1, FIRST)]))
    numbered = body_json(post(client, [("file[0]", NAME_1, FIRST)]))
    assert without_run_fields(numbered) == without_run_fields(one)


def test_several_files_merge(client):
    resp = post(client, [("file[1]", NAME_2, SECOND), ("file[0]", NAME_1, FIRST)])
    assert resp.status_code == 200 and resp.mimetype == "application/json"
    doc = body_json(resp)
    sources = doc["log_info"]["source_files"]
    assert [s["name"] for s in sources] == [NAME_1, NAME_2]     # by field number, not order sent
    assert [s["entries"] for s in sources] == [4, 3]
    assert len(doc["entries"]) == 5                               # two entries were in both files
    assert doc["log_info"]["vin"] == VIN_A
    assert {e["source_file"] for e in doc["entries"]} <= {0, 1}


def test_a_repeated_file_field_merges_in_the_order_sent(client):
    doc = body_json(post(client, [("file", NAME_2, SECOND), ("file", NAME_1, FIRST)]))
    assert [s["name"] for s in doc["log_info"]["source_files"]] == [NAME_2, NAME_1]
    assert len(doc["entries"]) == 5


def test_a_merge_as_text_and_compressed_like_one_file(client):
    files = [("file[0]", NAME_1, FIRST), ("file[1]", NAME_2, SECOND)]
    txt = post(client, files, fmt="txt", timezone="UTC")
    assert txt.status_code == 200 and txt.mimetype == "text/plain"
    assert VIN_A in txt.get_data(as_text=True)
    gz = post(client, files, gz=True)
    assert gz.status_code == 200 and gz.headers.get("Content-Encoding") == "gzip"
    assert len(body_json(gz)["entries"]) == 5


def test_more_than_ten_files_are_refused(client):
    files = [("file[%d]" % k, "%s_MBB_2026-01-%02d.bin" % (VIN_A, k + 1), FIRST) for k in range(11)]
    resp = post(client, files, gz=True)
    assert resp.status_code == 413
    assert resp.get_json() == {"error": "Up to 10 files can be combined at once."}
    assert "Content-Encoding" not in resp.headers


def test_ten_files_merge(client):
    files = [("file[%d]" % k, "%s_MBB_2026-01-%02d.bin" % (VIN_A, k + 1),
              log_bytes(T0 + 60 * k, T0 + 60 * k + 60)) for k in range(10)]
    doc = body_json(post(client, files))
    assert len(doc["log_info"]["source_files"]) == 10
    assert len(doc["entries"]) == 11


def test_two_files_with_the_same_name_are_refused(client):
    resp = post(client, [("file[0]", NAME_1, FIRST), ("file[1]", NAME_1, SECOND)])
    assert resp.status_code == 422
    assert resp.get_json() == {"error": "Two of the files have the same name: %s." % NAME_1}


def test_the_name_compared_is_the_name_saved(client):
    # secure_filename turns the space into an underscore
    resp = post(client, [("file[0]", "a b.bin", FIRST), ("file[1]", "a_b.bin", SECOND)])
    assert resp.status_code == 422
    assert resp.get_json() == {"error": "Two of the files have the same name: a_b.bin."}


@pytest.mark.parametrize("second, named", [
    # another bike: the parser names the two VINs
    ((VIN_B + "_MBB_2026-02-01.bin", SECOND), VIN_B),
    # a file that cannot be read: the parser names the file
    ((VIN_A + "_MBB_2026-03-01.bin", b"not a log"), VIN_A + "_MBB_2026-03-01.bin cannot be read"),
])
def test_a_refused_merge_gives_the_parsers_message(client, second, named):
    resp = post(client, [("file[0]", NAME_1, FIRST), ("file[1]",) + second], gz=True)
    assert resp.status_code == 422
    assert "Content-Encoding" not in resp.headers
    body = resp.get_json()
    assert list(body) == ["error"]
    assert body["error"].startswith("Cannot merge")
    assert named in body["error"]


def test_a_merge_needs_the_token(client):
    resp = client.post("/parse", data={"file[0]": (io.BytesIO(FIRST), NAME_1),
                                       "file[1]": (io.BytesIO(SECOND), NAME_2)},
                       content_type="multipart/form-data")
    assert resp.status_code == 401
