"""Receipt v3-core corpus from Pipelock commit 89ba9038a.

The shared corpus ships as one archive so the source diff stays reviewable;
its digest is pinned and it is unpacked into a temporary directory.
"""

import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

import pytest

from pipelock_verify.__main__ import main

ARCHIVE = Path(__file__).parent / "conformance" / "receipt-v3-corpus.tar.gz"
ARCHIVE_SHA256 = "87397f0cab0bd3faa260a995bb1c9c02c90b1149e0063f1f33b2a51260e8fa1d"


def _unpack_corpus() -> Path:
    data = ARCHIVE.read_bytes()
    assert hashlib.sha256(data).hexdigest() == ARCHIVE_SHA256, "receipt v3 corpus archive changed"
    target = Path(tempfile.mkdtemp(prefix="receipt-v3-corpus-"))
    with tarfile.open(ARCHIVE, mode="r:gz") as tar:
        for member in tar.getmembers():
            name = PurePosixPath(member.name)
            if not member.isfile() or name.is_absolute() or ".." in name.parts:
                raise ValueError(f"unexpected corpus archive member: {member.name}")
            destination = target.joinpath(*name.parts)
            destination.parent.mkdir(parents=True, exist_ok=True)
            source = tar.extractfile(member)
            assert source is not None
            destination.write_bytes(source.read())
    return target


CORPUS = _unpack_corpus()
REQUESTS = sorted(CORPUS.glob("*/request.json"))


def test_corpus_present():
    assert len(REQUESTS) == 404, "receipt v3 corpus is incomplete"


@pytest.mark.parametrize("first", ["verify", "decision"])
def test_v3_modules_import_in_either_order(first):
    second = "decision" if first == "verify" else "verify"
    code = f"import pipelock_verify.v3.{first}, pipelock_verify.v3.{second}"
    subprocess.run([sys.executable, "-c", code], check=True, cwd=Path(__file__).parent.parent)


def flags(request):
    args = []
    for field, flag in (
        ("keys", "--key"),
        ("accept_discontinuities", "--accept-discontinuity"),
        ("allow_partial_histories", "--allow-partial-history"),
        ("expect_heads", "--expect-head"),
        ("expect_sequences", "--expect-seq"),
    ):
        for value in request.get(field, []):
            args.extend((flag, value))
    for field, flag in (("expect_lineage", "--expect-lineage"), ("format", "--format")):
        if field in request:
            args.extend((flag, request[field]))
    for field, flag in (("allow_unpinned", "--allow-unpinned"), ("allow_prefix", "--allow-prefix")):
        if request.get(field):
            args.append(flag)
    return args


@pytest.mark.parametrize("request_path", REQUESTS, ids=lambda p: p.parent.name)
def test_v3_corpus(request_path, tmp_path, capsys):
    vector = request_path.parent
    request = json.loads(request_path.read_bytes())
    inputs = request["inputs"]
    for name in inputs:
        assert "\\" not in name and all(part not in ("", ".", "..") for part in name.split("/"))
    if request.get("legacy"):
        for name in inputs:
            assert main(["v3", "--claims", str(vector / name)]) == 0
            assert capsys.readouterr().out == "false\n"
        return
    core = vector / "projection.core.json"
    expected = (core if core.is_file() else vector / "projection.json").read_bytes()
    expected_exit = json.loads(expected)["exit_code"]
    if core.is_file() and expected_exit == 0:
        assert json.loads((vector / "projection.json").read_bytes())["exit_code"] == 0
    if request.get("directory"):
        for name in inputs:
            target = tmp_path / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(vector / name, target)
        paths = [str(tmp_path)]
    else:
        paths = [str(vector / name) for name in inputs]
    assert main(["v3", *flags(request), "--output", "projection", "--", *paths]) == expected_exit
    assert capsys.readouterr().out.encode() == expected
