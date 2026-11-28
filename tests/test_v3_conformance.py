"""Receipt v3-core corpus from Pipelock commit 89ba9038a."""

import json
import shutil
from pathlib import Path

import pytest

from pipelock_verify.__main__ import main

CORPUS = Path(__file__).parent / "conformance" / "v3"
REQUESTS = sorted(CORPUS.glob("*/request.json"))


def test_corpus_present():
    assert REQUESTS, "receipt v3 corpus is missing"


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
