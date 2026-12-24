# SPDX-License-Identifier: Apache-2.0
import json
import re

import pytest
import simulate

from oqsbench import registry, site


@pytest.fixture
def results(tmp_path, monkeypatch):
    monkeypatch.setattr("sys.argv", ["simulate.py", str(tmp_path / "results")])
    simulate.main()
    return tmp_path / "results"


def edit(path, change):
    meta = json.loads(path.read_text())
    change(meta)
    path.write_text(json.dumps(meta))


def test_page_is_self_contained_and_its_data_is_intact(results, tmp_path):
    page = tmp_path / "out" / "index.html"
    assert len(site.build(results, page)) == 6
    text = page.read_text()
    assert not re.search(r"/\*(STYLE|SCRIPT|DATA)\*/", text)
    assert not re.search(r"""<(script|link|img)[^>]+(src|href)=""", text)
    data = json.loads(re.search(r'<script id="data"[^>]*>(.*?)</script>', text, re.DOTALL)[1])
    assert len(data["algorithms"]) == len(registry.load())
    assert {r["label"] for r in data["runs"]} == {"simulated-pc", "simulated-pi"}


def test_text_from_results_cannot_end_the_data_element(results, tmp_path):
    def change(meta):
        meta["system"]["cpu_model"] = "</script><script>alert(1)</script>"

    edit(next(results.glob("simulated-pc/*primitives*/meta.json")), change)
    site.build(results, tmp_path / "index.html")
    assert "alert(1)</script>" not in (tmp_path / "index.html").read_text()


def test_only_the_latest_finished_real_run_counts(results):
    original = next(results.glob("simulated-pc/*primitives*"))
    for name, change in {
        "newer": lambda m: m.update(started="2027-02-01T00:00:00+00:00"),
        "unfinished": lambda m: (m.update(started="2027-03-01T00:00:00+00:00"), m.pop("finished")),
        "trial": lambda m: (m.update(started="2027-04-01T00:00:00+00:00"),
                            m["settings"].update(profile="smoke")),
    }.items():
        copy = original.with_name(name)
        copy.mkdir()
        (copy / "summary.csv").write_text((original / "summary.csv").read_text())
        (copy / "meta.json").write_text((original / "meta.json").read_text())
        edit(copy / "meta.json", change)
    runs = [r for r in site.collect(results) if (r["label"], r["suite"]) == ("simulated-pc", "primitives")]
    assert [r["started"] for r in runs] == ["2027-02-01T00:00:00+00:00"]


def test_caveats_travel_with_the_numbers(results):
    def change(meta):
        meta["settings"]["profile"] = "quick"
        meta["failures"] = [{}]

    path = next(results.glob("simulated-pi/*protocols*/meta.json"))
    edit(path, change)
    caveats = site.load_run(path.parent)["caveats"]
    assert "simulated, not measured" in caveats
    assert any("quick profile" in c for c in caveats)
    assert "1 jobs failed" in caveats


def test_empty_results_make_a_valid_page(tmp_path):
    assert site.build(tmp_path, tmp_path / "index.html") == []
