import json

from pyhunter.simulate import simulate

SC = {"id": "T", "seed": 5, "stealth": "low",
      "steps": [{"type": "port_scan", "ports": "1-50"}, {"type": "ssh_bruteforce", "attempts": 12},
                {"type": "ssh_success"}, {"type": "rdp_bruteforce", "attempts": 12},
                {"type": "dns_tunnel", "queries": 8}],
      "background": {"users_mistyping": 2, "normal_dns": 10, "web_traffic": 10}}


def test_same_seed_gives_identical_files(tmp_path):
    simulate(SC, tmp_path / "a")
    simulate(SC, tmp_path / "b")
    for name in ("capture.pcap", "auth.log", "security.xml", "ground_truth.json"):
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()


def test_different_seed_changes_output(tmp_path):
    simulate(SC, tmp_path / "a")
    simulate({**SC, "seed": 6}, tmp_path / "b")
    assert (tmp_path / "a" / "auth.log").read_bytes() != (tmp_path / "b" / "auth.log").read_bytes()


def test_ground_truth_labels_point_at_real_lines(tmp_path):
    truth = simulate(SC, tmp_path)
    assert [l["kind"] for l in truth["labels"]] == ["port_scan", "ssh_bruteforce", "compromise",
                                                    "rdp_bruteforce", "dns_tunnel"]
    lines = (tmp_path / "auth.log").read_text().splitlines()
    brute = next(l for l in truth["labels"] if l["kind"] == "ssh_bruteforce")
    assert len(brute["refs"]) == 12
    for ref in brute["refs"]:
        n = int(ref.split(":")[1])
        assert "Failed password" in lines[n - 1] and "10.0.0.5" in lines[n - 1]
    assert json.loads((tmp_path / "ground_truth.json").read_text())["scenario_id"] == "T"


def test_benign_scenario_has_no_labels(tmp_path):
    truth = simulate({"id": "B", "seed": 1, "duration": 600, "background": {"normal_dns": 20}}, tmp_path)
    assert truth["labels"] == []
