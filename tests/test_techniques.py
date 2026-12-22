"""Agent 5: the ATT&CK table, the evidence rule, the threat-type rules and the confidence value."""

import json

import pytest

from agent_five import techniques as tech
from agent_five import threat_rules
from agent_five.report import make_report
from agent_five.techniques import ATTACK, MITRE, TECHNIQUES, details, evidence, weak_only
from agent_five.threat_rules import THREAT_TYPES, confidence, decide, rules, scores
from agent_two import behaviours as patterns
from agent_two import network
from agent_two.preprocess import preprocess
from examples.build import DEMOS
from tests.helpers import call, names, summary_of

EXPECTED = {
    "demo_ransomware.json": "Ransomware",
    "demo_info_stealer.json": "InfoStealer",
    "demo_rat.json": "RAT",
    "demo_loader_dropper.json": "Loader/Dropper",
    "demo_worm_botnet.json": "Worm/Botnet",
}


def test_every_technique_is_active_in_the_pinned_attack_version():
    assert ATTACK["version"] == "20.1" and tech.TABLE["attack_version"] == ATTACK["version"]
    assert len(TECHNIQUES) == 43
    for i, spec in TECHNIQUES.items():
        assert i in ATTACK["techniques"], f"{i} is not an active technique"
        assert i not in ATTACK["retired"]
        assert 3 <= len(spec["actions"]) <= 5 and spec["plain"].endswith(".")
        assert set(MITRE[i]["tactics"]) <= set(ATTACK["tactics"])
        assert MITRE[i]["url"].startswith("https://attack.mitre.org/techniques/T")
    # identifiers that MITRE retired or renumbered must not come back
    for old in ("T1562.001", "T1562.004", "T1060", "T1107", "T1064", "T1574.002"):
        assert old not in TECHNIQUES
    assert "Defense Evasion" not in ATTACK["tactics"] and set(tech.TACTIC_ORDER) <= set(ATTACK["tactics"])


def test_tables_use_only_behaviour_names_that_agent_two_produces():
    source = "".join(open(m.__file__, encoding="utf-8").read() for m in (patterns, network))
    produced = {label + " accessed" for label in patterns.STORES} | set(patterns.COMMAND_NAMES.values())
    used = {b for spec in TECHNIQUES.values() for level in ("strong", "weak") for b in spec.get(level, {}).get("behaviours", [])}
    used |= {b for spec in threat_rules.TYPES.values() for line in spec["evidence"] for b in line.get("behaviours", [])}
    for name in used:
        assert name in produced or f'"{name}"' in source, f"no pattern produces '{name}'"


def test_one_strong_piece_or_two_weak_pieces_from_different_sources():
    weak_signature = [("persistence_autorun", "Installs itself for autorun at Windows startup", 3)]
    s = summary_of(signatures=weak_signature)
    assert "T1547.001" not in evidence(s) and "T1547.001" in weak_only(s)
    strong = summary_of([call("RegSetValueExW", FullName="HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\U", ValueName="U", Buffer="C:\\a.exe")])
    assert "T1547.001" in evidence(strong)
    # two weak pieces count only when they come from different kinds of source
    check = [call("IsDebuggerPresent")]
    tick = ("antidebug_gettickcount", "Checks the tick count", 1)
    handler = ("antidebug_addvectoredexceptionhandler", "Adds a vectored exception handler", 1)
    assert "T1622" not in evidence(summary_of(check))  # one weak behaviour
    assert "T1622" not in evidence(summary_of(signatures=[tick, handler]))  # two weak signatures: same source
    both = summary_of(check, signatures=[tick])  # a behaviour and a signature
    assert "T1622" in evidence(both) and len(evidence(both)["T1622"]) == 2


def test_signature_with_a_mark_is_stronger_than_the_bare_name():
    spec = TECHNIQUES["T1547.001"]
    assert tech.signature_strength(spec, {"name": "persistence_autorun", "marks": []}) == "weak"
    assert tech.signature_strength(spec, {"name": "persistence_autorun", "marks": ["regkey: HKCU\\..\\Run\\x"]}) == "strong"
    assert tech.signature_strength(spec, {"name": "something_else", "marks": []}) is None


def test_generic_signatures_listed_as_not_used_never_count():
    for technique, name in (("T1622", "antidebug_setunhandledexceptionfilter"), ("T1622", "antidebug_guardpages"), ("T1497", "antivm_network_adapters"), ("T1497", "stealth_timeout")):
        spec = TECHNIQUES[technique]
        assert name in spec["not_used"]["signatures"] and spec["not_used"]["why"]
        assert tech.signature_strength(spec, {"name": name, "marks": []}) is None
    s = summary_of(signatures=[("antidebug_setunhandledexceptionfilter", "x", 1), ("antidebug_guardpages", "x", 1), ("stealth_timeout", "x", 1)])
    assert evidence(s) == {} and rules(s)["threat_type"] in ("Unknown", "Benign")


def test_rwx_memory_in_the_own_process_is_not_process_injection():
    s = summary_of(signatures=[("injection_rwx", "Creates RWX memory", 2)])
    assert "T1055" not in evidence(s)


def test_a_url_alone_is_not_command_and_control():
    s = summary_of(strings=["http://only-a-string.example/a"], summary={"files": ["C:\\a.txt"]})
    assert not {"T1071.001", "T1105", "T1041"} & set(evidence(s))


def test_family_names_do_not_decide_the_threat_type():
    labelled = summary_of(
        signatures=[("cape_detected_threat", "CAPE detected the Remcos malware family", 3)],
        detections=[{"family": "Remcos"}],
        avclass_detection="remcos",
        CAPE={"payloads": [{"cape_yara": [{"name": "Remcos"}]}], "configs": [{"Remcos": {"C2": "c2.demo-host.example:2404"}}]},
    )
    assert "Remcos" in labelled["family_names"]
    verdict = rules(labelled)
    assert verdict["threat_type"] in ("Unknown", "Benign") and verdict["techniques"] == []
    assert all(v["points"] == 0 for v in scores(labelled).values())


@pytest.mark.parametrize("name", sorted(DEMOS))
def test_each_demonstration_report_gets_its_threat_type(name):
    s = preprocess(DEMOS[name]())
    verdict = rules(s)
    assert verdict["threat_type"] == EXPECTED[name]
    report, flags = make_report(s, verdict)
    assert flags == [] and report["threat_type"] == EXPECTED[name] and report["threat_type_source"] == "answer"
    assert 3 <= len(report["mitigations"]) <= 5 and report["techniques"]
    assert report["category_scores"][EXPECTED[name]]["met"]


def test_demo_files_on_disk_match_the_builder():
    from examples import build

    for name, make in DEMOS.items():
        assert json.loads((build.HERE / name).read_text(encoding="utf-8")) == make()


def test_one_list_of_threat_types_everywhere():
    assert THREAT_TYPES == ["Ransomware", "InfoStealer", "RAT", "Worm/Botnet", "Loader/Dropper", "Trojan", "Benign", "Unknown"]
    assert set(threat_rules.LABELS.values()) <= set(THREAT_TYPES)
    assert set(threat_rules.SEVERITY) <= set(THREAT_TYPES) and set(threat_rules.PLAIN) == set(THREAT_TYPES)


def test_a_type_needs_points_from_two_kinds_of_evidence():
    # many renames alone: three points from one group, so the requirement is not met
    renames = [call("MoveFileWithProgressW", ExistingFileName=f"C:\\d\\f{i}.docx", NewFileName=f"C:\\d\\f{i}.docx.enc") for i in range(25)]
    s = summary_of(renames)
    table = scores(s)
    assert table["Ransomware"]["points"] == 3 and not table["Ransomware"]["met"]
    assert decide(s)[0] != "Ransomware"
    s = summary_of(renames, summary={"executed_commands": ["vssadmin delete shadows /all /quiet"]})
    assert decide(s)[0] == "Ransomware"


def test_network_traffic_alone_is_not_a_rat():
    s = summary_of([call("WSAConnect", ip="203.0.113.5", port="443"), call("GetAddrInfoW", NodeName="www.demo-host.example")])
    assert rules(s)["threat_type"] != "RAT"


def test_confidence_follows_the_evidence():
    weak = summary_of([call("MoveFileWithProgressW", ExistingFileName=f"C:\\d\\f{i}.docx", NewFileName=f"C:\\d\\f{i}.docx.enc") for i in range(25)], summary={"executed_commands": ["vssadmin delete shadows /all /quiet"]})
    strong = preprocess(DEMOS["demo_ransomware.json"]())
    low, high = (confidence("Ransomware", scores(s), s) for s in (weak, strong))
    assert 30 <= low < high <= 90
    empty = summary_of()
    assert rules(empty)["threat_type"] == "Benign" and rules(empty)["confidence"] == 25  # too short a trace to be sure
    quiet = summary_of([call("NtReadFile", HandleName="C:\\Windows\\win.ini")] * 1200)
    assert rules(quiet)["threat_type"] == "Benign" and rules(quiet)["confidence"] == 50
    assert confidence("Unknown", scores(empty), empty) == 25


def test_benign_is_not_given_when_something_suspicious_was_seen():
    s = summary_of(signatures=[("persistence_autorun", "Installs itself for autorun at Windows startup", 3)])
    assert rules(s)["threat_type"] == "Unknown"


def test_actions_are_concrete_and_come_from_the_supported_techniques():
    s = preprocess(DEMOS["demo_rat.json"]())
    report, _ = make_report(s, rules(s))
    allowed = {a for t in report["techniques"] for a in MITRE[t["id"]]["actions"]}
    assert set(report["mitigations"]) <= allowed and len(set(report["mitigations"])) == len(report["mitigations"])
    assert set(report["actions_by_technique"]) == {t["id"] for t in report["techniques"]}
    assert names(s) >= {"Keyboard hook", "Startup registry entry"}
    assert report["attack_version"] == "20.1" and report["iocs"]["domains"] == ["c2.rat-demo.example"]
