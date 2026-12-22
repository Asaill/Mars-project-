"""The whole pipeline, from an upload to the stored report, for both kinds of input: known malware and a harmless program."""

from agent_five.techniques import TECHNIQUES
from examples.build import USER, call, process, report

from tests.helpers import STORED, analyze, answer, client, fake_model

DOC = USER + "\\Documents\\shopping_list.txt"
KEY = "HKEY_CURRENT_USER\\Software\\PlainEdit\\Settings"


def harmless():
    """The trace of a text editor that opens one document, reads its settings and saves the file."""
    calls = [
        call("LdrLoadDll", FileName="C:\\Windows\\System32\\comctl32.dll"),
        call("RegOpenKeyExW", category="registry", FullName=KEY),
        call("NtCreateFile", category="filesystem", FileName=DOC, DesiredAccess="GENERIC_READ"),
        call("NtReadFile", category="filesystem", HandleName=DOC),
        call("NtWriteFile", category="filesystem", HandleName=DOC, Buffer="milk, bread, tea"),
    ]
    return report("plainedit.exe", [process(3120, "plainedit.exe", "C:\\Program Files\\PlainEdit\\plainedit.exe", calls)], summary={"read_files": [DOC], "write_files": [DOC], "read_keys": [KEY]})


def whole_pipeline_ran(run):
    assert [p["agent"][0] for p in run["pipeline"]] == list("123456")
    assert client.get(f"/api/runs/{run['id']}").json()["report"] == run["report"]  # the report was stored
    assert client.get(f"/api/runs/{run['id']}/download").status_code == 200


def test_known_malware_goes_through_the_whole_pipeline():
    for sha in STORED:
        run = analyze(sha256=sha).json()
        whole_pipeline_ran(run)
        r = run["report"]
        assert r["threat_type"] != "Benign" and r["behaviours"] and r["mitigations"], sha
        assert all(t["id"] in TECHNIQUES for t in r["techniques"]), sha


def test_a_harmless_program_goes_through_the_whole_pipeline_and_is_not_called_malicious():
    run = analyze(upload=harmless(), filename="plainedit.json").json()
    whole_pipeline_ran(run)
    r = run["report"]
    assert r["threat_type"] == "Benign" and r["severity"] == "Low"
    assert r["techniques"] == [] and r["behaviours"] == [] and r["other_techniques"] == []
    assert "No malicious behaviour was found" in r["summary"] and "does not prove" in r["summary"]
    empty = [kind for kind, values in r["iocs"].items() if not values]
    assert {"ips", "domains", "urls", "mutexes", "commands"} <= set(empty)  # empty lists, not missing keys


def test_an_empty_report_gives_valid_empty_lists():
    run = analyze(upload={"behavior": {"processes": [], "summary": {}}, "signatures": []}, filename="quiet.json").json()
    whole_pipeline_ran(run)
    assert run["report"]["threat_type"] == "Benign" and run["report"]["techniques"] == []
    assert all(values == [] for kind, values in run["report"]["iocs"].items() if kind != "hashes")
    assert run["summary"]["stats"]["calls_before"] == 0


def test_a_model_that_calls_a_harmless_program_malicious_is_not_believed(monkeypatch):
    fake_model(monkeypatch, answer(behavioral_summary="The sample is ransomware that encrypts the files of the user.", threat_type="Ransomware", mitre_techniques=["T1486"], confidence=95))
    run = analyze(upload=harmless(), filename="plainedit.json", model="ollama/test-model").json()
    r = run["report"]
    assert r["review_needed"] and r["threat_type"] != "Ransomware" and r["techniques"] == []
    assert "T1486" not in str(r["summary"]) and r["confidence"] <= 50
