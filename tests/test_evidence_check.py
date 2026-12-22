"""The evidence check: statements in an answer that the summary does not support are flagged."""

import pytest

from pathlib import Path

from agent_five.evidence_check import CLAIMS, check, unsupported_claims
from agent_five.techniques import TECHNIQUES
from agent_five.report import make_report
from agent_five.threat_rules import rules
from agent_two.preprocess import preprocess
from examples.build import DEMOS
from tests.helpers import USER, call, summary_of

RUN = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"
PROGRAM = "C:\\Program Files\\Demo Tool\\helper service.exe"


def evidence_summary():
    return summary_of(
        [
            call("RegSetValueExW", FullName=RUN, ValueName="Updater", Buffer=PROGRAM),
            call("GetAddrInfoW", NodeName="c2.demo-host.example"),
            call("WSAConnect", ip="203.0.113.7", port="8081"),
            call("NtWriteFile", HandleName=PROGRAM, Buffer="MZ\\x90"),
        ],
        summary={"write_files": [PROGRAM], "write_keys": [RUN], "mutexes": ["Global\\DemoMutex01"]},
    )


def out(summary="The sample ran.", threat_type="Unknown", techniques=(), mitigations=(), iocs=()):
    return dict(summary=summary, threat_type=threat_type, techniques=list(techniques), mitigations=list(mitigations), iocs=list(iocs), confidence=60, severity="Medium")


def test_statements_backed_by_the_evidence_pass():
    s = evidence_summary()
    text = (
        f"The sample wrote {PROGRAM} and added the value {RUN} so that it starts at sign-in (persistence). "
        "It resolved c2.demo-host.example and connected to 203.0.113.7:8081."
    )
    assert check(s, out(text, "Trojan", ["T1547.001", "T1571"], iocs=["203.0.113.7", "c2.demo-host.example", PROGRAM])) == []


@pytest.mark.parametrize(
    "text, flag",
    [
        ("It contacted http://evil.demo-other.example/gate.php.", "http://evil.demo-other.example/gate.php"),
        ("It connected to 198.51.100.23.", "198.51.100.23"),
        ("It connected to 203.0.113.7:9999.", "203.0.113.7:9999"),
        ("It resolved update.demo-other.example.", "update.demo-other.example"),
        ("It dropped C:\\Windows\\Temp\\payload.dll.", "C:\\Windows\\Temp\\payload.dll"),
        ("It started svchost32.exe.", "svchost32.exe"),
        ("It wrote HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\Evil.", "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\Evil"),
        ("The file hash is " + "ab" * 32 + ".", "ab" * 32),
        ("It exploits CVE-2017-0144.", "CVE-2017-0144"),
        ("It mailed the data to drop@demo-other.example.", "drop@demo-other.example"),
        ("This is consistent with T1486.", "T1486"),
    ],
)
def test_invented_indicators_are_flagged(text, flag):
    assert flag in check(evidence_summary(), out(text))


@pytest.mark.parametrize(
    "text, claim",
    [
        ("It encrypts the user's documents.", "encryption"),
        ("It records keystrokes with a keylogger.", "keylogging"),
        ("It injects code into explorer.", "process injection"),
        ("It steals saved passwords.", "credential theft"),
        ("It spreads to other computers.", "spreading"),
        ("It takes a screenshot of the desktop.", "screen capture"),
        ("It disables Windows Defender.", "security tools disabled"),
        ("It downloads a second stage.", "download"),
    ],
)
def test_behaviour_named_without_evidence_is_flagged(text, claim):
    assert "unsupported claim: " + claim in check(evidence_summary(), out(text))


@pytest.mark.parametrize(
    "text, claim",
    [
        ("It installs a Windows service to survive a reboot.", "service or driver installed"),
        ("It registers itself to run at every boot.", "persistence"),
        ("It turns off Windows Defender.", "security tools disabled"),
        ("It logs every key the user presses.", "keylogging"),
        ("It reads the passwords saved in Chrome.", "browser data"),
        ("It lists the saved Wi-Fi networks.", "Wi-Fi settings"),
        ("It creates a scheduled task.", "scheduled task"),
        ("It checks whether it runs in a virtual machine.", "analysis evasion"),
        ("It mines cryptocurrency.", "cryptocurrency mining"),
        ("It wipes the master boot record.", "boot record or disk wiping"),
        ("It joins an IRC channel.", "IRC"),
        ("It gives the attacker remote control of the computer.", "remote control"),
    ],
)
def test_behaviours_in_other_words_are_flagged_too(text, claim):
    assert "unsupported claim: " + claim in check(summary_of(), out(text))


def test_a_claim_is_supported_by_a_technique_a_behaviour_a_signature_a_type_or_a_list():
    assert all(c["name"] and c["words"] for c in CLAIMS) and len({c["name"] for c in CLAIMS}) == len(CLAIMS)
    # behaviour pattern and technique: the startup entry of evidence_summary()
    assert check(evidence_summary(), out("It adds a Run key so that it starts with Windows.")) == []
    # sandbox signature: no technique in the table covers IRC, but CAPE's signature does
    assert check(summary_of(signatures=[("network_irc", "Connects to an IRC server", 2)]), out("It joins an IRC channel.")) == []
    # a filled part of the summary: the connection of evidence_summary()
    assert check(evidence_summary(), out("It contacts a remote server.")) == []
    assert check(summary_of(), out("It contacts a remote server.")) == ["unsupported claim: network communication"]
    # threat type met in the scored table: the ransomware example
    assert check(preprocess(DEMOS["demo_ransomware.json"]()), out("It locks the documents of the user.", "Ransomware")) == []


def test_defanged_indicators_are_read_as_the_real_ones():
    s = evidence_summary()
    assert check(s, out("It resolved c2[.]demo-host[.]example and connected to 203[.]0[.]113[.]7.")) == []
    assert check(s, out("It fetched hxxp://evil[.]demo-other[.]example/a.bin.")) == ["http://evil.demo-other.example/a.bin"]
    assert check(s, out(iocs=["c2[.]demo-host[.]example"])) == []


def test_mutex_names_and_named_programs_are_checked():
    s = evidence_summary()
    assert check(s, out("It created the mutex Global\\DemoMutex01.")) == []
    assert check(s, out("It created the mutex Global\\OtherMutex77.")) == ["Global\\OtherMutex77"]
    assert check(s, out("It creates a mutex that prevents a second copy.")) == []
    assert check(s, out("It ran vssadmin and netsh.")) == ["unsupported claim: backups removed", "unsupported program: netsh", "unsupported program: vssadmin"]
    assert check(summary_of(summary={"executed_commands": ["netsh  wlan show profile"]}), out("It ran netsh.")) == []


def test_an_invented_part_after_a_known_item_is_flagged():
    s = evidence_summary()
    assert check(s, out(f"It wrote {RUN}.")) == []
    assert check(s, out(f"It wrote {RUN}\\Backup.")) == [RUN + "\\Backup"]
    assert check(s, out(f"It wrote {PROGRAM}.")) == []
    assert check(s, out(f"It wrote {PROGRAM}.bak.")) != []
    # a folder with its closing backslash is supported by the files below it
    assert check(s, out("It wrote into C:\\Program Files\\Demo Tool\\.")) == []


def test_words_inside_an_indicator_are_not_claims():
    s = summary_of(summary={"mutexes": ["Global\\ransom_id=77"], "write_files": ["C:\\Temp\\keylogger_notes.txt"]})
    assert check(s, out("It created the mutex Global\\ransom_id=77 and wrote C:\\Temp\\keylogger_notes.txt.")) == []


def test_a_denial_is_not_a_claim():
    s = evidence_summary()
    for text in ("No file encryption was observed.", "There is no evidence of keylogging or process injection.", "It does not steal passwords."):
        assert check(s, out(text)) == []
    # the same word later, without a denial, is a claim
    assert "unsupported claim: encryption" in check(s, out("No keylogging was seen. It encrypts files."))


def test_technique_family_and_type_are_checked():
    s = evidence_summary()
    assert "T1486" in check(s, out(techniques=["T1486"]))
    assert "unsupported family: emotet" in check(s, out("This is the Emotet banking trojan."))
    assert "unsupported classification: Ransomware" in check(s, out(threat_type="Ransomware"))
    assert "unsupported classification: Benign" in check(s, out(threat_type="Benign"))
    assert check(s, out(threat_type="Unknown")) == []
    assert "invented.demo-other.example" in check(s, out(iocs=["invented.demo-other.example"]))


def test_a_name_used_as_a_family_name_is_flagged_even_when_the_dictionary_does_not_know_it():
    s = evidence_summary()
    assert check(s, out("This is the Conficker worm.")) == ["unsupported claim: spreading", "unsupported family: conficker"]
    assert check(s, out("It looks like a variant of Zzyzx.")) == ["unsupported family: zzyzx"]
    # ordinary capitalised words, technique numbers and names that are in the evidence are not family names
    for text in ("This Windows malware ran once.", "A Trojan loader was not seen.", "The Updater malware wrote a value.", "It is a sample of unknown origin."):
        assert not [f for f in check(s, out(text)) if f.startswith("unsupported family")], text


def test_family_names_in_the_report_are_allowed_only_when_the_model_was_shown_them():
    s = summary_of(detections=[{"family": "Remcos"}])
    text = out("The sandbox labels this sample Remcos.")
    assert "unsupported family: remcos" in check(s, text, families_shown=False)
    assert check(s, text, families_shown=True) == []


def test_ordinary_names_are_not_mistaken_for_indicators():
    s = summary_of(summary={"files": [f"C:\\{n}\\library.ocx" for n in range(5)]})
    assert make_report(s, rules(s))[1] == []
    # abbreviations and version numbers are not indicators
    assert check(evidence_summary(), out("The program reads files, e.g. settings. Version 10.0 of Windows was used.")) == []
    # a program name is an indicator: it passes only when the evidence contains it (the check is strict on purpose)
    assert check(evidence_summary(), out("It uses kernel32.dll functions.")) == ["kernel32.dll"]
    assert check(evidence_summary(), out("It runs helper service.exe.")) == []


@pytest.mark.parametrize("name", sorted(DEMOS))
def test_the_rules_own_summary_never_raises_a_flag(name):
    s = preprocess(DEMOS[name]())
    assert check(s, rules(s)) == []


def test_flagged_answer_is_replaced_and_marked_for_review():
    s = preprocess(DEMOS["demo_rat.json"]())
    bad = out("It encrypts files and contacts http://evil.demo-other.example/.", "Ransomware", ["T1486", "T1056.001"], ["Pay nothing."])
    report, flags = make_report(s, bad)
    assert {"T1486", "http://evil.demo-other.example/", "unsupported claim: encryption", "unsupported classification: Ransomware"} <= set(flags)
    assert report["review_needed"] and report["confidence"] <= 50
    assert report["threat_type"] == "RAT" and report["threat_type_source"] == "rules" and report["model_threat_type"] == "Ransomware"
    assert "evil.demo-other.example" not in report["summary"] and "encrypt" not in report["summary"]
    assert [t["id"] for t in report["techniques"]] == ["T1056.001"]  # only the supported one is kept
    assert report["model_advice"] == []  # advice from a flagged answer is not shown


@pytest.mark.parametrize("named", ["Unknown", "Trojan"])
def test_the_rules_decide_the_threat_type_when_the_answer_names_another(named):
    s = preprocess(DEMOS["demo_rat.json"]())
    answer = out("It installs a keyboard hook and adds a Run key value.", named, ["T1056.001", "T1547.001"], [])
    report, _ = make_report(s, answer)
    assert report["threat_type"] == "RAT" and report["threat_type_source"] == "rules" and report["model_threat_type"] == named
    assert "decided by the rules" in report["limited"]


def test_clean_answer_is_kept_and_extra_advice_is_shown_apart():
    s = preprocess(DEMOS["demo_rat.json"]())
    good = out("It installs a keyboard hook and adds a Run key value.", "RAT", ["T1056.001", "T1547.001"], ["Tell the user to change passwords typed on this host."])
    report, flags = make_report(s, good)
    assert flags == [] and not report["review_needed"]
    assert report["summary"] == good["summary"] and report["threat_type_source"] == "answer"
    assert report["model_advice"] == good["mitigations"]
    assert {t["id"] for t in report["other_techniques"]} == set(report["actions_by_technique"]) - {"T1056.001", "T1547.001"}


def test_benign_answer_against_suspicious_evidence():
    s = summary_of(signatures=[("persistence_autorun", "Installs itself for autorun at Windows startup", 3)])
    report, flags = make_report(s, out("No concerns.", "Benign"))
    assert flags and report["threat_type"] == "Unknown" and report["confidence"] <= 50


def test_paths_with_spaces_are_matched_whole():
    s = evidence_summary()
    assert check(s, out(f"It wrote {PROGRAM}.")) == []
    assert check(s, out(f"It wrote {USER}\\Documents\\My Notes\\plan.docx.")) != []


@pytest.mark.parametrize("technique", sorted(TECHNIQUES))
def test_each_plain_sentence_claims_only_what_its_own_technique_shows(technique):
    sentence = TECHNIQUES[technique]["plain"]
    assert unsupported_claims(sentence, {"behaviours": []}, {technique: ["evidence"]}) == []


def test_the_rules_never_flag_themselves_on_the_development_reports():
    import gzip
    import json

    folder = Path(__file__).resolve().parent.parent / "data" / "dev_reports"
    reports = sorted(folder.glob("*.json.gz"))
    if not reports:
        pytest.skip("the development reports are not in this copy of the project")
    for path in reports:
        s = preprocess(json.loads(gzip.open(path).read()))
        assert check(s, rules(s)) == [], path.name[:12]
