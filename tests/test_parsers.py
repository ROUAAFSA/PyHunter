import pytest

from pyhunter.parsers import is_evtx, parse_authlog, parse_evtx, parse_pcap
from pyhunter.schema import ParseError


def test_authlog_parses_fail_success_and_counts_malformed(tmp_path):
    f = tmp_path / "auth.log"
    f.write_text(
        "Nov 24 10:00:01 h sshd[1]: Failed password for root from 10.0.0.5 port 22 ssh2\n"
        "Nov 24 10:00:02 h sshd[1]: Failed password for invalid user bob from 10.0.0.5 port 22 ssh2\n"
        "Nov 24 10:00:03 h sshd[1]: Accepted password for root from 10.0.0.5 port 22 ssh2\n"
        "Nov 24 10:00:04 h CRON[9]: session opened\n"
        "this line is garbage\n")
    events, stats = parse_authlog(f, year=2026)
    assert [e.event_type for e in events] == ["auth_failure", "auth_failure", "auth_success"]
    assert events[1].user == "bob" and events[0].src_ip == "10.0.0.5"
    assert events[0].ref == "auth.log:1"
    assert stats["malformed"] == 1


def test_authlog_empty_is_an_error(tmp_path):
    f = tmp_path / "auth.log"
    f.write_text("")
    with pytest.raises(ParseError):
        parse_authlog(f)


XML = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
       '<EventID>4625</EventID><TimeCreated SystemTime="2026-11-24T10:00:00.5Z"/>'
       '<EventRecordID>7</EventRecordID></System><EventData><Data Name="TargetUserName">bob</Data>'
       '<Data Name="LogonType">10</Data><Data Name="IpAddress">10.0.0.5</Data></EventData></Event>\n'
       '<Event><System><EventID>4688</EventID></System></Event>\n')


def test_evtx_xml_export(tmp_path):
    f = tmp_path / "sec.xml"
    f.write_text(XML)
    assert is_evtx(f)
    events, stats = parse_evtx(f)
    assert len(events) == 1 and stats["skipped"] == 1
    e = events[0]
    assert (e.event_type, e.logon_type, e.index, e.user) == ("auth_failure", 10, 7, "bob")


def test_evtx_without_events_is_an_error(tmp_path):
    f = tmp_path / "sec.xml"
    f.write_text("not xml at all")
    with pytest.raises(ParseError):
        parse_evtx(f)


def test_corrupted_and_empty_pcap(tmp_path):
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"this is not a capture file" * 10)
    with pytest.raises(ParseError):
        parse_pcap(bad)
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(b"")
    with pytest.raises(ParseError):
        parse_pcap(empty)


def test_pcap_roundtrip_from_simulator(sims):
    scs, work = sims
    sc = scs["SC-01-full-attack-low"]
    kinds = {e.event_type for e in sc.events if e.source == "pcap"}
    assert {"tcp_syn", "dns_query"} <= kinds
