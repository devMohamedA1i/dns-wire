import struct

from net_dns_wire import HEADER, build_query, encode_record, parse_message
from net_dns_wire.cli import main


def test_query_roundtrip():
    packet = build_query("Example.COM", "A", query_id=0xBEEF)
    parsed = parse_message(packet)
    assert parsed["id"] == 0xBEEF
    assert parsed["flags"]["rd"] == 1
    assert parsed["questions"][0]["name"] == "Example.COM"
    assert parsed["questions"][0]["type"] == "A"


def test_response_with_compression():
    query = build_query("example.com", "A", query_id=7)
    header = HEADER.pack(7, 0x8180, 1, 1, 0, 0)
    question = query[HEADER.size :]
    answer_name = b"\xc0\x0c"
    answer = answer_name + struct.pack(">HHIH", 1, 1, 300, 4) + bytes([93, 184, 216, 34])
    parsed = parse_message(header + question + answer)
    assert parsed["records"][0]["name"] == "example.com"
    assert parsed["records"][0]["data"] == "93.184.216.34"
    assert parsed["records"][0]["ttl"] == 300
    assert parsed["flags"]["qr"] == 1


def test_record_encoders():
    mx = encode_record(
        "example.com", "MX", 3600, {"preference": 10, "exchange": "mail.example.com"}
    )
    assert b"mail" in mx
    txt = encode_record("example.com", "TXT", 60, "hello")
    assert b"hello" in txt


def test_cli(capsys):
    assert main(["query", "example.com", "--type", "AAAA", "--json"]) == 0
    assert '"hex"' in capsys.readouterr().out
