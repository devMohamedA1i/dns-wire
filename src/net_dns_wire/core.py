"""RFC 1035 DNS wire-format encoder/decoder."""

from __future__ import annotations

import ipaddress
import struct

TYPE_CODES = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
}
CODE_TYPES = {v: k for k, v in TYPE_CODES.items()}
HEADER = struct.Struct(">HHHHHH")


def encode_name(name):
    out = bytearray()
    for label in str(name).rstrip(".").split("."):
        if label:
            encoded = label.encode("idna")
            out.append(len(encoded))
            out.extend(encoded)
    out.append(0)
    return bytes(out)


def decode_name(data, offset):
    labels = []
    jumped = False
    next_offset = offset
    hops = 0
    while True:
        if offset >= len(data):
            raise ValueError("truncated DNS name")
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                next_offset = offset + 2
                jumped = True
            offset = pointer
            hops += 1
            if hops > 20:
                raise ValueError("compression pointer loop")
            continue
        offset += 1
        labels.append(data[offset : offset + length].decode("idna"))
        offset += length
    return ".".join(labels), (next_offset if jumped else offset)


def build_query(name, record_type="A", query_id=0x1234, recursion_desired=True):
    type_code = TYPE_CODES[str(record_type).upper()]
    flags = 0x0100 if recursion_desired else 0
    header = HEADER.pack(int(query_id) & 0xFFFF, flags, 1, 0, 0, 0)
    question = encode_name(name) + struct.pack(">HH", type_code, 1)
    return header + question


def _decode_rdata(data, offset, rtype, rdlen):
    raw = data[offset : offset + rdlen]
    if rtype == 1 and rdlen == 4:
        return str(ipaddress.IPv4Address(raw))
    if rtype == 28 and rdlen == 16:
        return str(ipaddress.IPv6Address(raw))
    if rtype in (2, 5, 12):
        name, _ = decode_name(data, offset)
        return name
    if rtype == 15:
        preference = struct.unpack(">H", raw[:2])[0]
        name, _ = decode_name(data, offset + 2)
        return {"preference": preference, "exchange": name}
    if rtype == 16:
        parts = []
        pos = 0
        while pos < rdlen:
            size = raw[pos]
            pos += 1
            parts.append(raw[pos : pos + size].decode("utf-8", errors="replace"))
            pos += size
        return " ".join(parts)
    return raw.hex()


def parse_message(data):
    raw = bytes(data)
    if len(raw) < HEADER.size:
        raise ValueError("truncated DNS header")
    qid, flags, qd, an, ns, ar = HEADER.unpack_from(raw, 0)
    offset = HEADER.size
    questions = []
    for _ in range(qd):
        name, offset = decode_name(raw, offset)
        qtype, qclass = struct.unpack_from(">HH", raw, offset)
        offset += 4
        questions.append({"name": name, "type": CODE_TYPES.get(qtype, qtype), "class": qclass})
    records = []
    total_rr = an + ns + ar
    for index in range(total_rr):
        name, offset = decode_name(raw, offset)
        rtype, rclass, ttl, rdlen = struct.unpack_from(">HHIH", raw, offset)
        offset += 10
        rdata = _decode_rdata(raw, offset, rtype, rdlen)
        offset += rdlen
        section = "answer" if index < an else "authority" if index < an + ns else "additional"
        records.append(
            {
                "name": name,
                "type": CODE_TYPES.get(rtype, rtype),
                "class": rclass,
                "ttl": ttl,
                "section": section,
                "data": rdata,
            }
        )
    return {
        "id": qid,
        "flags": {
            "qr": (flags >> 15) & 1,
            "opcode": (flags >> 11) & 0xF,
            "aa": (flags >> 10) & 1,
            "rd": (flags >> 8) & 1,
            "ra": (flags >> 7) & 1,
            "rcode": flags & 0xF,
        },
        "questions": questions,
        "records": records,
    }


def encode_record(name, record_type, ttl, value):
    type_code = TYPE_CODES[str(record_type).upper()]
    if type_code == 1:
        rdata = ipaddress.IPv4Address(str(value)).packed
    elif type_code == 28:
        rdata = ipaddress.IPv6Address(str(value)).packed
    elif type_code in (2, 5, 12):
        rdata = encode_name(str(value))
    elif type_code == 15:
        preference = int(value.get("preference", 10))
        rdata = struct.pack(">H", preference) + encode_name(str(value["exchange"]))
    elif type_code == 16:
        text = str(value).encode()
        rdata = bytes([len(text)]) + text if len(text) < 256 else b""
    else:
        raise ValueError(f"unsupported record type for encoding: {record_type}")
    return encode_name(name) + struct.pack(">HHIH", type_code, 1, int(ttl), len(rdata)) + rdata
