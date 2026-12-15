# net-dns-wire

RFC-1035 DNS wire-format packet encoder/decoder for A, AAAA, CNAME/NS/PTR, MX, and TXT records with compression-pointer support. Written in Python for networking, protocols, proxies, and parsers, it runs locally and its test suite is fully testable offline.

## Problem

DNS debugging needs wire-level eyes: flags, compression pointers, and TTLs are invisible in text tools. This codec builds queries and parses responses byte-for-byte.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Build a query packet as hex:

```bash
net-dns-wire query example.com --type AAAA --json
```

3. Parse a packet hex string:

```bash
net-dns-wire parse 12340100000100000000000007example03com00
```

## Architecture

Names encode as length-prefixed labels (IDNA); decoding follows 0xC0 compression pointers with loop protection (max 20 hops). Records decode per type: addresses via `ipaddress`, MX preference+exchange, TXT character-strings joined.

## Usage

```python
from net_dns_wire import build_query, parse_message

packet = build_query("example.com", "A")
print(parse_message(packet)["questions"])
```

CLI commands: `query NAME [--type T] [--id N]` and `parse [HEX]` (hex arg or stdin), each with `--json`.

## License

Apache-2.0. See [LICENSE](LICENSE).
