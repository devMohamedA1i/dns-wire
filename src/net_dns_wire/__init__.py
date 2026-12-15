"""DNS wire format codec."""

from .core import (
    HEADER,
    build_query,
    decode_name,
    encode_name,
    encode_record,
    parse_message,
)

__version__ = "0.1.0"
__all__ = [
    "HEADER",
    "build_query",
    "decode_name",
    "encode_name",
    "encode_record",
    "parse_message",
]
