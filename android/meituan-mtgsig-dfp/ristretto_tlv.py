"""MTG TLV envelope decoder/encoder for /api/ristretto DFP requests."""
import hashlib, struct, zlib

def nibble_swap(data: bytes) -> bytes:
    return bytes(((b << 4) | (b >> 4)) & 0xFF for b in data)

def read_varint(data: bytes, i: int):
    v = 0; shift = 0
    while True:
        b = data[i]; i += 1
        v |= (b & 0x7F) << shift
        if not (b & 0x80):
            return v, i
        shift += 7

def decode_request(body: bytes):
    if body[:4] != b'MTG\n':
        raise ValueError('bad magic')
    req_type, payload_len, crc = struct.unpack_from('<III', body, 4)
    payload = body[16:]
    if len(payload) != payload_len:
        raise ValueError(f'payload len {len(payload)} != {payload_len}')
    if zlib.crc32(payload) & 0xffffffff != crc:
        raise ValueError('crc mismatch')
    if payload[0] != 0x08:
        raise ValueError('unexpected outer tag')
    outer_len, pos = read_varint(payload, 1)
    if pos + outer_len != len(payload):
        raise ValueError('outer len mismatch')
    fields = {}
    while pos < len(payload):
        if payload[pos] != 0x07:
            raise ValueError(f'bad key marker at {pos}')
        pos += 1
        if payload[pos] != 0x05:
            raise ValueError(f'bad key string tag at {pos}')
        pos += 1
        klen, pos = read_varint(payload, pos)
        key = nibble_swap(payload[pos:pos+klen]).decode('utf-8'); pos += klen
        if payload[pos] != 0x05:
            raise ValueError(f'bad value string tag at {pos}')
        pos += 1
        vlen, pos = read_varint(payload, pos)
        val = nibble_swap(payload[pos:pos+vlen]); pos += vlen
        fields[key] = val
    return {
        'magic': 'MTG\n', 'request_type': req_type, 'payload_len': payload_len,
        'crc32': f'{crc:08x}', 'payload_sha256': hashlib.sha256(payload).hexdigest(),
        'outer_tag': '0x08', 'outer_len': outer_len, 'fields': fields,
    }

def varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7f
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)

def token(b: bytes) -> bytes:
    return b'\x05' + varint(len(b)) + nibble_swap(b)

def encode_request(fields):
    rec = bytearray()
    for k, v in fields:
        kb = k.encode() if isinstance(k, str) else k
        vb = v.encode() if isinstance(v, str) else v
        rec += b'\x07' + token(kb) + token(vb)
    payload = b'\x08' + varint(len(rec)) + bytes(rec)
    body = b'MTG\n' + struct.pack('<III', 1, len(payload), zlib.crc32(payload) & 0xffffffff) + payload
    return body
