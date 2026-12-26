"""Pure-Python x-sgext container codec (SG 6.8.261102).

Outer Base64 payload:
  [0]   0x24
  [1]   variant (0x13 / 0x14)
  [2]   k_odd   (XOR key for odd indices of plaintext)
  [3]   k_even  (XOR key for even indices of plaintext)
  [4:]  plaintext XOR alternating (k_even, k_odd); plaintext = 13B magic + latin1 text
"""
import base64

HEADER = bytes.fromhex("a103156b0a05b1264609100a00")


def decode(token: str) -> dict:
    raw = base64.b64decode(token + "=" * ((4 - len(token) % 4) % 4))
    if raw[0] != 0x24:
        raise ValueError("bad magic %02x" % raw[0])
    variant, k_odd, k_even = raw[1], raw[2], raw[3]
    masked = raw[4:]
    plain = bytes(c ^ (k_even if i % 2 == 0 else k_odd) for i, c in enumerate(masked))
    if plain[:13] != HEADER:
        raise ValueError("unexpected header " + plain[:13].hex())
    text = plain[13:].decode("latin1")
    head_s, _, rest = text.partition("_")
    head = head_s.split("#")
    segs = rest.split("_") if rest else []
    trailing = bool(segs and segs[-1] == "")
    if trailing:
        segs.pop()
    anon = segs[0] if segs else ""
    fields = []
    i = 1
    while i + 1 < len(segs):
        fields.append((segs[i], segs[i + 1]))
        i += 2
    if i != len(segs):
        raise ValueError("odd trailing segments")
    return {
        "variant": variant,
        "k_odd": k_odd,
        "k_even": k_even,
        "header": plain[:13],
        "text": text,
        "head": head,
        "anon": anon,
        "fields": fields,
        "field_map": dict(fields),
        "trailing": trailing,
    }


def encode(d: dict, variant=None, k_odd=None, k_even=None, text=None) -> str:
    if text is None:
        rest = d.get("anon", "")
        for k, v in d.get("fields", []):
            rest += "_" + str(k) + "_" + str(v)
        if d.get("trailing"):
            rest += "_"
        text = "#".join(d["head"]) + "_" + rest
    variant = d["variant"] if variant is None else variant
    k_odd = d["k_odd"] if k_odd is None else k_odd
    k_even = d["k_even"] if k_even is None else k_even
    plain = HEADER + text.encode("latin1")
    masked = bytes(c ^ (k_even if i % 2 == 0 else k_odd) for i, c in enumerate(plain))
    raw = bytes([0x24, variant, k_odd, k_even]) + masked
    return base64.b64encode(raw).decode("ascii")
