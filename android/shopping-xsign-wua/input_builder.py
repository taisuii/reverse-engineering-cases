"""MTOP 22-field INPUT string builder (derived from decompiled tb.n9f.f)."""
import hashlib


def _a(v):
    return "" if v is None or v == "null" else str(v)


def md5hex(s: str) -> str:
    return hashlib.md5(s.encode("utf-8")).hexdigest()


def build_input(p: dict, app_key: str, use_wua: bool = False) -> str:
    """Build the 22-field MTOP signature INPUT plaintext string."""
    out = "&".join([
        _a(p.get("utdid")), _a(p.get("uid")), _a(p.get("reqbiz-ext")), str(app_key),
        md5hex(p.get("data", "")), _a(p.get("t")), _a(p.get("api")).lower(), _a(p.get("v")),
        _a(p.get("sid")), _a(p.get("ttid")), _a(p.get("deviceId")), _a(p.get("lat")), _a(p.get("lng")),
    ]) + "&"
    ext = _a(p.get("extdata"))
    if use_wua:
        out += ext + "&"
    elif ext:
        out += ext + "&"
    out += "&".join([
        _a(p.get("x-features")), _a(p.get("routerId")), _a(p.get("placeId")), _a(p.get("open-biz")),
        _a(p.get("mini-appkey")), _a(p.get("req-appkey")), _a(p.get("accessToken")), _a(p.get("open-biz-data")),
    ])
    return out
