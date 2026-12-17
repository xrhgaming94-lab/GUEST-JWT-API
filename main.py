#!/usr/bin/env python3
"""
main.py — Clean Direct-Only OB56 JWT API (Vercel & Local Ready)
Supports: uid+password, access_token, eat_token
Response: region, token, token_access, account_id
"""

import base64
import json
import os
import random
import re
import time
import uuid
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, urljoin, urlparse

import httpx
from Crypto.Cipher import AES
from flask import Flask, jsonify, request
from flask_cors import CORS
from google.protobuf import json_format

import FreeFire_pb2   # LoginRes schema for JWT extraction

# === Settings (OB56) ===
MAIN_KEY = b"4>!?DMF*4U+:T$.4"
MAIN_IV = b"tru1*eN!tIC.b}j~"
RELEASE_VERSION = "OB56"
CLIENT_VERSION = "1.135.2"
CLIENT_VERSION_CODE = "2019121489"
USERAGENT = "UnityPlayer/2022.3.47f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"
LOGIN_URL = "https://loginbp.ppmainecoonghj.com/MajorLogin"
CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
CLIENT_ID = "100067"

OAUTH_SERVERS = (
    "https://ffmconnect.live.gop.garenanow.com/oauth/guest/token/grant",
    "https://100067.connect.garena.com/oauth/guest/token/grant",
    "https://ffmconnect.ppmainecoonghj.com/oauth/guest/token/grant",
)

INSPECT_SERVERS = (
    "https://100067.connect.garena.com/oauth/token/inspect",
    "https://ffmconnect.live.gop.garenanow.com/oauth/token/inspect",
    "https://ffmconnect.ppmainecoonghj.com/oauth/token/inspect",
)

UA_POOL = (
    "GarenaMSDK/4.0.44(MI 9 SE ;Android 10;en;US;app 1.135.2 2019121489;)",
    "GarenaMSDK/4.0.44(SM-G998B;Android 13;en;IN;app 1.135.2 2019121489;)",
    "GarenaMSDK/4.0.44(Redmi Note 12;Android 14;en;IN;app 1.135.2 2019121489;)",
)

JWT_RE = re.compile(rb"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+")

# === Flask App ===
app = Flask(__name__)
app.json.sort_keys = False
CORS(app)

_transport = httpx.HTTPTransport(verify=False, local_address="0.0.0.0", retries=2)
http_client = httpx.Client(
    timeout=httpx.Timeout(15.0, connect=10.0),
    limits=httpx.Limits(max_connections=100, max_keepalive_connections=40),
    transport=_transport,
    follow_redirects=False,
)


# === Crypto & Protobuf Helpers ===
def pad(text: bytes) -> bytes:
    padding_length = AES.block_size - (len(text) % AES.block_size)
    return text + bytes([padding_length] * padding_length)


def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(plaintext))


def encode_varint(value: int) -> bytes:
    parts = []
    while value > 0x7F:
        parts.append((value & 0x7F) | 0x80)
        value >>= 7
    parts.append(value & 0x7F)
    return bytes(parts)


def encode_key(field_number: int, wire_type: int) -> bytes:
    return encode_varint((field_number << 3) | wire_type)


def encode_string(field_number: int, value: str) -> bytes:
    if value is None:
        return b""
    data = value.encode("utf-8")
    return encode_key(field_number, 2) + encode_varint(len(data)) + data


def encode_varint_field(field_number: int, value: int) -> bytes:
    return encode_key(field_number, 0) + encode_varint(value)


def decode_jwt_claims(token: str) -> Dict[str, Any]:
    try:
        p = token.split(".")[1]
        p += "=" * (-len(p) % 4)
        return json.loads(base64.urlsafe_b64decode(p))
    except Exception:
        return {}


# === Protobuf LoginRes based JWT extraction ===
def _find_proto_start(data: bytes) -> int:
    """LoginRes protobuf kabhi kabhi junk bytes ke baad start hota hai."""
    idx = data.find(b"\x12\x03IND")
    if idx != -1:
        for i in range(idx - 1, max(idx - 30, -1), -1):
            if data[i] == 0x08:
                return i
    jwt_marker = data.find(b"eyJ")
    if jwt_marker != -1:
        for i in range(jwt_marker - 1, max(jwt_marker - 200, -1), -1):
            if data[i] == 0x08:
                return i
    return data.find(b"\x08")


def _parse_login_res(buf: bytes) -> Optional[FreeFire_pb2.LoginRes]:
    """FreeFire_pb2.LoginRes parse karo (best-effort)."""
    try:
        msg = FreeFire_pb2.LoginRes()
        msg.ParseFromString(buf)
        if msg.token:
            return msg
    except Exception:
        pass
    return None


def extract_login_response(resp_bytes: bytes) -> Tuple[str, Dict[str, Any]]:
    """
    OB56 MajorLogin response se LoginRes parse karke JWT + metadata nikaalo.
    Order:
      1) Direct LoginRes parse (raw bytes)
      2) find_proto_start + LoginRes parse
      3) Raw JWT regex fallback
      4) AES decrypt fallback
    """
    # 1) direct parse
    msg = _parse_login_res(resp_bytes)
    if msg and msg.token:
        return msg.token, {
            "account_id": str(msg.account_id or ""),
            "lock_region": msg.lock_region or "",
            "noti_region": msg.noti_region or "",
            "server_url": msg.server_url or "",
        }

    # 2) find start + parse
    start = _find_proto_start(resp_bytes)
    if start != -1:
        msg = _parse_login_res(resp_bytes[start:])
        if msg and msg.token:
            return msg.token, {
                "account_id": str(msg.account_id or ""),
                "lock_region": msg.lock_region or "",
                "noti_region": msg.noti_region or "",
                "server_url": msg.server_url or "",
            }

    # 3) raw JWT regex
    m = JWT_RE.search(resp_bytes)
    if m:
        return m.group(0).decode("utf-8", "ignore"), {}

    # 4) AES decrypt fallback
    for offset in (0, 1, 8, 16, 32):
        chunk = resp_bytes[offset:]
        if len(chunk) < 16 or len(chunk) % 16:
            continue
        try:
            dec = AES.new(MAIN_KEY, AES.MODE_CBC, MAIN_IV).decrypt(chunk)
            msg = _parse_login_res(dec)
            if msg and msg.token:
                return msg.token, {
                    "account_id": str(msg.account_id or ""),
                    "lock_region": msg.lock_region or "",
                    "noti_region": msg.noti_region or "",
                    "server_url": msg.server_url or "",
                }
            m = JWT_RE.search(dec)
            if m:
                return m.group(0).decode("utf-8", "ignore"), {}
        except Exception:
            continue

    return "", {}


def build_login_req_raw(open_id: str, access_token: str, region: str, platform: str = "4") -> bytes:
    """
    OB56 raw MajorLogin protobuf — exact fields from working capture.
    platform: inspect/guest se aata hai (default "4").
    Fields 23 (open_id_type), 99 (orign_platform_type), 100 (platform) dynamic.
    """
    plat = str(platform) if platform is not None else "4"

    fields = {
        3:  time.strftime("%Y-%m-%d %H:%M:%S"),
        4:  "free fire",
        5:  4,
        7:  CLIENT_VERSION,
        8:  "Android OS 10 / API-29 (QKQ1.190828.002)",
        9:  "Handheld",
        10: "Vi India",
        11: "CarrierDataNetwork",
        12: 1080,
        13: 2340,
        14: "409",
        15: "ARM64 FP ASIMD AES VMH | 3052 | 10",
        16: 4086,
        17: "Adreno (TM) 640",
        18: "OpenGL ES 3.2 v1.r42p1",
        19: "Google|34b05560-0abf-4641-bbfa-9f7f494c95ff",
        20: "182.69.243.141",
        21: "hi",
        22: open_id,
        23: plat,          # ← platform dynamic (open_id_type)
        24: "Handheld",
        25: "MI 9 SE",
        26: region.upper(),
        29: access_token,
        30: 1,
        41: "Vi India",
        42: "CarrierDataNetwork",
        57: "1ac4b80ecf0478a44203bf8fac6120f5",
        60: 84552,
        61: 72757,
        62: 4425,
        63: 2992,
        64: 72757,
        65: 84552,
        66: 72757,
        67: 84552,
        73: 2,
        74: "/data/app/~~p7Uh_JDc-8hCjRgLvsaRqg==/com.garena.game.ffi-com74619==/lib/arm64",
        76: 2,
        77: "8f5243298552d35a99f44ee9a6bb3b6f|/data/app/~~p7Uh_JDc-8hCjRgLvsaRqg==/com.garena.game.ffi-com98409==/base.apk",
        78: 2,
        79: 2,
        81: "64",
        83: CLIENT_VERSION_CODE,
        85: 3,
        86: "OpenGLES3",
        87: 8191,
        88: 4,
        92: 8780,
        93: "android",
        94: "7428b253de6c1640148c604a1ebbfebdfa",
        95: 111207,
        96: '{"cur_rate":[60,45,90],"support_etc2":true}',
        97: 1,
        99: plat,          # ← platform dynamic (orign_platform_type)
        100: plat,         # ← platform dynamic
        104: 12780,
        105: 1,
        106: "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|ac2c27398b1d5d95a4b6b6e04fa94066",
        107: "1.1686d744a88f55b9",
    }

    parts = []
    for fid in sorted(fields):
        val = fields[fid]
        if isinstance(val, bool):
            val = int(val)
        if isinstance(val, int):
            parts.append(encode_varint_field(fid, val))
        elif isinstance(val, str):
            parts.append(encode_string(fid, val))
        elif isinstance(val, (bytes, bytearray)):
            b = bytes(val)
            parts.append(encode_key(fid, 2) + encode_varint(len(b)) + b)
    return b"".join(parts)


# === Auth Flows ===
def get_access_token_from_guest(uid: str, password: str) -> Tuple[str, str, str]:
    payload = {
        "uid": uid,
        "password": password,
        "response_type": "token",
        "client_type": "2",
        "client_secret": CLIENT_SECRET,
        "client_id": CLIENT_ID,
    }
    headers = {
        "User-Agent": USERAGENT,
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
        "Content-Type": "application/x-www-form-urlencoded",
    }
    last_err = "OAuth failed"
    for url in OAUTH_SERVERS:
        try:
            resp = http_client.post(url, data=payload, headers=headers)
            data = resp.json() if resp.content else {}
            if isinstance(data.get("data"), dict):
                data = data["data"]
            access_token = data.get("access_token")
            open_id = data.get("open_id")
            if access_token and open_id:
                return str(access_token), str(open_id), str(data.get("platform") or "4")
            last_err = f"HTTP {resp.status_code}: {resp.text[:150]}"
        except Exception as e:
            last_err = f"{type(e).__name__}: {e}"
    raise Exception(last_err)


def exchange_eat_token(eat_token: str) -> str:
    current = "https://api-otrss.garena.com/support/callback/"
    resp = http_client.get(
        current,
        params={"access_token": eat_token},
        headers={"User-Agent": random.choice(UA_POOL)},
    )
    for _ in range(10):
        if not (300 <= resp.status_code < 400):
            break
        location = resp.headers.get("location")
        if not location:
            break
        current = urljoin(str(resp.url), location)
        parsed = urlparse(current)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or not (
            host == "garena.com" or host.endswith(".garena.com") or host.endswith(".garenanow.com")
        ):
            break
        access = parse_qs(parsed.query).get("access_token", [None])[0]
        if access and access != eat_token:
            return access
        resp = http_client.get(current, headers={"User-Agent": random.choice(UA_POOL)})
    raise Exception("EAT token exchange failed")


def inspect_access_token(access_token: str) -> Tuple[str, str]:
    last_err = "Invalid or expired access_token"
    for url in INSPECT_SERVERS:
        try:
            resp = http_client.get(
                url,
                params={"token": access_token},
                headers={"User-Agent": random.choice(UA_POOL)},
            )
            if resp.is_success:
                data = resp.json()
                open_id = data.get("open_id")
                if open_id:
                    return str(open_id), str(data.get("platform") or "4")
            last_err = f"Inspect HTTP {resp.status_code}"
        except Exception as e:
            last_err = f"{type(e).__name__}: {e}"
    raise Exception(last_err)


def major_login(open_id: str, access_token: str, platform: str = "4", region: str = "IND") -> Dict[str, Any]:
    proto_bytes = build_login_req_raw(
        open_id=open_id,
        access_token=access_token,
        region=region,
        platform=platform,     # ← pass platform
    )
    payload = aes_cbc_encrypt(MAIN_KEY, MAIN_IV, proto_bytes)
    headers = {
        "User-Agent": USERAGENT,
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-Ga-Sv": str(int(time.time())),
        "Authorization": "Bearer",
        "X-Ga": "v1 1",
        "ReleaseVersion": RELEASE_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2022.3.47f1",
    }

    resp = http_client.post(LOGIN_URL, content=payload, headers=headers)
    if resp.status_code != 200:
        raise Exception(f"MajorLogin HTTP {resp.status_code}: {resp.content[:150]}")

    jwt_token, meta = extract_login_response(resp.content)
    if not jwt_token:
        raise Exception(
            f"JWT not found in MajorLogin response (len={len(resp.content)}, "
            f"head={resp.content[:80]!r})"
        )

    claims = decode_jwt_claims(jwt_token)
    region_out = str(
        meta.get("lock_region")
        or meta.get("noti_region")
        or claims.get("lock_region")
        or claims.get("noti_region")
        or region
        or "IND"
    ).upper()
    account_id = str(meta.get("account_id") or claims.get("account_id") or "")

    return {
        "region": region_out,
        "token": jwt_token,
        "token_access": access_token,
        "account_id": account_id or None,
    }


# === Routes ===
@app.route("/", methods=["GET"])
@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "online", "release": RELEASE_VERSION, "client": CLIENT_VERSION}), 200


@app.route("/token", methods=["GET", "POST"])
def token_endpoint():
    if request.method == "POST":
        params = request.get_json(silent=True) if request.is_json else request.form.to_dict()
        if not isinstance(params, dict):
            params = {}
    else:
        params = request.args.to_dict()

    uid = str(params.get("uid") or params.get("guest_uid") or "").strip()
    password = str(params.get("password") or params.get("guest_password") or "").strip()
    access_token = str(params.get("access_token") or "").strip()
    eat_token = str(params.get("eat_token") or "").strip()
    region = str(params.get("region") or "IND").strip().upper()

    try:
        if eat_token:
            access_token = exchange_eat_token(eat_token)
            open_id, platform = inspect_access_token(access_token)
        elif access_token:
            open_id, platform = inspect_access_token(access_token)
        elif uid and password:
            access_token, open_id, platform = get_access_token_from_guest(uid, password)
        else:
            return jsonify({"error": "Provide (uid + password), access_token, or eat_token"}), 400

        return jsonify(major_login(open_id, access_token, platform, region)), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 400


if __name__ == "__main__":
    port = int(os.getenv("PORT") or "5002")
    app.run(host="0.0.0.0", port=port, threaded=True, debug=False)