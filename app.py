from flask import Flask, request, jsonify
import asyncio
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import binascii
import aiohttp
import requests
import urllib3
import json
import base64
import re
import time
import random
import threading
import concurrent.futures
import like_pb2
import uid_generator_pb2
import visit_count_pb2
from google.protobuf.message import DecodeError
from collections import OrderedDict
import os

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)

# Endpoints & Keys
JWT_API_URL = "https://ff-jwt.lovable.app/api/public/token"
GARENA_OAUTH_URL = "https://100067.connect.garena.com/oauth/guest/token/grant"
MAJOR_LOGIN_URL = "https://loginbp.ppmainecoonghj.com/MajorLogin"
SERVER = "https://clientbp.ppmainecoonghj.com"

LOGIN_KEY = b"Yg&tc%DEuh6%Zc^8"
LOGIN_IV = b"6oyZDr22E3ychjM%"

TOKEN_WORKERS = 10
AUTO_GEN_HOURS = 6
AUTO_GEN_INTERVAL_SEC = AUTO_GEN_HOURS * 3600

_gen_lock = threading.Lock()
_auto_started = False

REGION_CANDIDATES = {
    "BD": (["Account_bd.txt", "account_bd.txt"], "token_bd.json"),
    "IND": (["account_ind.txt", "Account_ind.txt"], "token_ind.json"),
    "BR": (["account_br.txt", "Account_br.txt"], "token_br.json"),
}

USER_AGENTS = [
    "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
]

JWT_REGEX = re.compile(rb"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")


def resolve_region_paths(region: str):
    r = (region or "BD").upper()
    if r == "IND":
        candidates, out_file = REGION_CANDIDATES["IND"]
    elif r in {"BR", "US", "SAC", "NA"}:
        candidates, out_file = REGION_CANDIDATES["BR"]
    else:
        candidates, out_file = REGION_CANDIDATES["BD"]

    found_acc = None
    for path in candidates:
        if os.path.isfile(path) and os.path.getsize(path) > 0:
            found_acc = path
            break
    return found_acc, out_file


def load_tokens(region):
    _, token_file = resolve_region_paths(region)
    try:
        with open(token_file, "r", encoding="utf-8") as f:
            tokens = json.load(f)
        return tokens if isinstance(tokens, list) else []
    except Exception as e:
        app.logger.error(f"Error loading tokens for region {region}: {e}")
        return None


def _jwt_exp(token: str) -> int:
    try:
        payload_part = token.split(".")[1]
        payload_part += "=" * (-len(payload_part) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload_part))
        return int(data.get("exp", 0))
    except Exception:
        return 0


def _is_valid_jwt(token: str) -> bool:
    return (
        isinstance(token, str)
        and token.startswith("eyJ")
        and token.count(".") == 2
        and _jwt_exp(token) > int(time.time())
    )


def _parse_accounts_file(acc_file: str):
    if not acc_file or not os.path.isfile(acc_file) or os.path.getsize(acc_file) == 0:
        return []
    raw = open(acc_file, "r", encoding="utf-8", errors="replace").read()
    lines = [x.strip() for x in raw.replace(",", "\n").splitlines() if x.strip()]
    pairs = []
    for line in lines:
        if line.startswith("#") or ":" not in line:
            continue
        uid, pwd = line.split(":", 1)
        uid, pwd = uid.strip(), pwd.strip()
        if uid and pwd:
            pairs.append((uid, pwd))
    return pairs


def _fetch_jwt_via_api(uid: str, pwd: str):
    headers = {
        "User-Agent": random.choice(USER_AGENTS),
        "Accept": "application/json",
        "Connection": "close",
    }
    for attempt in range(3):
        try:
            r = requests.get(
                JWT_API_URL,
                params={"uid": uid, "password": pwd},
                headers=headers,
                timeout=25,
            )
            if r.status_code in (403, 429, 500, 502, 503, 504):
                time.sleep(1.2 * (attempt + 1))
                continue
            if r.status_code != 200:
                return None
            data = r.json()
            tk = data.get("token")
            if _is_valid_jwt(tk):
                return tk.strip()
            return None
        except Exception:
            time.sleep(1.0 * (attempt + 1))
    return None


def _fetch_jwt_official_garena(uid: str, pwd: str):
    headers = {
        "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)",
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.11f1",
        "X-GA": "v1 1",
        "ReleaseVersion": "OB55",
    }
    try:
        oauth_payload = {
            "uid": str(uid),
            "password": str(pwd),
            "response_type": "token",
            "client_type": 2,
            "client_id": 100067,
            "redirect_uri": "https://auth.garena.com/oauth/login/callback",
        }
        r1 = requests.post(GARENA_OAUTH_URL, data=oauth_payload, headers=headers, verify=False, timeout=20)
        if r1.status_code != 200:
            return None
        d1 = r1.json()
        open_id = d1.get("open_id") or d1.get("uid") or str(uid)
        access_token = d1.get("access_token")
        if not access_token:
            return None

        login_body = f'{{"OpenId":"{open_id}","AccessToken":"{access_token}","AppId":100067}}'.encode("utf-8")
        enc_login = AES.new(LOGIN_KEY, AES.MODE_CBC, LOGIN_IV).encrypt(pad(login_body, 16))
        r2 = requests.post(
            MAJOR_LOGIN_URL,
            data=enc_login,
            headers={**headers, "Content-Type": "application/octet-stream"},
            verify=False,
            timeout=20,
        )
        if r2.status_code == 200 and r2.content:
            match = JWT_REGEX.search(r2.content)
            if match:
                tk = match.group(0).decode("ascii", errors="ignore")
                if _is_valid_jwt(tk):
                    return tk
    except Exception:
        pass
    return None


def _fetch_single_jwt(uid: str, pwd: str):
    time.sleep(random.uniform(0.05, 0.2))
    tk = _fetch_jwt_via_api(uid, pwd)
    if tk:
        return tk, "api"
    tk = _fetch_jwt_official_garena(uid, pwd)
    if tk:
        return tk, "garena"
    return None, None


def generate_tokens_threaded(region: str = "BD", workers: int = TOKEN_WORKERS):
    r = (region or "BD").upper()
    acc_file, token_file = resolve_region_paths(r)
    accounts = _parse_accounts_file(acc_file)
    if not accounts:
        return {
            "region": r,
            "skipped": True,
            "accounts": 0,
            "tokens_generated": 0,
            "file": token_file,
        }

    seen = set()
    token_entries = []
    from_api = 0
    from_garena = 0

    pool_size = max(1, min(int(workers or TOKEN_WORKERS), len(accounts), 20))
    with concurrent.futures.ThreadPoolExecutor(max_workers=pool_size) as executor:
        futures = [executor.submit(_fetch_single_jwt, uid, pwd) for uid, pwd in accounts]
        for fut in concurrent.futures.as_completed(futures):
            try:
                tk, src = fut.result()
            except Exception:
                tk, src = None, None
            if not tk or tk in seen:
                continue
            seen.add(tk)
            token_entries.append({"token": tk})
            if src == "api":
                from_api += 1
            elif src == "garena":
                from_garena += 1

    with open(token_file, "w", encoding="utf-8") as f:
        json.dump(token_entries, f, indent=4)

    return {
        "region": r,
        "skipped": False,
        "source_file": acc_file,
        "accounts": len(accounts),
        "tokens_generated": len(token_entries),
        "via_api": from_api,
        "via_garena": from_garena,
        "workers": pool_size,
        "file": token_file,
    }


def refresh_all_regions(workers: int = TOKEN_WORKERS):
    out = {}
    for reg in ("BD", "IND"):
        acc_file, _ = resolve_region_paths(reg)
        if acc_file:
            out[reg] = generate_tokens_threaded(reg, workers=workers)
        else:
            out[reg] = {"region": reg, "skipped": True, "reason": "account file not found"}
    return out


def _auto_refresh_loop():
    while True:
        time.sleep(AUTO_GEN_INTERVAL_SEC)
        with _gen_lock:
            try:
                res = refresh_all_regions(workers=TOKEN_WORKERS)
                app.logger.info(f"6h auto token refresh: {res}")
            except Exception as e:
                app.logger.error(f"6h auto token refresh error: {e}")


def start_auto_refresher():
    global _auto_started
    with _gen_lock:
        if _auto_started:
            return
        t = threading.Thread(target=_auto_refresh_loop, daemon=True)
        t.start()
        _auto_started = True


def encrypt_message(plaintext):
    try:
        cipher = AES.new(LOGIN_KEY, AES.MODE_CBC, LOGIN_IV)
        padded_message = pad(plaintext, AES.block_size)
        encrypted_message = cipher.encrypt(padded_message)
        return binascii.hexlify(encrypted_message).decode("utf-8")
    except Exception as e:
        app.logger.error(f"Error encrypting message: {e}")
        return None


def create_protobuf_message(user_id, region):
    try:
        message = like_pb2.like()
        message.uid = int(user_id)
        message.region = region
        return message.SerializeToString()
    except Exception as e:
        app.logger.error(f"Error creating protobuf message: {e}")
        return None


async def send_request(session, encrypted_uid, token, url):
    try:
        edata = bytes.fromhex(encrypted_uid)
        headers = {
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)",
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip",
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Expect": "100-continue",
            "X-Unity-Version": "2018.4.11f1",
            "X-GA": "v1 1",
            "ReleaseVersion": "OB55",
        }
        async with session.post(url, data=edata, headers=headers) as response:
            return await response.text()
    except Exception as e:
        app.logger.error(f"Exception in send_request: {e}")
        return None


async def send_multiple_requests(uid, region, url, tokens=None):
    try:
        protobuf_message = create_protobuf_message(uid, region)
        if protobuf_message is None:
            return None
        encrypted_uid = encrypt_message(protobuf_message)
        if encrypted_uid is None:
            return None
        if tokens is None:
            tokens = load_tokens(region)
        if not tokens:
            return None
        token_list = [t["token"] for t in tokens if isinstance(t, dict) and t.get("token")]
        if not token_list:
            return None
        connector = aiohttp.TCPConnector(limit=100)
        async with aiohttp.ClientSession(connector=connector) as session:
            tasks = [send_request(session, encrypted_uid, tk, url) for tk in token_list]
            results = await asyncio.gather(*tasks, return_exceptions=True)
        return results
    except Exception as e:
        app.logger.error(f"Exception in send_multiple_requests: {e}")
        return None


def create_protobuf(uid):
    try:
        message = uid_generator_pb2.uid_generator()
        message.saturn_ = int(uid)
        message.garena = 1
        return message.SerializeToString()
    except Exception as e:
        app.logger.error(f"Error creating uid protobuf: {e}")
        return None


def enc(uid):
    protobuf_data = create_protobuf(uid)
    if protobuf_data is None:
        return None
    return encrypt_message(protobuf_data)


def make_request(encrypt, region, token):
    try:
        if region == "IND":
            url = "https://client.ind.freefiremobile.com/GetPlayerPersonalShow"
        elif region in {"BR", "US", "SAC", "NA"}:
            url = "https://client.us.freefiremobile.com/GetPlayerPersonalShow"
        else:
            url = f"{SERVER}/GetPlayerPersonalShow"
        edata = bytes.fromhex(encrypt)
        headers = {
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)",
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip",
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Expect": "100-continue",
            "X-Unity-Version": "2018.4.11f1",
            "X-GA": "v1 1",
            "ReleaseVersion": "OB55",
        }
        response = requests.post(url, data=edata, headers=headers, verify=False)
        binary = response.content
        decoded = visit_count_pb2.Info()
        decoded.ParseFromString(binary)
        return decoded
    except DecodeError as e:
        app.logger.error(f"DecodeError: {e}")
        return None
    except Exception as e:
        app.logger.error(f"Error in make_request: {e}")
        return None


def _run_like_flow(uid: str, region: str, tokens):
    reg = region.upper()
    token = tokens[0]["token"]
    encrypted_uid = enc(uid)
    if encrypted_uid is None:
        raise Exception("Encryption of UID failed.")
    before = make_request(encrypted_uid, reg, token)
    if before is None:
        raise Exception("Failed to get initial info.")
    before_like = before.AccountInfo.Likes

    if reg == "IND":
        url = "https://client.ind.freefiremobile.com/LikeProfile"
    elif reg in {"BR", "US", "SAC", "NA"}:
        url = "https://client.us.freefiremobile.com/LikeProfile"
    else:
        url = f"{SERVER}/LikeProfile"

    asyncio.run(send_multiple_requests(uid, reg, url, tokens=tokens))

    after = make_request(encrypted_uid, reg, token)
    if after is None:
        raise Exception("Failed to get final info.")
    after_like = after.AccountInfo.Likes
    like_given = after_like - before_like

    return OrderedDict([
        ("player_uid", after.AccountInfo.UID),
        ("player_name", after.AccountInfo.PlayerNickname),
        ("player_level", after.AccountInfo.Levels),
        ("player_region", after.AccountInfo.PlayerRegion),
        ("likes_before", before_like),
        ("likes_after", after_like),
        ("likes_added", like_given),
    ])


@app.route("/gen-tokens", methods=["GET", "POST"])
def gen_tokens_route():
    region = request.args.get("region", "BD").upper()
    workers = request.args.get("workers", TOKEN_WORKERS, type=int)
    with _gen_lock:
        if region == "ALL":
            return jsonify(refresh_all_regions(workers=workers))
        return jsonify(generate_tokens_threaded(region, workers=workers))


@app.route("/gen-and-like", methods=["GET"])
def gen_and_like_route():
    uid = request.args.get("uid")
    region = request.args.get("region", "BD").upper()
    workers = request.args.get("workers", TOKEN_WORKERS, type=int)
    if not uid:
        return {"error": "UID is required"}, 400
    try:
        with _gen_lock:
            gen_stats = generate_tokens_threaded(region, workers=workers)
        tokens = load_tokens(region)
        if not tokens:
            return {"error": "No valid tokens generated", "gen_stats": gen_stats}, 400
        result = _run_like_flow(uid, region, tokens)
        result["tokens_used"] = gen_stats.get("tokens_generated", len(tokens))
        return app.response_class(
            response=json.dumps(result, separators=(",", ":")),
            status=200,
            mimetype="application/json",
        )
    except Exception as e:
        app.logger.error(f"Error in gen_and_like: {e}")
        return {"error": str(e)}, 500


@app.route("/like", methods=["GET"])
def handle_requests():
    uid = request.args.get("uid")
    region = request.args.get("region", "BD").upper()
    if not uid:
        return {"error": "UID is required"}, 400

    try:
        tokens = load_tokens(region)
        if not tokens:
            with _gen_lock:
                generate_tokens_threaded(region, workers=TOKEN_WORKERS)
            tokens = load_tokens(region)
        if not tokens:
            raise Exception("Failed to load or generate tokens.")
        result = _run_like_flow(uid, region, tokens)
        return app.response_class(
            response=json.dumps(result, separators=(",", ":")),
            status=200,
            mimetype="application/json",
        )
    except Exception as e:
        app.logger.error(f"Error: {e}")
        return {"error": str(e)}, 500


start_auto_refresher()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True, use_reloader=False)
