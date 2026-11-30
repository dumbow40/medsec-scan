# medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
import hashlib
import os
import random
import ssl
import subprocess

import jwt
import requests
import yaml
from Crypto.Cipher import AES, DES
from fastapi.middleware.cors import CORSMiddleware


def q(cur, pid, name):
    # ruleid: medsec.py.sql-injection
    cur.execute(f"SELECT * FROM patient WHERE id = {pid}")
    # ruleid: medsec.py.sql-injection
    cur.execute("SELECT * FROM patient WHERE name = '%s'" % name)
    # ok: medsec.py.sql-injection
    cur.execute("SELECT * FROM patient WHERE id = %s", (pid,))


def cmd(f, code):
    # ruleid: medsec.py.os-command
    os.system("convert " + f)
    # ruleid: medsec.py.os-command
    subprocess.run(f"convert {f}", shell=True)
    # ok: medsec.py.os-command
    subprocess.run(["convert", f])
    # ruleid: medsec.py.code-injection
    eval(code)
    # ok: medsec.py.code-injection
    eval("1+1")


def ser(data):
    # ruleid: medsec.py.unsafe-deserialization
    yaml.load(data)
    # ok: medsec.py.unsafe-deserialization
    yaml.safe_load(data)


def crypto(data, key):
    # ruleid: medsec.py.weak-hash
    hashlib.md5(data)
    # ok: medsec.py.weak-hash
    hashlib.sha256(data)
    # ruleid: medsec.py.weak-cipher
    AES.new(key, AES.MODE_ECB)
    # ok: medsec.py.weak-cipher
    AES.new(key, AES.MODE_GCM)
    # ruleid: medsec.py.insecure-random
    reset_token = str(random.randint(100000, 999999))
    # ok: medsec.py.insecure-random
    delay = random.random()
    # ruleid: medsec.py.tls-verify-disabled
    requests.get("https://emr.internal/api", verify=False)
    # ok: medsec.py.tls-verify-disabled
    requests.get("https://emr.internal/api")
    # ruleid: medsec.py.jwt-no-verify
    jwt.decode(data, options={"verify_signature": False})


# ruleid: medsec.py.hardcoded-secret
DB_PASSWORD = "Pr0d-db-pw-2026"
# ok: medsec.py.hardcoded-secret
DB_PASSWORD_LABEL = "비밀번호"
# ruleid: medsec.py.debug-enabled
DEBUG = True


def xml_parse(etree):
    # ruleid: medsec.py.xxe
    p = etree.XMLParser(resolve_entities=True)
    # ok: medsec.py.xxe
    p2 = etree.XMLParser(resolve_entities=False)


def setup(app):
    # ruleid: medsec.py.cors-any-with-credentials
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
    # ok: medsec.py.cors-any-with-credentials
    app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)
