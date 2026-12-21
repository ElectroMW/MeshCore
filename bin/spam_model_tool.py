"""Sign spam models and load them into a repeater for LoRa model sync (see SPAM.md).

  spam_model_tool.py keygen                 make your owner signing key (once)
  spam_model_tool.py pubkey                 print the owner public key
  spam_model_tool.py pack <SpamModel.h> [--version V]   make an unsigned package from a model header
  spam_model_tool.py sign <unsigned.bin>    sign an unsigned package
  spam_model_tool.py setup [--port P]       set this repeater's owner key (`model owner`)
  spam_model_tool.py push <signed.bin> [--port P]   load a signed model (`model put` + `model commit`)
  spam_model_tool.py id [--port P]          print the repeater's public key, for other repeaters' trust lists

The private key lives in ~/.config/meshcore/model_owner.key (raw 32-byte seed,
owner-only permissions), or wherever MODEL_OWNER_KEY points. Keep it off the repeaters and out of git: anyone holding
it can sign models every repeater with your owner key will install.
"""
import argparse
import glob
import os
import re
import struct
import sys
import time

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

KEY = os.path.expanduser(os.environ.get("MODEL_OWNER_KEY", "~/.config/meshcore/model_owner.key"))
def pkg_bytes(body): return 12 + 20 * body[6] + 88 if len(body) > 6 else -1   # SPAM_PKG_BYTES for the package's input count
CHUNK = 64               # bytes per `model put` line (128 hex digits, well inside the CLI line)


def load_key():
    if not os.path.exists(KEY):
        sys.exit(f"no owner key at {KEY}: run `spam_model_tool.py keygen` first")
    with open(KEY, "rb") as f:
        return Ed25519PrivateKey.from_private_bytes(f.read())


def pub_hex(k):
    return k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()


def port_arg(p):
    if p:
        return p
    ports = sorted(glob.glob("/dev/cu.usbmodem*") + glob.glob("/dev/ttyACM*") + glob.glob("/dev/ttyUSB*"))
    if not ports:
        sys.exit("no USB repeater found; pass --port")
    return ports[0]


def cli(port):
    import serial
    try:
        s = serial.Serial(port, 115200, timeout=0.2)
    except serial.SerialException as e:
        sys.exit(f"cannot open {port}: {e} (close the monitor or any other tool using it)")
    time.sleep(0.5)

    def ask(cmd, wait=2.0):
        s.reset_input_buffer()
        s.write((cmd + "\r\n").encode())
        end, buf = time.time() + wait, b""
        while time.time() < end:
            buf += s.read(4096)
            if b"->" in buf and buf.endswith(b"\n"):
                break
        t = buf.decode("utf-8", "replace")
        return t.split("->", 1)[1].strip() if "->" in t else ""
    return ask


PKG_FMT = 2   # SPAM_PKG_FMT in SpamScorer.h


def pack(header, version=None):
    """The update package for a SpamModel.h (layout in SpamScorer.h, SPAM_PKG_*)."""
    h = open(header).read()
    def nums(name):
        m = re.search(r"static const \w+ " + name + r"\b[^=\n]*=\s*\{(.*?)\};", h, re.S)
        if not m:
            sys.exit(f"{header}: no {name}")
        return [float(v) for v in re.findall(r"-?\d+(?:\.\d*)?(?:e-?\d+)?", m.group(1))]
    def scalar(name):
        m = re.search(r"static const float " + name + r"\s*=\s*(-?[\d.]+(?:e-?\d+)?)f?;", h) or re.search(r"#define " + name + r"\s+(\d+)", h)
        if not m:
            sys.exit(f"{header}: no {name}")
        return float(m.group(1))
    hidden, featset = int(scalar("SPAM_HIDDEN")), int(scalar("SPAM_MODEL_FEATSET"))
    w1q, w1s, w2q, b1 = nums("SPAM_W1Q"), nums("SPAM_W1S"), nums("SPAM_W2Q"), nums("SPAM_B1")
    nfeat = len(w1s)
    if hidden != 16 or len(w1q) != hidden * nfeat or len(w2q) != hidden or len(b1) != hidden:
        sys.exit(f"{header}: unexpected model shape")
    v = int(version if version is not None else scalar("SPAM_MODEL_VERSION"))
    # Format 2: the repeater refuses a package holding a number that is not finite or is
    # beyond 1e6 (SPAM_PKG_MAX_ABS), so refuse to build one.
    w2s, b2 = scalar("SPAM_W2S"), scalar("SPAM_B2")
    if not all(abs(x) <= 1.0e6 for x in w1s + b1 + [w2s, b2]):   # NaN and inf fail this too
        sys.exit(f"{header}: a value is not a finite number within 1e6")
    body = b"SM" + bytes([PKG_FMT, 1, featset, hidden, nfeat, 0]) + struct.pack("<I", v)
    body += struct.pack(f"<{len(w1q)}b", *map(int, w1q)) + struct.pack(f"<{nfeat}f", *w1s)
    body += struct.pack(f"<{hidden}b", *map(int, w2q)) + struct.pack("<f", scalar("SPAM_W2S"))
    body += struct.pack(f"<{hidden}f", *b1) + struct.pack("<f", scalar("SPAM_B2"))
    assert len(body) == pkg_bytes(body)
    return body, v, featset


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["keygen", "pubkey", "pack", "sign", "setup", "push", "id"])
    ap.add_argument("file", nargs="?")
    ap.add_argument("--port", default="")
    ap.add_argument("--version", type=int, help="pack: model version (default: SPAM_MODEL_VERSION); must beat the one in use")
    a = ap.parse_args()

    if a.cmd == "keygen":
        if os.path.exists(KEY):
            sys.exit(f"{KEY} already exists: refusing to overwrite your owner key")
        os.makedirs(os.path.dirname(KEY), mode=0o700, exist_ok=True)
        k = Ed25519PrivateKey.generate()
        raw = k.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption())
        fd = os.open(KEY, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
        print(f"owner key written to {KEY} (back it up somewhere safe and offline)")
        print("public key:", pub_hex(k))
    elif a.cmd == "pubkey":
        print(pub_hex(load_key()))
    elif a.cmd == "pack":
        if not a.file:
            sys.exit("pack needs a SpamModel.h path")
        body, v, fs = pack(a.file, a.version)
        out = f"spam_{v}.unsigned.bin"
        with open(out, "wb") as f:
            f.write(body)
        print(f"v{v} (feature set {fs}, {len(body)} bytes) -> {out}")
    elif a.cmd == "sign":
        if not a.file:
            sys.exit("sign needs the unsigned package path")
        body = open(a.file, "rb").read()
        if body[:2] != b"SM" or len(body) != pkg_bytes(body):
            sys.exit(f"{a.file} is not a spam model package")
        out = a.file.replace(".unsigned.bin", "") + ".signed.bin"
        with open(out, "wb") as f:
            f.write(body + load_key().sign(body))
        v = int.from_bytes(body[8:12], "little")
        print(f"signed v{v} (feature set {body[4]}) -> {out}")
    elif a.cmd == "setup":
        ask = cli(port_arg(a.port))
        print(ask(f"model owner {pub_hex(load_key())}"))
        print(ask("model"))
    elif a.cmd == "id":
        ask = cli(port_arg(a.port))
        print(ask("get name"), ask("get public.key"))
    elif a.cmd == "push":
        if not a.file:
            sys.exit("push needs the signed package path")
        pkg = open(a.file, "rb").read()
        if pkg[:2] != b"SM" or len(pkg) != pkg_bytes(pkg) + 64:
            sys.exit(f"{a.file} is not a signed spam model package")
        print(f"v{int.from_bytes(pkg[8:12], 'little')} for feature set {pkg[4]}: the repeater refuses it unless its firmware computes that set")
        ask = cli(port_arg(a.port))
        for off in range(0, len(pkg), CHUNK):
            r = ask(f"model put {off} {pkg[off:off + CHUNK].hex()}")
            if not r.startswith("OK"):
                sys.exit(f"put {off} failed: {r}")
        print(ask("model commit", wait=4.0))
        print(ask("model"))


if __name__ == "__main__":
    main()
