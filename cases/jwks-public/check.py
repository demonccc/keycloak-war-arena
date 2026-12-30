import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import config, document

keys = document(config()["path"]).get("keys", [])
if not keys or not any(k.get("use") == "sig" for k in keys):
    sys.exit("No signing key found")
private_fields = {"d", "p", "q", "dp", "dq", "qi", "oth", "k"}
if any(private_fields.intersection(k) for k in keys):
    sys.exit("Private key material detected in JWKS")
