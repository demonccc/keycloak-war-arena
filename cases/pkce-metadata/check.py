import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import config, document

spec = config()
methods = document(spec["path"]).get("code_challenge_methods_supported", [])
if spec["method"] not in methods:
    sys.exit(f"Missing advertised method {spec['method']}")
