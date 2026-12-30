import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import config, get

spec = config()
status, _ = get(spec["path"])
if status != spec["expected_status"]:
    sys.exit(f"Expected HTTP {spec['expected_status']}, got {status}")
