#!/usr/bin/env bash
set -euo pipefail
exec "${ARENA_PYTHON:-python3}" check.py
