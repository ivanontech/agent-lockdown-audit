#!/bin/sh
# Runs every Agent Lockdown test. Tests build fake agent homes in temp dirs and delete them afterwards.
set -e
cd "$(dirname "$0")"
python3 -m unittest -v tests.test_audit
