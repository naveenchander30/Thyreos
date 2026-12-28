#!/usr/bin/env python3
"""Compares a regression run with a stored one: check.py NEW.json STORED.json

Exits with an error if tests are missing, or if a test fails that passed in the stored run.
run.sh itself only reports, because most engines and setups are expected to fail some tests.
"""
import json
import sys


def load(path):
    with open(path, encoding="utf-8") as f:
        run = json.load(f)
    failed = {f["test"] for f in run["failures"] or []}
    if len(failed) != run["failed"]:
        sys.exit(f"{path}: lists {len(failed)} failures but counts {run['failed']}")
    return run, failed


new, new_failed = load(sys.argv[1])
stored, stored_failed = load(sys.argv[2])
print(f"{new['passed']} of {new['tests']} passed, stored run: {stored['passed']} of {stored['tests']}")

ok = True
if new["tests"] != stored["tests"] or new["passed"] + new["failed"] != new["tests"]:
    print("not every test ran")
    ok = False
for test in sorted(new_failed - stored_failed):
    print("newly failing:", test)
    ok = False
for test in sorted(stored_failed - new_failed):
    print("passes now, the stored results can be updated:", test)
sys.exit(0 if ok else 1)
