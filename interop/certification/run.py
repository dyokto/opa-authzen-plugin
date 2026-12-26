#!/usr/bin/env python3
"""Drive the OIDF conformance suite's AuthZEN plans through its REST API.

Runs every plan with the metadata from discovery, once without PEP
authentication and once with an API key. Exits 1 if any module ends in
anything but PASSED or WARNING.
"""

import collections
import concurrent.futures
import json
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SUITE = sys.argv[1]
TLS = ssl._create_unverified_context()  # the suite's nginx certificate is self-signed
API_PLANS = ["evaluation", "evaluations", "evaluations-comprehensive", "subject-search", "resource-search", "action-search"]
PDPS = {"none": "https://pdp:8181", "api_key": "https://pdp-apikey:8181"}


def call(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(SUITE + path, data=data, method=method, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, context=TLS, timeout=60) as response:
        return json.load(response)


def wait_for_suite():
    deadline = time.monotonic() + 300
    while True:
        try:
            return call("GET", "/api/plan/available")
        except (urllib.error.URLError, OSError):
            if time.monotonic() > deadline:
                raise
            time.sleep(1)


def run_module(plan_id, module):
    test_id = call("POST", f"/api/runner?test={module}&plan={plan_id}")["id"]
    deadline = time.monotonic() + 60
    status = "TIMEOUT"
    while time.monotonic() < deadline:
        info = call("GET", f"/api/info/{test_id}")
        if info["status"] in ("FINISHED", "INTERRUPTED"):
            status = info["result"] if info["status"] == "FINISHED" else "INTERRUPTED"
            break
        time.sleep(0.2)
    if status == "PASSED":
        return status, []
    log = call("GET", f"/api/log/{test_id}")
    return status, [f"{e.get('src')}: {e.get('msg')}" for e in log if e.get("result") in ("FAILURE", "WARNING")]


def run_plan(plan, auth):
    # The Discovery plan has no variants.
    variant = {}
    if plan != "discovery":
        variant = {"authzen_support": "properties", "pdp_server_metadata": "discovery", "pdp_auth_type": auth}
    config = {"alias": f"{plan}-{auth}", "pdp": {"policy_decision_point": PDPS[auth]}, "client": {}}
    if auth == "api_key":
        config["client"]["api_key"] = "conformance-test-api-key"
    query = urllib.parse.urlencode({"planName": f"authzen-pdp-{plan}-test-plan", "variant": json.dumps(variant)})
    created = call("POST", f"/api/plan?{query}", config)
    return [(m["testModule"], *run_module(created["id"], m["testModule"])) for m in created["modules"]]


def main():
    wait_for_suite()
    jobs = [("discovery", "none")] + [(plan, auth) for auth in PDPS for plan in API_PLANS]
    total = collections.Counter()
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        for (plan, auth), results in zip(jobs, pool.map(lambda job: run_plan(*job), jobs)):
            tally = collections.Counter(status for _, status, _ in results)
            total += tally
            print(f"{plan} (pdp_auth_type={auth}): {dict(tally)}")
            for module, status, messages in results:
                if status != "PASSED":
                    print(f"  {status} {module}")
                    for message in messages:
                        print(f"    {message}")
    print(f"==> AuthZEN conformance suite: {dict(total)}")
    return 0 if total and set(total) <= {"PASSED", "WARNING"} else 1


if __name__ == "__main__":
    sys.exit(main())
