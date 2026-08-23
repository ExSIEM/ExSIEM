"""Behavioural gate for the AI service's trust boundary and correctness.

Covers the Build 63 findings against the real FastAPI app:

  EX63-001  every endpoint except liveness refuses an unauthenticated caller,
            and the caller cannot choose which model the operator's key pays for
  EX63-003  unknown analysis types are rejected rather than handed a generic
            prose prompt whose answer the strict parser then discards
  EX63-004  the cache key identifies the whole request (tenant, analysis type,
            model, logs) and is a stable sha256 rather than a per-process hash()
  EX63-005  a configured-but-unreachable Redis reports degraded, liveness makes
            no claim about it, model metrics keep the full analysis type, and
            uptime is process uptime rather than the wall clock

This service's runtime dependencies are not part of the Node test environment,
so its STRUCTURE is additionally pinned from TypeScript in
tests/ai-service-boundary.test.ts, which runs in CI. This file is the
behavioural proof and is run against an installed service:

    pip install -r deploy/ai-service/requirements.txt
    python3 deploy/ai-service/test_main.py
"""
import os, sys, asyncio, types
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["OPENAI_API_KEY"] = "sk-test-not-used"
os.environ["AI_SERVICE_TOKEN"] = "s3cret-token"
os.environ["AI_SERVICE_ALLOWED_MODELS"] = "gpt-4o-mini,gpt-3.5-turbo"

import main
from fastapi.testclient import TestClient
c = TestClient(main.app, raise_server_exceptions=False)
ok = lambda cond, msg: print(("  PASS  " if cond else "  FAIL  ") + msg) or cond
results = []

print("\nEX63-001  unauthenticated callers reach nothing but liveness")
results.append(ok(c.get("/health").status_code == 200, "/health is public (liveness, no dependency asked)"))
for path, meth in [("/analyze","post"), ("/models","get"), ("/models/gpt-4o-mini/test","post"), ("/metrics","get"), ("/ready","get")]:
    r = c.post(path, json={"logs":["x"]}) if meth == "post" else c.get(path)
    results.append(ok(r.status_code in (401,403), f"{meth.upper()} {path} -> {r.status_code} without a token"))
r = c.post("/analyze", headers={"X-AI-Service-Token":"wrong"}, json={"logs":["x"]})
results.append(ok(r.status_code == 401, f"a wrong token -> {r.status_code}"))

H = {"X-AI-Service-Token": "s3cret-token"}
print("\nEX63-001  the caller cannot choose what the operator's key is spent on")
r = c.post("/analyze", headers=H, json={"logs":["x"], "model":"some-expensive-model"})
results.append(ok(r.status_code == 400, f"a model outside the allowlist -> {r.status_code}"))

print("\nEX63-003  unknown analysis types are rejected, not given a generic prompt")
r = c.post("/analyze", headers=H, json={"logs":["x"], "model":"gpt-4o-mini", "analysis_type":"freeform"})
results.append(ok(r.status_code == 400, f"analysis_type=freeform -> {r.status_code}"))
src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "main.py")).read()
anom = src[src.index('elif analysis_type == "anomaly_detection"'):src.index('    else:\n        # Unreachable')]
results.append(ok("Respond with ONLY a JSON object" in anom, "the anomaly prompt demands the same strict schema"))

print("\nEX63-004  the cache key identifies the whole request")
k = main._analysis_cache_key
a = k(tenant_id="t1", analysis_type="threat_detection", model="m", logs=["l"])
b = k(tenant_id="t1", analysis_type="anomaly_detection", model="m", logs=["l"])
results.append(ok(a != b, "threat_detection and anomaly_detection do not collide"))
results.append(ok(k(tenant_id="t1",analysis_type="threat_detection",model="m",logs=["l"]) == a, "…and the key is stable for the same request"))
results.append(ok(len(a.split(":")[1]) == 64, "…a sha256 digest, not process-randomized hash()"))
results.append(ok(k(tenant_id="t2",analysis_type="threat_detection",model="m",logs=["l"]) != a, "…tenants do not collide"))

print("\nEX63-005  a broken cache is reported as broken")
class BrokenRedis:
    def __bool__(self): return True
    async def ping(self): raise ConnectionError("redis is down")
main.redis_client = BrokenRedis()
r = c.get("/ready", headers=H).json()
results.append(ok(r["status"] == "degraded", f"readiness with a truthy-but-dead Redis -> {r['status']!r} (was 'healthy'/cache_available=True)"))
results.append(ok(r["checks"]["cache_reachable"] is False, "…and cache_reachable is false"))
h = c.get("/health").json()
results.append(ok("cache_available" not in h, "liveness no longer claims anything about the cache"))
results.append(ok(h["uptime_seconds"] < 3600, f"uptime is process uptime ({h['uptime_seconds']}s), not the wall clock"))
main.redis_client = None

print("\nEX63-005  model metrics keep the full analysis type")
main.model_metrics[("gpt-3.5-turbo","threat_detection")] = {"requests":1,"errors":0,"last_used":1.0}
m = c.get("/models", headers=H).json()
results.append(ok(m[0]["model_name"] == "gpt-3.5-turbo (threat_detection)",
                  f"underscored model name survives -> {m[0]['model_name']!r} (rsplit gave 'gpt-3.5-turbo_threat (detection)')"))
mt = c.get("/metrics", headers=H).json()
results.append(ok(mt["uptime_seconds"] < 3600, f"/metrics uptime is real ({mt['uptime_seconds']}s)"))

print(f"\n{'ALL PASS' if all(results) else 'FAILURES'}: {sum(1 for x in results if x)}/{len(results)}")
sys.exit(0 if all(results) else 1)
