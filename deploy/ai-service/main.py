#!/usr/bin/env python3
"""
SecureWatch Intelligence - AI Service
Separate microservice for AI model inference and threat analysis
"""

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import time
from typing import Dict, List, Optional, Any

import redis.asyncio as redis
import uvicorn
from fastapi import FastAPI, HTTPException, Depends, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
import openai
from openai import AsyncOpenAI

# Process start, for a real uptime rather than the wall clock. (EX63-005)
_PROCESS_STARTED_AT = time.time()

# Every Redis call is bounded: a cache is an optimisation and must never become
# the reason a request hangs.
REDIS_TIMEOUT_S = float(os.getenv("AI_SERVICE_REDIS_TIMEOUT_S", "1.0"))

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Initialize FastAPI app
app = FastAPI(
    title="SecureWatch AI Service",
    description="AI model inference service for threat analysis",
    version="1.0.0"
)

# CORS. `allow_origins=["*"]` with `allow_credentials=True` is not a
# configuration choice, it is a contradiction — the CORS spec forbids the pair,
# and browsers reject it — so the old setting bought nothing while reading as
# deliberate. This service has no browser client (see the nginx comment: nothing
# in the product calls it), so the default allowlist is EMPTY and an operator
# who does put a browser in front of it must say which origin.
_ALLOWED_ORIGINS = [o.strip() for o in os.getenv("AI_SERVICE_CORS_ORIGINS", "").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_ALLOWED_ORIGINS,
    allow_credentials=bool(_ALLOWED_ORIGINS),
    allow_methods=["POST", "GET"],
    allow_headers=["Content-Type", "X-AI-Service-Token"],
)

# ── Service authentication (EX63-001) ──────────────────────────────────────
#
# This service applies none of the application's trust boundary — no session,
# no API-key scope, no tenant authorization, no RBAC — and the base deployment
# used to publish it through nginx at /ai/*. That proxy is gone, but "not
# routed publicly" is a property of one config file, so the service now refuses
# unauthenticated calls itself.
#
# AI_SERVICE_TOKEN is REQUIRED. With it unset the service starts and answers
# /health (so an orchestrator can see it is alive) and refuses everything else
# — it fails closed rather than defaulting to open, because a deployment that
# forgot the token is exactly the deployment that should not be answering.
_SERVICE_TOKEN = os.getenv("AI_SERVICE_TOKEN", "")
if not _SERVICE_TOKEN:
    logger.warning(
        "AI_SERVICE_TOKEN is not set — every endpoint except /health will refuse "
        "requests. Set it (and send it as X-AI-Service-Token) to enable the service."
    )

async def require_service_token(x_ai_service_token: str = Header(default="")) -> None:
    """Constant-time shared-secret check. Denies when no token is configured."""
    if not _SERVICE_TOKEN:
        raise HTTPException(status_code=503, detail="AI service is not configured for use")
    if not hmac.compare_digest(x_ai_service_token or "", _SERVICE_TOKEN):
        raise HTTPException(status_code=401, detail="Invalid or missing service token")

# ── Model allowlist (EX63-001) ─────────────────────────────────────────────
# `model` arrives in the request body and was passed straight to the provider,
# so a caller chose what the operator's key was spent on. Empty default =
# nothing is callable; the operator names the models they are paying for.
_ALLOWED_MODELS = [m.strip() for m in os.getenv("AI_SERVICE_ALLOWED_MODELS", "").split(",") if m.strip()]

def _require_allowed_model(model: str) -> None:
    if not _ALLOWED_MODELS:
        raise HTTPException(
            status_code=503,
            detail="No models are permitted; set AI_SERVICE_ALLOWED_MODELS to enable analysis",
        )
    if model not in _ALLOWED_MODELS:
        raise HTTPException(status_code=400, detail="Requested model is not permitted")

# ── Request bounds (EX63-001) ──────────────────────────────────────────────
# The service read logs[:50] but accepted an unbounded list of unbounded
# strings first, so an oversized body was parsed and held before anything
# truncated it.
MAX_LOG_LINES = int(os.getenv("AI_SERVICE_MAX_LOG_LINES", "50"))
MAX_LOG_LINE_CHARS = int(os.getenv("AI_SERVICE_MAX_LOG_LINE_CHARS", "4000"))

# Initialize Redis for caching (optional). (EX63-005)
#
# `redis.asyncio`, not the synchronous client: get()/setex() are called from
# async handlers, and the sync client blocks the event loop for the whole
# duration of a slow or unreachable Redis — stalling every concurrent request,
# including /health.
#
# from_url() is LAZY. It constructs a client without touching the network, so
# the old "Redis connection established" log line proved nothing, and /health
# reporting cache_available from `bool(redis_client)` reported a cache that was
# merely CONFIGURED as one that was WORKING. Connectivity is now a ping with a
# bounded timeout, asked at readiness time.
redis_client = None
if os.getenv("REDIS_URL"):
    try:
        redis_client = redis.from_url(
            os.getenv("REDIS_URL"),
            socket_connect_timeout=REDIS_TIMEOUT_S,
            socket_timeout=REDIS_TIMEOUT_S,
        )
        logger.info("Redis client configured (connectivity is verified at readiness, not here)")
    except Exception as e:
        logger.warning(f"Redis client could not be constructed: {e}")

async def redis_ping() -> bool:
    """True only if Redis actually answered within the timeout."""
    if not redis_client:
        return False
    try:
        return bool(await asyncio.wait_for(redis_client.ping(), timeout=REDIS_TIMEOUT_S))
    except Exception:
        return False

# Initialize OpenAI client
openai_client = None
if os.getenv("OPENAI_API_KEY"):
    openai_client = AsyncOpenAI(api_key=os.getenv("OPENAI_API_KEY"))
    logger.info("OpenAI client initialized")

# Pydantic models
# The analysis modes this service implements. `analysis_type` used to be a free
# string: threat_detection got a strict-JSON prompt, anomaly_detection and the
# generic else branch asked for PROSE — and all three were then fed to the same
# strict JSON parser, so following the anomaly prompt correctly produced
# available=False / threat_level="unknown". An advertised mode degraded to
# "structured extraction unavailable" on a perfectly good provider response.
# (EX63-003)
ANALYSIS_TYPES = ("threat_detection", "anomaly_detection")

class LogAnalysisRequest(BaseModel):
    logs: List[str] = Field(..., description="Security logs to analyze")
    analysis_type: str = Field(default="threat_detection", description="Type of analysis")
    tenant_id: Optional[str] = Field(None, description="Tenant identifier")
    model: str = Field(default="gpt-3.5-turbo", description="AI model to use")

class ThreatIndicator(BaseModel):
    type: str
    value: str
    confidence: float
    description: str

class AnalysisResult(BaseModel):
    threat_level: str
    confidence_score: float
    threat_indicators: List[ThreatIndicator]
    summary: str
    recommendations: List[str]
    processing_time: float
    # B41 P1-01: structured fields are only meaningful when they were extracted
    # and validated from the model's response. When extraction fails, the
    # service returns available=False with EMPTY indicators/recommendations and
    # threat_level="unknown" — it never manufactures indicators, severity, or
    # confidence the model did not produce.
    available: bool = True


# ── B41 P1-01: schema-validated model extraction ────────────────────────────
# The old shape kept the model's text as the summary and then FABRICATED every
# operational field: threat_level was always "medium", confidence always 0.7,
# the indicator always the literal 192.168.1.100, and the recommendations were
# fixed strings — so two unrelated log sets received identical "evidence".
# The model is now instructed to answer in strict JSON, the JSON is parsed and
# validated against the schema below, and anything malformed fails CLOSED
# (available=False, no indicators) instead of inventing analysis.
_VALID_THREAT_LEVELS = {"low", "medium", "high", "critical"}


class _ExtractedIndicator(BaseModel):
    type: str
    value: str
    confidence: float = Field(ge=0.0, le=1.0)
    description: str = ""


class _ExtractedAnalysis(BaseModel):
    threat_level: str
    confidence_score: float = Field(ge=0.0, le=1.0)
    threat_indicators: List[_ExtractedIndicator] = []
    summary: str = ""
    recommendations: List[str] = []


def _parse_model_analysis(analysis_text: str) -> Optional[_ExtractedAnalysis]:
    """Parse the model's response as strict JSON (tolerating a ```json fence).
    Returns None — never a guess — when the response cannot be validated."""
    if not analysis_text:
        return None
    text = analysis_text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if fence:
        text = fence.group(1)
    else:
        # Fall back to the outermost JSON object in the text, if any.
        brace = re.search(r"\{.*\}", text, re.DOTALL)
        if brace:
            text = brace.group(0)
    try:
        parsed = _ExtractedAnalysis.model_validate_json(text)
    except Exception:
        return None
    if parsed.threat_level.lower() not in _VALID_THREAT_LEVELS:
        return None
    parsed.threat_level = parsed.threat_level.lower()
    return parsed

class ModelStatus(BaseModel):
    model_name: str
    status: str
    last_used: Optional[float]
    total_requests: int
    error_rate: float

# In-memory metrics storage (use Redis in production)
model_metrics = {}

CACHE_TTL_SECONDS = int(os.getenv("AI_SERVICE_CACHE_TTL_S", "3600"))
# Bump when the prompt or the response schema changes, so entries written under
# the old contract cannot be served against the new one.
CACHE_SCHEMA_VERSION = "2"

def _analysis_cache_key(*, tenant_id: Optional[str], analysis_type: str, model: str, logs: List[str]) -> str:
    """A cache key that identifies the request, not merely part of it. (EX63-004)

    The old key was `analysis:{tenant_id}:{hash(str(logs))}:{model}`, and it was
    wrong twice.

    It omitted analysis_type, so two requests differing ONLY in analysis type
    collided: after a threat_detection result was cached, an anomaly_detection
    request for the same logs/model/tenant returned the threat_detection summary
    without calling the analyzer at all, for up to the full TTL.

    And `hash()` on a str is randomized per interpreter process (PYTHONHASHSEED),
    so the same logs produced a different key after every restart — the cache
    silently emptied on deploy — and the key was not a content identifier in any
    stable sense.

    Every input that changes the answer goes into a canonical JSON document,
    hashed with SHA-256.
    """
    payload = json.dumps(
        {
            "v": CACHE_SCHEMA_VERSION,
            "tenant": tenant_id or "",
            "analysis_type": analysis_type,
            "model": model,
            "logs": logs,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return "analysis:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()

async def get_openai_client():
    """Dependency to get OpenAI client"""
    if not openai_client:
        raise HTTPException(status_code=503, detail="OpenAI client not configured")
    return openai_client

async def analyze_logs_with_openai(
    logs: List[str], 
    analysis_type: str,
    model: str = "gpt-3.5-turbo"
) -> AnalysisResult:
    """Analyze security logs using OpenAI models"""
    
    start_time = time.time()
    
    # Prepare the prompt based on analysis type
    if analysis_type == "threat_detection":
        system_prompt = """You are a cybersecurity expert analyzing security logs for threats.
        Analyze the provided logs and identify:
        1. Potential security threats and indicators of compromise (IOCs)
        2. Attack patterns and techniques
        3. Risk level and confidence score
        4. Actionable recommendations
        
        Respond with ONLY a JSON object, no prose outside it, in exactly this shape:
        {
          "threat_level": "low" | "medium" | "high" | "critical",
          "confidence_score": <number 0..1>,
          "threat_indicators": [
            {"type": "IP" | "domain" | "hash" | "user" | "path" | "other",
             "value": "<the indicator observed in the logs>",
             "confidence": <number 0..1>,
             "description": "<why this indicator matters>"}
          ],
          "summary": "<2-4 sentence summary of findings>",
          "recommendations": ["<actionable recommendation>", ...]
        }
        Only report indicators actually present in the provided logs. If the
        logs show no threat, return threat_level "low" with an empty
        threat_indicators array — never invent values."""
    
    elif analysis_type == "anomaly_detection":
        # Same schema as threat_detection, different analytical lens. The parser
        # downstream validates one shape; a prompt that asks for prose is asking
        # the model to produce something this service will then reject.
        system_prompt = """You are a cybersecurity analyst specializing in anomaly detection.
        Analyze the security logs for unusual patterns, behaviors, or deviations from
        normal activity: statistical anomalies, timing irregularities, and behavioral
        outliers.

        Respond with ONLY a JSON object, no prose outside it, in exactly this shape:
        {
          "threat_level": "low" | "medium" | "high" | "critical",
          "confidence_score": <number 0..1>,
          "threat_indicators": [
            {"type": "IP" | "domain" | "hash" | "user" | "path" | "other",
             "value": "<the entity the anomaly was observed on>",
             "confidence": <number 0..1>,
             "description": "<what is anomalous about it, and against what baseline>"}
          ],
          "summary": "<2-4 sentence summary of the anomalies found>",
          "recommendations": ["<actionable recommendation>", ...]
        }
        threat_level here rates how much the anomalies warrant investigation.
        Only report entities actually present in the provided logs. If nothing
        deviates, return threat_level "low" with an empty threat_indicators array
        — never invent values."""

    else:
        # Unreachable: analyze_logs() rejects unknown types with 400 before this
        # is called. Kept as a loud failure rather than a silent generic prompt,
        # which is what previously let an unsupported type reach the provider and
        # come back unparseable.
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported analysis_type; expected one of {', '.join(ANALYSIS_TYPES)}",
        )
    
    # Combine logs for analysis
    log_content = "\n".join(logs[:50])  # Limit to avoid token limits
    
    try:
        response = await openai_client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": f"Analyze these security logs:\n\n{log_content}"}
            ],
            temperature=0.3,
            max_tokens=1500
        )
        
        analysis_text = response.choices[0].message.content or ""

        # B41 P1-01: extract and VALIDATE the structured fields from the model
        # response. On any failure, fail closed — available=False, no
        # indicators, threat_level "unknown" — rather than fabricating the
        # same severity/indicator for every input.
        extracted = _parse_model_analysis(analysis_text)
        if extracted is not None:
            available = True
            threat_level = extracted.threat_level
            confidence_score = extracted.confidence_score
            threat_indicators = [
                ThreatIndicator(
                    type=i.type, value=i.value,
                    confidence=i.confidence, description=i.description,
                )
                for i in extracted.threat_indicators
            ]
            recommendations = extracted.recommendations
            summary = extracted.summary or analysis_text[:500]
        else:
            available = False
            threat_level = "unknown"
            confidence_score = 0.0
            threat_indicators = []
            recommendations = []
            summary = (
                "Structured extraction unavailable — the model response did not "
                "validate against the analysis schema. Raw response (truncated): "
                + analysis_text[:400]
            )

        processing_time = time.time() - start_time
        
        # Update metrics. Keyed as a TUPLE, not "{model}_{analysis_type}":
        # /models used rsplit("_", 1) to take it apart, which cut
        # "gpt-3.5-turbo_threat_detection" into "gpt-3.5-turbo_threat" +
        # "detection" — every model name containing an underscore was reported
        # under a mangled name and a truncated analysis type. (EX63-005)
        model_key = (model, analysis_type)
        if model_key not in model_metrics:
            model_metrics[model_key] = {
                "requests": 0,
                "errors": 0,
                "last_used": None
            }
        
        model_metrics[model_key]["requests"] += 1
        model_metrics[model_key]["last_used"] = time.time()
        
        return AnalysisResult(
            threat_level=threat_level,
            confidence_score=confidence_score,
            threat_indicators=threat_indicators,
            summary=summary[:500],  # Truncate for response size
            recommendations=recommendations,
            processing_time=processing_time,
            available=available,
        )
        
    except Exception as e:
        logger.error(f"OpenAI analysis failed: {e}")
        
        # Update error metrics
        model_key = (model, analysis_type)
        if model_key in model_metrics:
            model_metrics[model_key]["errors"] += 1
            
        # Log the provider's message; return a generic one. It can name the
        # endpoint, the organisation, and quota state. (EX63-001)
        raise HTTPException(status_code=500, detail="Analysis failed")

# API Endpoints

@app.get("/health")
async def health_check():
    """LIVENESS. The process is up and serving; it asks nothing of dependencies.

    Deliberately unauthenticated and deliberately shallow — an orchestrator must
    be able to tell "this container is running" without a credential and without
    waiting on Redis. Whether the service can actually WORK is /ready.
    """
    return {
        "status": "healthy",
        "timestamp": time.time(),
        "service": "SecureWatch AI Service",
        "uptime_seconds": round(time.time() - _PROCESS_STARTED_AT, 3),
    }

@app.get("/ready")
async def readiness_check(_: None = Depends(require_service_token)):
    """READINESS. Reports what each dependency actually answers. (EX63-005)

    Authenticated, unlike /health: this names which of the provider key, the
    service token and the model allowlist are configured, which is a map of the
    deployment's posture and of exactly which control an attacker would find
    absent. The Compose healthcheck uses /health; an operator checking readiness
    sends the token.


    /health used to report `cache_available: bool(redis_client)` — the truthiness
    of a lazily-constructed client object, which is true whether or not Redis
    exists. A deliberately broken Redis still produced status "healthy",
    cache_available true. Configured is not connected, and this endpoint asks.

    Redis is an optimisation, so its absence is `degraded`, not `unready`; a
    missing provider key or service token means the service cannot do its job at
    all.
    """
    cache_ok = await redis_ping()
    cache_configured = bool(redis_client)
    checks = {
        "provider_configured": bool(openai_client),
        "service_token_configured": bool(_SERVICE_TOKEN),
        "model_allowlist_configured": bool(_ALLOWED_MODELS),
        "cache_configured": cache_configured,
        "cache_reachable": cache_ok,
    }
    if not (checks["provider_configured"] and checks["service_token_configured"] and checks["model_allowlist_configured"]):
        status = "unready"
    elif cache_configured and not cache_ok:
        status = "degraded"
    else:
        status = "ready"
    return {
        "status": status,
        "checks": checks,
        "uptime_seconds": round(time.time() - _PROCESS_STARTED_AT, 3),
    }

@app.post("/analyze", response_model=AnalysisResult)
async def analyze_logs(
    request: LogAnalysisRequest,
    client: AsyncOpenAI = Depends(get_openai_client),
    _: None = Depends(require_service_token),
):
    """Analyze security logs for threats and anomalies"""
    
    if not request.logs:
        raise HTTPException(status_code=400, detail="No logs provided for analysis")
    if request.analysis_type not in ANALYSIS_TYPES:
        # 400, not a generic prompt. (EX63-003)
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported analysis_type '{request.analysis_type}'; expected one of {', '.join(ANALYSIS_TYPES)}",
        )
    _require_allowed_model(request.model)

    # Bound the input before it is held or forwarded. (EX63-001)
    logs = [str(line)[:MAX_LOG_LINE_CHARS] for line in request.logs[:MAX_LOG_LINES]]

    try:
        # Check cache first (if Redis is available)
        cache_key = _analysis_cache_key(
            tenant_id=request.tenant_id,
            analysis_type=request.analysis_type,
            model=request.model,
            logs=logs,
        )
        if redis_client:
            try:
                cached_result = await asyncio.wait_for(redis_client.get(cache_key), timeout=REDIS_TIMEOUT_S)
                if cached_result:
                    logger.info("Returning cached analysis result")
                    return AnalysisResult.model_validate_json(cached_result)
            except Exception as e:
                logger.warning(f"Cache retrieval failed: {e}")

        # Perform analysis
        result = await analyze_logs_with_openai(
            logs=logs,
            analysis_type=request.analysis_type,
            model=request.model
        )

        # Cache result (if Redis is available). Only a result the parser actually
        # validated is worth an hour of reuse; caching an `available=False`
        # extraction failure would pin a provider hiccup for the whole TTL.
        if redis_client and result.available:
            try:
                await asyncio.wait_for(
                    redis_client.setex(cache_key, CACHE_TTL_SECONDS, result.model_dump_json()),
                    timeout=REDIS_TIMEOUT_S,
                )
            except Exception as e:
                logger.warning(f"Cache storage failed: {e}")

        return result
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Log analysis failed: {e}")
        raise HTTPException(status_code=500, detail="Analysis service unavailable")

@app.get("/models", response_model=List[ModelStatus])
async def get_model_status(_: None = Depends(require_service_token)):
    """Get status and metrics for available AI models"""
    
    models = []
    
    for (model_name, analysis_type), metrics in model_metrics.items():
        
        error_rate = (
            metrics["errors"] / max(metrics["requests"], 1) 
            if metrics["requests"] > 0 else 0
        )
        
        models.append(ModelStatus(
            model_name=f"{model_name} ({analysis_type})",
            status="active" if metrics["requests"] > 0 else "idle",
            last_used=metrics["last_used"],
            total_requests=metrics["requests"],
            error_rate=error_rate
        ))
    
    return models

@app.post("/models/{model_name}/test")
async def test_model(model_name: str, _: None = Depends(require_service_token)):
    """Test a specific AI model"""
    
    _require_allowed_model(model_name)

    test_logs = [
        "2025-01-15 10:30:45 [AUTH] Failed login attempt from 192.168.1.100 for user admin",
        "2025-01-15 10:30:46 [AUTH] Failed login attempt from 192.168.1.100 for user root",
        "2025-01-15 10:30:47 [AUTH] Failed login attempt from 192.168.1.100 for user administrator"
    ]

    try:
        result = await analyze_logs_with_openai(
            logs=test_logs,
            analysis_type="threat_detection",
            model=model_name
        )
        
        return {
            "status": "success",
            "model": model_name,
            "test_result": {
                "threat_level": result.threat_level,
                "processing_time": result.processing_time,
                "indicators_found": len(result.threat_indicators)
            }
        }
        
    except HTTPException:
        raise
    except Exception as e:
        # The provider's exception text can carry endpoint, organisation and key
        # metadata. Log it; do not return it. (EX63-001)
        logger.error(f"Model test failed for {model_name}: {e}")
        return {
            "status": "error",
            "model": model_name,
            "error": "Model test failed; see service logs",
        }

@app.get("/metrics")
async def get_metrics(_: None = Depends(require_service_token)):
    """Get service metrics"""
    
    total_requests = sum(m["requests"] for m in model_metrics.values())
    total_errors = sum(m["errors"] for m in model_metrics.values())
    
    return {
        "service_status": "running",
        "total_requests": total_requests,
        "total_errors": total_errors,
        "error_rate": total_errors / max(total_requests, 1),
        "models_active": len(model_metrics),
        "cache_configured": bool(redis_client),
        "cache_reachable": await redis_ping(),
        # Actual process uptime. This returned time.time() — the wall clock,
        # labelled "uptime", so it read as ~56 years on any host. (EX63-005)
        "uptime_seconds": round(time.time() - _PROCESS_STARTED_AT, 3),
    }

if __name__ == "__main__":
    # Configure for development
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )