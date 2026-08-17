#!/usr/bin/env python3
"""
SecureWatch Intelligence - AI Service
Separate microservice for AI model inference and threat analysis
"""

import asyncio
import logging
import os
import re
import time
from typing import Dict, List, Optional, Any
from async_lru import alru_cache

import redis
import uvicorn
from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
import openai
from openai import AsyncOpenAI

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

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize Redis for caching (optional)
redis_client = None
if os.getenv("REDIS_URL"):
    try:
        redis_client = redis.from_url(os.getenv("REDIS_URL"))
        logger.info("Redis connection established")
    except Exception as e:
        logger.warning(f"Redis connection failed: {e}")

# Initialize OpenAI client
openai_client = None
if os.getenv("OPENAI_API_KEY"):
    openai_client = AsyncOpenAI(api_key=os.getenv("OPENAI_API_KEY"))
    logger.info("OpenAI client initialized")

# Pydantic models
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

@alru_cache(maxsize=1000)
async def cached_analysis(log_hash: str, model: str) -> Dict:
    """Cache analysis results to avoid redundant processing"""
    return None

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
        system_prompt = """You are a cybersecurity analyst specializing in anomaly detection.
        Analyze the security logs for unusual patterns, behaviors, or deviations from normal activity.
        Focus on statistical anomalies, timing irregularities, and behavioral patterns."""
    
    else:
        system_prompt = """You are a cybersecurity expert. Analyze the provided security logs
        and provide insights based on your expertise."""
    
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
        
        # Update metrics
        model_key = f"{model}_{analysis_type}"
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
        model_key = f"{model}_{analysis_type}"
        if model_key in model_metrics:
            model_metrics[model_key]["errors"] += 1
            
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

# API Endpoints

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "timestamp": time.time(),
        "service": "SecureWatch AI Service",
        "models_available": bool(openai_client),
        "cache_available": bool(redis_client)
    }

@app.post("/analyze", response_model=AnalysisResult)
async def analyze_logs(
    request: LogAnalysisRequest,
    client: AsyncOpenAI = Depends(get_openai_client)
):
    """Analyze security logs for threats and anomalies"""
    
    if not request.logs:
        raise HTTPException(status_code=400, detail="No logs provided for analysis")
    
    try:
        # Check cache first (if Redis is available)
        cache_key = None
        if redis_client:
            log_hash = hash(str(request.logs))
            cache_key = f"analysis:{request.tenant_id}:{log_hash}:{request.model}"
            
            try:
                cached_result = redis_client.get(cache_key)
                if cached_result:
                    logger.info("Returning cached analysis result")
                    return AnalysisResult.parse_raw(cached_result)
            except Exception as e:
                logger.warning(f"Cache retrieval failed: {e}")
        
        # Perform analysis
        result = await analyze_logs_with_openai(
            logs=request.logs,
            analysis_type=request.analysis_type,
            model=request.model
        )
        
        # Cache result (if Redis is available)
        if redis_client and cache_key:
            try:
                redis_client.setex(
                    cache_key, 
                    3600,  # 1 hour cache
                    result.json()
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
async def get_model_status():
    """Get status and metrics for available AI models"""
    
    models = []
    
    for model_key, metrics in model_metrics.items():
        model_name, analysis_type = model_key.rsplit("_", 1)
        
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
async def test_model(model_name: str):
    """Test a specific AI model"""
    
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
        
    except Exception as e:
        return {
            "status": "error",
            "model": model_name,
            "error": str(e)
        }

@app.get("/metrics")
async def get_metrics():
    """Get service metrics"""
    
    total_requests = sum(m["requests"] for m in model_metrics.values())
    total_errors = sum(m["errors"] for m in model_metrics.values())
    
    return {
        "service_status": "running",
        "total_requests": total_requests,
        "total_errors": total_errors,
        "error_rate": total_errors / max(total_requests, 1),
        "models_active": len(model_metrics),
        "cache_enabled": bool(redis_client),
        "uptime": time.time()  # Would track actual uptime in production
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