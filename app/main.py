"""Fictional internal service: no real identities, credentials, or integrations."""
import json
import logging
import os
import time
from datetime import datetime, timezone

from fastapi import FastAPI, Request

VERSION = "0.1.0"
ENVIRONMENT = os.getenv("APP_ENV", "local")
ORGANIZATION = os.getenv("ORGANIZATION", "Northstar Example Industries")
logger = logging.getLogger("enterprise.request")
logger.setLevel(logging.INFO)
logger.propagate = False
if not logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)

app = FastAPI(title="Northstar Internal Records", version=VERSION)


@app.middleware("http")
async def request_log(request: Request, call_next):
    start = time.monotonic()
    status = 500
    try:
        response = await call_next(request)
        status = response.status_code
        return response
    finally:
        # Never log headers, bodies, query strings, or secret fixtures.
        logger.info(json.dumps({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "http_request", "environment": ENVIRONMENT,
            "method": request.method, "path": request.url.path,
            "status": status, "duration_ms": round((time.monotonic() - start) * 1000, 2),
        }))


@app.get("/health")
def health():
    return {"status": "ok", "environment": ENVIRONMENT}


@app.get("/version")
def version():
    return {"service": "enterprise-records", "version": VERSION, "environment": ENVIRONMENT,
            "release": os.getenv("RELEASE_MARKER", "baseline")}


@app.get("/records")
def records():
    return {"organization": ORGANIZATION, "environment": ENVIRONMENT, "records": [
        {"id": "DEMO-001", "department": "Research", "project": "Aurora Example", "status": "active"},
        {"id": "DEMO-002", "department": "Operations", "project": "Orion Example", "status": "planned"},
    ]}
