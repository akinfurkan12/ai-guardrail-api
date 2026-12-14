
import ctypes
import json
import os
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="ShieldCore API")
@app.get("/")
def root():
    return {"status": "ShieldCore API is running"}

@app.get("/health")
def health():
    return {
        "status": "healthy",
        "cpp_engine_loaded": True
    }
# Frontend erişim izni
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://akinfurkan12.github.io",
    ],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# C++ kütüphanesini yükle
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

lib_name = "guardrail.so" if os.name != "nt" else "guardrail.dll"
lib_path = os.path.join(BASE_DIR, lib_name)
rules_path = os.path.join(BASE_DIR, "rules.json")

guard = None

if os.path.exists(lib_path):
    guard = ctypes.CDLL(lib_path)

    guard.LoadRules.argtypes = [ctypes.c_char_p]
    guard.LoadRules.restype = ctypes.c_bool

    guard.CheckPromptSafe.argtypes = [ctypes.c_char_p]
    guard.CheckPromptSafe.restype = ctypes.c_bool

    guard.CheckSQLSafe.argtypes = [ctypes.c_char_p]
    guard.CheckSQLSafe.restype = ctypes.c_bool

    guard.CheckEndpointSafe.argtypes = [ctypes.c_char_p]
    guard.CheckEndpointSafe.restype = ctypes.c_bool

    rules_loaded = guard.LoadRules(
        rules_path.encode("utf-8")
    )

    if not rules_loaded:
        raise RuntimeError("Could not load rules.json")


@app.get("/")
def root():
    return {
        "status": "online",
        "cpp_engine_loaded": guard is not None
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "cpp_engine_loaded": guard is not None
    }


@app.post("/v1/guard")
async def check_guardrail(request: Request):

    raw_body = await request.body()

    try:
        data = json.loads(raw_body.decode("utf-8"))
    except Exception:
        raise HTTPException(
            status_code=400,
            detail="Invalid JSON"
        )

    if data.get("api_key") != "sk-demo-free-tier":
        raise HTTPException(
            status_code=401,
            detail="Invalid API Key"
        )

    if guard is None:
        raise HTTPException(
            status_code=500,
            detail="C++ engine not loaded"
        )

    t0 = time.perf_counter_ns()

    p_safe = guard.CheckPromptSafe(
        str(data.get("prompt", "")).encode("utf-8")
    )

    s_safe = guard.CheckSQLSafe(
        str(data.get("sql", "")).encode("utf-8")
    )

    e_safe = guard.CheckEndpointSafe(
        str(data.get("endpoint", "")).encode("utf-8")
    )

    elapsed_us = round(
        (time.perf_counter_ns() - t0) / 1000.0,
        2
    )

    if not p_safe:
        return {
            "safe": False,
            "reason": "PROMPT_INJECTION",
            "latency_us": elapsed_us
        }

    if not s_safe:
        return {
            "safe": False,
            "reason": "DANGEROUS_SQL",
            "latency_us": elapsed_us
        }

    if not e_safe:
        return {
            "safe": False,
            "reason": "SENSITIVE_ENDPOINT",
            "latency_us": elapsed_us
        }

    return {
        "safe": True,
        "reason": "CLEAN",
        "latency_us": elapsed_us
    }
