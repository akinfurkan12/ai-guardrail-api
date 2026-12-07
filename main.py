import ctypes
import os
import time
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(title="Sub-Microsecond AI Guardrail API")

# Web sitenden (Landing Page) API'ye istek atabilmek icin CORS izni
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Windows'ta Release DLL, Linux sunucuda .so yukler
lib_path = (
    r"C:\Users\Akın Furkan Doğan\source\repos\Project1\x64\Release\Project1.dll"
    if os.name == "nt"
    else "./guardrail.so"
)

engine = ctypes.CDLL(lib_path)

engine.LoadRules.argtypes = [ctypes.c_char_p]
engine.LoadRules.restype = ctypes.c_bool
engine.CheckPromptSafe.argtypes = [ctypes.c_char_p]
engine.CheckPromptSafe.restype = ctypes.c_bool
engine.CheckSQLSafe.argtypes = [ctypes.c_char_p]
engine.CheckSQLSafe.restype = ctypes.c_bool
engine.CheckEndpointSafe.argtypes = [ctypes.c_char_p]
engine.CheckEndpointSafe.restype = ctypes.c_bool

engine.LoadRules(b"rules.json")

VALID_KEYS = {
    "sk-demo-free-tier": {"plan": "free", "limit": 1000},
    "sk-pro-live-001": {"plan": "pro", "limit": 1000000}
}

class GuardRequest(BaseModel):
    prompt: str = ""
    sql: str = ""
    endpoint: str = ""

@app.post("/v1/guard")
def check_guardrail(req: GuardRequest, x_api_key: str = Header(None)):
    if x_api_key not in VALID_KEYS:
        raise HTTPException(status_code=401, detail="Invalid or missing API Key")

    start = time.perf_counter_ns()
    prompt_ok = engine.CheckPromptSafe(req.prompt.encode("utf-8")) if req.prompt else True
    sql_ok = engine.CheckSQLSafe(req.sql.encode("utf-8")) if req.sql else True
    ep_ok = engine.CheckEndpointSafe(req.endpoint.encode("utf-8")) if req.endpoint else True
    latency_us = round((time.perf_counter_ns() - start) / 1000.0, 2)

    if not prompt_ok:
        return {"safe": False, "reason": "PROMPT_INJECTION", "latency_us": latency_us}
    if not sql_ok:
        return {"safe": False, "reason": "DANGEROUS_SQL", "latency_us": latency_us}
    if not ep_ok:
        return {"safe": False, "reason": "SENSITIVE_ENDPOINT", "latency_us": latency_us}

    return {"safe": True, "reason": "PASSED", "latency_us": latency_us}