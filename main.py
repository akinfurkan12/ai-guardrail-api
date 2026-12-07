import ctypes
import os
import time
from fastapi import FastAPI, Header, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(title="Sub-Microsecond AI Guardrail API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

lib_path = os.path.abspath("guardrail.so" if os.name != "nt" else "guardrail.dll")
guard = ctypes.CDLL(lib_path)

guard.LoadRules.argtypes = [ctypes.c_char_p]
guard.LoadRules.restype = ctypes.c_bool
guard.CheckPromptSafe.argtypes = [ctypes.c_char_p]
guard.CheckPromptSafe.restype = ctypes.c_bool
guard.CheckSQLSafe.argtypes = [ctypes.c_char_p]
guard.CheckSQLSafe.restype = ctypes.c_bool
guard.CheckEndpointSafe.argtypes = [ctypes.c_char_p]
guard.CheckEndpointSafe.restype = ctypes.c_bool

guard.LoadRules(b"rules.json")

class GuardRequest(BaseModel):
    prompt: str = ""
    sql: str = ""
    endpoint: str = ""

@app.options("/v1/guard")
def preflight_guard():
    return Response(
        status_code=200,
        headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "POST, OPTIONS",
            "Access-Control-Allow-Headers": "*",
        },
    )

@app.get("/")
def root():
    return {"status": "online", "docs": "/docs", "engine": "C++ Sub-Microsecond Guardrail"}

@app.post("/v1/guard")
def check_guardrail(req: GuardRequest, x_api_key: str = Header(None)):
    if x_api_key != "sk-demo-free-tier":
        raise HTTPException(status_code=401, detail="Invalid API Key")
    
    t0 = time.perf_counter_ns()
    p_safe = guard.CheckPromptSafe(req.prompt.encode("utf-8"))
    s_safe = guard.CheckSQLSafe(req.sql.encode("utf-8"))
    e_safe = guard.CheckEndpointSafe(req.endpoint.encode("utf-8"))
    elapsed_us = round((time.perf_counter_ns() - t0) / 1000.0, 2)

    if not p_safe:
        return {"safe": False, "reason": "PROMPT_INJECTION", "latency_us": elapsed_us}
    if not s_safe:
        return {"safe": False, "reason": "DANGEROUS_SQL", "latency_us": elapsed_us}
    if not e_safe:
        return {"safe": False, "reason": "SENSITIVE_ENDPOINT", "latency_us": elapsed_us}
    
    return {"safe": True, "reason": "CLEAN", "latency_us": elapsed_us}
