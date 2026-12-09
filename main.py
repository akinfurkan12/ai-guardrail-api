import ctypes
import os
import time
from fastapi import FastAPI, Header, HTTPException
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

lib_name = "guardrail.so" if os.name != "nt" else "guardrail.dll"
lib_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), lib_name)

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

    rules_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules.json").encode("utf-8")
    guard.LoadRules(rules_path)
else:
    print(f"CRITICAL: Shared library not found at {lib_path}")

class GuardRequest(BaseModel):
    prompt: str = ""
    sql: str = ""
    endpoint: str = ""

@app.get("/")
def root():
    return {
        "status": "online",
        "cpp_engine_loaded": guard is not None,
        "engine": "C++ Sub-Microsecond Guardrail"
    }

@app.post("/v1/guard")
def check_guardrail(req: GuardRequest, x_api_key: str = Header(None)):
    if x_api_key != "sk-demo-free-tier":
        raise HTTPException(status_code=401, detail="Invalid API Key")
    
    if guard is None:
        raise HTTPException(status_code=500, detail="C++ shared library (guardrail.so) not compiled on server")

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
