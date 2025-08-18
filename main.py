from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from endpoints.malicious import router as malicious_router

app = FastAPI()

# CORS settings: allow frontend to talk to backend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Or restrict to ["http://localhost:3000"] if needed
    allow_credentials=True,
    allow_methods=["*"],  # Allow all HTTP methods: POST, GET, OPTIONS, etc.
    allow_headers=["*"],  # Allow all headers like Content-Type, Authorization
)

app.include_router(malicious_router, prefix="/malicious")
