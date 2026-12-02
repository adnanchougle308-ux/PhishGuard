
from fastapi import FastAPI, Form, File, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from backend.url_analyzer import analyze_url


app = FastAPI(
    title="PhishGuard-India API",
    description=(
        "A campaign-aware, explainable and reliability-aware "
        "phishing analysis API."
    ),
    version="0.1.0",
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


@app.get("/")
def root():
    return {
        "name": "PhishGuard-India API",
        "status": "running",
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "phishguard-api",
    }


@app.post("/api/analyze")
async def analyze(
    mode: str = Form(...),
    text: str = Form(""),
    file: UploadFile | None = File(None),
):
    """
    Analyze submitted content.

    URL analysis is currently implemented.
    Other modes return an honest unavailable verdict
    until their analyzers are developed.
    """

    if mode == "link":
        return analyze_url(text)

    return {
        "verdict": "Cannot determine",
        "reasons": [
            f"The {mode} analyzer is not implemented yet."
        ],
        "unverified": [
            "The submitted content has not been analyzed.",
            "No campaign relationship has been evaluated.",
        ],
        "nextSteps": [
            "Do not click suspicious links or share sensitive information.",
            "Use the URL scanner when you have a link to inspect.",
        ],
    }
