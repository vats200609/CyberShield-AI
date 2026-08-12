import os
import json

from dotenv import load_dotenv
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session
from google import genai

from app.database import get_db
from app.models.scan_history import ScanHistory


load_dotenv()

router = APIRouter(
    prefix="/threat",
    tags=["Threat Analysis"]
)


class ThreatRequest(BaseModel):
    text: str


client = genai.Client(
    api_key=os.getenv("GEMINI_API_KEY")
)


@router.post("/analyze")
def analyze_threat(
    request: ThreatRequest,
    db: Session = Depends(get_db)
):

    text = request.text.strip()

    suspicious_keywords = [
        "password",
        "verify your account",
        "click here",
        "urgent",
        "otp",
        "bank account",
        "login",
        "suspended",
        "winner",
        "claim",
        "payment",
        "refund",
    ]

    lower_text = text.lower()

    matches = [
        keyword
        for keyword in suspicious_keywords
        if keyword in lower_text
    ]

    prompt = f"""
You are CyberShield AI, an expert cybersecurity threat detection assistant.

Analyze this message:

{text}

Determine whether it contains:

- phishing
- credential theft
- financial fraud
- scam
- social engineering
- malware
- suspicious activity

Return ONLY valid JSON.
Do not use markdown.
Do not use ```.

Use exactly this structure:

{{
    "risk_level": "LOW",
    "risk_score": 0,
    "threat_type": "None",
    "confidence": 0,
    "explanation": "Short explanation",
    "recommendation": "Short security recommendation"
}}

Rules:

- risk_level must be LOW, MEDIUM, or HIGH
- risk_score must be between 0 and 100
- confidence must be between 0 and 100
- threat_type should be a short phrase
- explanation should clearly explain the reason
- recommendation should tell the user what to do
"""

    try:
        response = client.models.generate_content(
            model="gemini-3.6-flash",
            contents=prompt
        )

        ai_text = response.text.strip()

        # Remove accidental markdown fences
        ai_text = (
            ai_text
            .replace("```json", "")
            .replace("```", "")
            .strip()
        )

        ai_result = json.loads(ai_text)

    except Exception:
        ai_result = {
            "risk_level": (
                "HIGH" if len(matches) >= 3
                else "MEDIUM" if len(matches) >= 1
                else "LOW"
            ),
            "risk_score": (
                90 if len(matches) >= 3
                else 60 if len(matches) >= 1
                else 10
            ),
            "threat_type": (
                "Suspicious Activity" if matches else "None"
            ),
            "confidence": 70,
            "explanation": "AI analysis could not be parsed.",
            "recommendation": (
                "Do not click suspicious links or share "
                "passwords or OTPs."
            )
        }

    risk_level = ai_result.get("risk_level", "LOW")
    risk_score = ai_result.get("risk_score", 0)
    threat_type = ai_result.get("threat_type", "None")
    confidence = ai_result.get("confidence", 0)
    explanation = ai_result.get("explanation", "")
    recommendation = ai_result.get("recommendation", "")

    # Save threat scan to database
    history_record = ScanHistory(
        scan_type="THREAT",
        input_data=text,
        risk_level=risk_level,
        risk_score=risk_score,
        threat_type=threat_type,
        confidence=confidence,
        explanation=explanation,
        recommendation=recommendation
    )

    db.add(history_record)
    db.commit()
    db.refresh(history_record)

    # Return result to frontend
    return {
        "risk_level": risk_level,
        "risk_score": risk_score,
        "threat_type": threat_type,
        "confidence": confidence,
        "detected_keywords": matches,
        "indicators": matches,
        "explanation": explanation,
        "recommendation": recommendation,
        "message": "AI threat analysis completed"
    }