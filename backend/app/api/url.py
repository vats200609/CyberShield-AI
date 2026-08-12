from fastapi import APIRouter, Depends
from pydantic import BaseModel
from urllib.parse import urlparse
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.scan_history import ScanHistory


router = APIRouter(
    prefix="/url",
    tags=["URL Scanner"]
)


class URLRequest(BaseModel):
    url: str


@router.post("/scan")
def scan_url(
    request: URLRequest,
    db: Session = Depends(get_db)
):
    url = request.url.strip()

    if not url:
        return {
            "risk_level": "UNKNOWN",
            "risk_score": 0,
            "threat_type": "Invalid URL",
            "confidence": 100,
            "indicators": [],
            "explanation": "No URL was provided.",
            "recommendation": "Enter a valid URL."
        }

    # Basic URL parsing
    parsed = urlparse(
        url if "://" in url else "https://" + url
    )

    domain = parsed.netloc.lower()
    path = parsed.path.lower()

    indicators = []
    score = 0

    # Suspicious keywords
    suspicious_words = [
        "login",
        "verify",
        "verification",
        "secure",
        "account",
        "update",
        "password",
        "otp",
        "bank",
        "wallet",
        "confirm",
        "suspended"
    ]

    for word in suspicious_words:
        if word in url.lower():
            indicators.append(word)
            score += 8

    # IP address instead of normal domain
    if domain.replace(".", "").isdigit():
        indicators.append("IP address used as domain")
        score += 25

    # URL contains @
    if "@" in url:
        indicators.append("@ symbol in URL")
        score += 20

    # Very long URL
    if len(url) > 120:
        indicators.append("Unusually long URL")
        score += 10

    # Suspicious TLDs
    suspicious_tlds = [
        ".xyz",
        ".top",
        ".click",
        ".buzz",
        ".tk",
        ".ml",
        ".ga"
    ]

    if any(domain.endswith(tld) for tld in suspicious_tlds):
        indicators.append("Suspicious domain extension")
        score += 20

    # HTTPS check
    if parsed.scheme != "https":
        indicators.append("No HTTPS encryption")
        score += 15

    score = min(score, 100)

    # Risk classification
    if score >= 70:
        risk_level = "HIGH"
        threat_type = "Potential Phishing URL"

    elif score >= 35:
        risk_level = "MEDIUM"
        threat_type = "Suspicious URL"

    else:
        risk_level = "LOW"
        threat_type = "Likely Safe URL"

    # Recommendation
    if risk_level == "HIGH":
        recommendation = (
            "Do not open this URL or enter passwords, OTPs, "
            "or financial information."
        )

    elif risk_level == "MEDIUM":
        recommendation = (
            "Verify the domain carefully before opening the link "
            "or entering sensitive information."
        )

    else:
        recommendation = (
            "No major suspicious indicators were detected, "
            "but always verify the domain before trusting it."
        )

    explanation = (
        "The URL was analyzed using multiple security indicators. "
        f"{len(indicators)} suspicious indicator(s) were detected."
    )

    # Save scan to database
    history_record = ScanHistory(
        scan_type="URL",
        input_data=url,
        risk_level=risk_level,
        risk_score=score,
        threat_type=threat_type,
        confidence=90,
        explanation=explanation,
        recommendation=recommendation
    )

    db.add(history_record)
    db.commit()
    db.refresh(history_record)

    # Return result to frontend
    return {
        "risk_level": risk_level,
        "risk_score": score,
        "threat_type": threat_type,
        "confidence": 90,
        "indicators": indicators,
        "domain": domain,
        "explanation": explanation,
        "recommendation": recommendation
    }