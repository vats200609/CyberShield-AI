import { useState } from "react";
import "./App.css";

function App() {
  const [text, setText] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const [url, setUrl] = useState("");
  const [urlResult, setUrlResult] = useState(null);
  const [urlLoading, setUrlLoading] = useState(false);
  const [urlError, setUrlError] = useState("");

  // MESSAGE THREAT ANALYZER
  const analyzeThreat = async () => {
    if (!text.trim()) {
      setError("Please enter a message to analyze.");
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const response = await fetch(
        "http://127.0.0.1:8000/threat/analyze",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ text }),
        }
      );

      if (!response.ok) {
        throw new Error("Threat analysis failed");
      }

      const data = await response.json();
      setResult(data);
    } catch (err) {
      setError(
        "Unable to connect to CyberShield AI backend. Make sure FastAPI is running."
      );
    } finally {
      setLoading(false);
    }
  };

  // URL SCANNER
  const scanUrl = async () => {
    if (!url.trim()) {
      setUrlError("Please enter a URL to scan.");
      return;
    }

    setUrlLoading(true);
    setUrlError("");
    setUrlResult(null);

    try {
      const response = await fetch(
        "http://127.0.0.1:8000/url/scan",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ url }),
        }
      );

      if (!response.ok) {
        throw new Error("URL scan failed");
      }

      const data = await response.json();
      setUrlResult(data);
    } catch (err) {
      setUrlError(
        "Unable to scan URL. Make sure the CyberShield AI backend is running."
      );
    } finally {
      setUrlLoading(false);
    }
  };

  const riskClass =
    result?.risk_level === "HIGH"
      ? "risk-high"
      : result?.risk_level === "MEDIUM"
        ? "risk-medium"
        : "risk-low";

  const urlRiskClass =
    urlResult?.risk_level === "HIGH"
      ? "risk-high"
      : urlResult?.risk_level === "MEDIUM"
        ? "risk-medium"
        : "risk-low";

  return (
    <div className="app">

      {/* NAVBAR */}
      <header className="navbar">
        <div className="logo">
          <span>🛡️</span>
          CyberShield AI
        </div>

        <div className="status">
          <span className="status-dot"></span>
          AI Engine Online
        </div>
      </header>

      <main className="container">

        {/* HERO */}
        <section className="hero">
          <div className="badge">
            AI-POWERED CYBERSECURITY
          </div>

          <h1>
            Detect threats.
            <br />
            <span>Stay protected.</span>
          </h1>

          <p>
            Analyze suspicious messages, phishing attempts, URLs and
            social engineering attacks using AI.
          </p>
        </section>

        {/* MESSAGE THREAT ANALYZER */}
        <section className="analyzer-card">

          <div className="card-header">
            <div>
              <h2>Threat Analyzer</h2>
              <p>Paste a suspicious message below</p>
            </div>

            <span className="shield-small">
              🔐
            </span>
          </div>

          <textarea
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="Paste a suspicious SMS, email or message here..."
          />

          <div className="action-row">
            <span>{text.length} characters</span>

            <button
              onClick={analyzeThreat}
              disabled={loading}
            >
              {loading
                ? "Analyzing..."
                : "🔍 Analyze Threat"}
            </button>
          </div>

          {error && (
            <div className="error">
              {error}
            </div>
          )}

        </section>

        {/* MESSAGE RESULT */}
        {result && (
          <section className="result-card">

            <div className="result-top">

              <div>
                <p className="result-label">
                  THREAT ASSESSMENT
                </p>

                <h2 className={riskClass}>
                  {result.risk_level} RISK
                </h2>
              </div>

              <div className={`score ${riskClass}`}>
                <strong>
                  {result.risk_score}
                </strong>

                <span>/100</span>
              </div>

            </div>

            <div className="result-grid">

              <div className="info-box">
                <span>Threat Type</span>
                <strong>
                  {result.threat_type}
                </strong>
              </div>

              <div className="info-box">
                <span>AI Confidence</span>
                <strong>
                  {result.confidence}%
                </strong>
              </div>

            </div>

            <div className="section">
              <h3>🚨 Detected Indicators</h3>

              <div className="keywords">
                {result.detected_keywords?.length > 0
                  ? result.detected_keywords.map(
                    (keyword, index) => (
                      <span key={index}>
                        {keyword}
                      </span>
                    )
                  )
                  : result.indicators?.length > 0
                    ? result.indicators.map(
                      (indicator, index) => (
                        <span key={index}>
                          {indicator}
                        </span>
                      )
                    )
                    : "No suspicious indicators detected"}
              </div>
            </div>

            <div className="section">
              <h3>🧠 AI Explanation</h3>
              <p>{result.explanation}</p>
            </div>

            <div className="recommendation">
              <h3>🛡️ Security Recommendation</h3>
              <p>{result.recommendation}</p>
            </div>

          </section>
        )}

        {/* URL SCANNER */}
        <section
          className="analyzer-card"
          style={{ marginTop: "28px" }}
        >

          <div className="card-header">

            <div>
              <h2>🔗 URL Threat Scanner</h2>

              <p>
                Check a suspicious website or phishing link
              </p>
            </div>

            <span className="shield-small">
              🌐
            </span>

          </div>

          <input
            type="text"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://example.com/login"
            style={{
              width: "100%",
              boxSizing: "border-box",
              padding: "20px",
              border: "1px solid rgba(255,255,255,0.1)",
              borderRadius: "15px",
              outline: "none",
              background: "#090f1b",
              color: "#f5f7ff",
              fontSize: "16px",
            }}
          />

          <div className="action-row">

            <span>
              {url.length} characters
            </span>

            <button
              onClick={scanUrl}
              disabled={urlLoading}
            >
              {urlLoading
                ? "Scanning..."
                : "🔎 Scan URL"}
            </button>

          </div>

          {urlError && (
            <div className="error">
              {urlError}
            </div>
          )}

        </section>

        {/* URL RESULT */}
        {urlResult && (
          <section className="result-card">

            <div className="result-top">

              <div>
                <p className="result-label">
                  URL SECURITY ASSESSMENT
                </p>

                <h2 className={urlRiskClass}>
                  {urlResult.risk_level} RISK
                </h2>
              </div>

              <div className={`score ${urlRiskClass}`}>
                <strong>
                  {urlResult.risk_score}
                </strong>

                <span>/100</span>
              </div>

            </div>

            <div className="result-grid">

              <div className="info-box">
                <span>Threat Type</span>

                <strong>
                  {urlResult.threat_type}
                </strong>
              </div>

              <div className="info-box">
                <span>AI Confidence</span>

                <strong>
                  {urlResult.confidence}%
                </strong>
              </div>

            </div>

            <div className="section">

              <h3>🔗 Scanned URL</h3>

              <p>
                {urlResult.url || url}
              </p>

            </div>

            <div className="section">

              <h3>🌐 Domain</h3>

              <p>
                {urlResult.domain || "Not available"}
              </p>

            </div>

            <div className="section">

              <h3>🚨 Security Indicators</h3>

              <div className="keywords">

                {urlResult.indicators?.length > 0
                  ? urlResult.indicators.map(
                    (indicator, index) => (
                      <span key={index}>
                        {indicator}
                      </span>
                    )
                  )
                  : "No suspicious indicators detected"}

              </div>

            </div>

            <div className="section">

              <h3>🧠 AI Explanation</h3>

              <p>
                {urlResult.explanation}
              </p>

            </div>

            <div className="recommendation">

              <h3>
                🛡️ Security Recommendation
              </h3>

              <p>
                {urlResult.recommendation}
              </p>

            </div>

          </section>
        )}

        {/* FOOTER */}
        <footer>
          <strong>
            CyberShield AI
          </strong>

          <span>
            AI-powered threat intelligence
          </span>
        </footer>

      </main>
    </div>
  );
}

export default App;