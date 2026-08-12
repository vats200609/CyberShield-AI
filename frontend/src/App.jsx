import { useEffect, useMemo, useState } from "react";
import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Tooltip,
  Legend,
  BarChart,
  Bar,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
} from "recharts";
import "./App.css";

const API_BASE = "http://127.0.0.1:8000";

function App() {
  const [activePage, setActivePage] = useState("dashboard");

  const [text, setText] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const [url, setUrl] = useState("");
  const [urlResult, setUrlResult] = useState(null);
  const [urlLoading, setUrlLoading] = useState(false);
  const [urlError, setUrlError] = useState("");

  const [history, setHistory] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(false);

  const [dashboardStats, setDashboardStats] = useState({
    total_scans: 0,
    safe_scans: 0,
    medium_scans: 0,
    high_scans: 0,
    message_scans: 0,
    url_scans: 0,
  });

  const analyzeThreat = async () => {
    if (!text.trim()) {
      setError("Please enter a message to analyze.");
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const response = await fetch(`${API_BASE}/threat/analyze`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ text }),
      });

      if (!response.ok) {
        throw new Error("Threat analysis failed");
      }

      const data = await response.json();

      setResult(data);

      await fetchHistory();
      await fetchDashboardStats();
    } catch (err) {
      setError(
        "Unable to connect to CyberShield AI backend. Make sure FastAPI is running."
      );
    } finally {
      setLoading(false);
    }
  };

  const scanUrl = async () => {
    if (!url.trim()) {
      setUrlError("Please enter a URL to scan.");
      return;
    }

    setUrlLoading(true);
    setUrlError("");
    setUrlResult(null);

    try {
      const response = await fetch(`${API_BASE}/url/scan`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ url }),
      });

      if (!response.ok) {
        throw new Error("URL scan failed");
      }

      const data = await response.json();

      setUrlResult(data);

      await fetchHistory();
      await fetchDashboardStats();
    } catch (err) {
      setUrlError(
        "Unable to scan URL. Make sure the CyberShield AI backend is running."
      );
    } finally {
      setUrlLoading(false);
    }
  };

  const fetchHistory = async () => {
    setHistoryLoading(true);

    try {
      const response = await fetch(`${API_BASE}/history/`);

      if (!response.ok) {
        throw new Error("History request failed");
      }

      const data = await response.json();

      setHistory(Array.isArray(data) ? data : []);
    } catch (err) {
      console.error("History error:", err);
    } finally {
      setHistoryLoading(false);
    }
  };

  const fetchDashboardStats = async () => {
    try {
      const response = await fetch(`${API_BASE}/history/stats`);

      if (!response.ok) {
        throw new Error("Dashboard stats request failed");
      }

      const data = await response.json();

      setDashboardStats({
        total_scans: data.total_scans ?? 0,
        safe_scans: data.safe_scans ?? 0,
        medium_scans: data.medium_scans ?? 0,
        high_scans: data.high_scans ?? 0,
        message_scans: data.message_scans ?? 0,
        url_scans: data.url_scans ?? 0,
      });
    } catch (err) {
      console.error("Dashboard stats error:", err);
    }
  };

  useEffect(() => {
    fetchHistory();
    fetchDashboardStats();
  }, []);

  const stats = useMemo(() => {
    return {
      total: dashboardStats.total_scans,
      low: dashboardStats.safe_scans,
      medium: dashboardStats.medium_scans,
      high: dashboardStats.high_scans,
    };
  }, [dashboardStats]);

  /*
    We calculate scan type from actual history as a fallback.
    This also handles existing database records where scan_type
    may be stored as URL / THREAT.
  */
  const scanTypeStats = useMemo(() => {
    let messageScans = 0;
    let urlScans = 0;

    history.forEach((item) => {
      const type = String(item.scan_type || "").toUpperCase();

      if (type === "URL") {
        urlScans += 1;
      } else {
        messageScans += 1;
      }
    });

    return {
      messageScans,
      urlScans,
    };
  }, [history]);

  const riskData = useMemo(() => {
    return [
      {
        name: "Safe",
        value: stats.low,
      },
      {
        name: "Medium",
        value: stats.medium,
      },
      {
        name: "High",
        value: stats.high,
      },
    ];
  }, [stats]);

  const scanTypeData = useMemo(() => {
    return [
      {
        name: "Messages",
        scans: scanTypeStats.messageScans,
      },
      {
        name: "URLs",
        scans: scanTypeStats.urlScans,
      },
    ];
  }, [scanTypeStats]);

  const trendData = useMemo(() => {
    return history
      .slice()
      .reverse()
      .slice(-10)
      .map((item, index) => ({
        name: `Scan ${index + 1}`,
        score: Number(item.risk_score ?? 0),
      }));
  }, [history]);

  const riskColors = [
    "#22c55e",
    "#f59e0b",
    "#ef4444",
  ];

  const riskClass = (risk) => {
    const value = String(risk || "").toUpperCase();

    if (value === "HIGH") return "risk-high";
    if (value === "MEDIUM") return "risk-medium";

    return "risk-low";
  };

  const formatDate = (date) => {
    if (!date) return "Recently";

    const parsed = new Date(date);

    if (Number.isNaN(parsed.getTime())) {
      return date;
    }

    return parsed.toLocaleString();
  };

  const showAnalyzer = () => {
    setActivePage("analyzer");

    setTimeout(() => {
      document
        .getElementById("threat-analyzer")
        ?.scrollIntoView({ behavior: "smooth" });
    }, 50);
  };

  const showUrlScanner = () => {
    setActivePage("url");

    setTimeout(() => {
      document
        .getElementById("url-scanner")
        ?.scrollIntoView({ behavior: "smooth" });
    }, 50);
  };

  return (
    <div className="app">
      <header className="navbar">
        <div className="logo">
          <span>🛡️</span>
          <strong>CyberShield AI</strong>
        </div>

        <div className="status">
          <span className="status-dot"></span>
          AI Engine Online
        </div>
      </header>

      <div className="layout">
        <aside className="sidebar">
          <div className="sidebar-title">SECURITY CENTER</div>

          <button
            className={`nav-item ${activePage === "dashboard" ? "active" : ""
              }`}
            onClick={() => {
              setActivePage("dashboard");
              fetchDashboardStats();
              fetchHistory();
            }}
          >
            📊 Dashboard
          </button>

          <button
            className={`nav-item ${activePage === "analyzer" ? "active" : ""
              }`}
            onClick={showAnalyzer}
          >
            🛡️ Threat Analyzer
          </button>

          <button
            className={`nav-item ${activePage === "url" ? "active" : ""}`}
            onClick={showUrlScanner}
          >
            🌐 URL Scanner
          </button>

          <button
            className={`nav-item ${activePage === "history" ? "active" : ""
              }`}
            onClick={() => {
              setActivePage("history");
              fetchHistory();
            }}
          >
            📜 Scan History
          </button>

          <div className="sidebar-bottom">
            <div className="security-mini">
              <span>🔐</span>

              <div>
                <strong>Protected</strong>
                <small>AI monitoring active</small>
              </div>
            </div>
          </div>
        </aside>

        <main className="main-content">
          {activePage === "dashboard" && (
            <>
              <section className="dashboard-hero">
                <div>
                  <div className="badge">
                    AI-POWERED CYBERSECURITY
                  </div>

                  <h1>
                    Security
                    <span> Command Center</span>
                  </h1>

                  <p>
                    Detect suspicious messages, phishing URLs and social
                    engineering attacks with CyberShield AI.
                  </p>
                </div>

                <div className="hero-shield">🛡️</div>
              </section>

              <section className="stats-grid">
                <div className="stat-card">
                  <div className="stat-icon blue">📊</div>

                  <div>
                    <span>Total Scans</span>
                    <strong>{stats.total}</strong>
                  </div>
                </div>

                <div className="stat-card">
                  <div className="stat-icon green">✓</div>

                  <div>
                    <span>Safe</span>
                    <strong>{stats.low}</strong>
                  </div>
                </div>

                <div className="stat-card">
                  <div className="stat-icon orange">⚠</div>

                  <div>
                    <span>Medium Risk</span>
                    <strong>{stats.medium}</strong>
                  </div>
                </div>

                <div className="stat-card">
                  <div className="stat-icon red">!</div>

                  <div>
                    <span>High Risk</span>
                    <strong>{stats.high}</strong>
                  </div>
                </div>
              </section>

              {/* ANALYTICS */}
              <section className="analytics-grid">
                <div className="analytics-card">
                  <div className="section-heading">
                    <div>
                      <h2>Risk Distribution</h2>
                      <p>Security risk across all scans</p>
                    </div>
                  </div>

                  {stats.total === 0 ? (
                    <div className="analytics-empty">
                      No scan data available yet.
                    </div>
                  ) : (
                    <div className="chart-container">
                      <ResponsiveContainer width="100%" height={280}>
                        <PieChart>
                          <Pie
                            data={riskData}
                            cx="50%"
                            cy="50%"
                            innerRadius={65}
                            outerRadius={100}
                            paddingAngle={4}
                            dataKey="value"
                            nameKey="name"
                          >
                            {riskData.map((entry, index) => (
                              <Cell
                                key={`risk-cell-${index}`}
                                fill={riskColors[index]}
                              />
                            ))}
                          </Pie>

                          <Tooltip />

                          <Legend />
                        </PieChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </div>

                <div className="analytics-card">
                  <div className="section-heading">
                    <div>
                      <h2>Scan Sources</h2>
                      <p>Messages vs URL scans</p>
                    </div>
                  </div>

                  <div className="chart-container">
                    <ResponsiveContainer width="100%" height={280}>
                      <BarChart
                        data={scanTypeData}
                        margin={{
                          top: 10,
                          right: 20,
                          left: 0,
                          bottom: 10,
                        }}
                      >
                        <CartesianGrid strokeDasharray="3 3" />

                        <XAxis dataKey="name" />

                        <YAxis allowDecimals={false} />

                        <Tooltip />

                        <Bar
                          dataKey="scans"
                          name="Scans"
                          fill="#2563eb"
                          radius={[8, 8, 0, 0]}
                        />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                <div className="analytics-card">
                  <div className="section-heading">
                    <div>
                      <h2>Recent Scan Trend</h2>
                      <p>Risk score across your latest scans</p>
                    </div>
                  </div>

                  {trendData.length === 0 ? (
                    <div className="analytics-empty">
                      No scan data available yet.
                    </div>
                  ) : (
                    <div className="chart-container">
                      <ResponsiveContainer width="100%" height={280}>
                        <LineChart
                          data={trendData}
                          margin={{
                            top: 10,
                            right: 20,
                            left: 0,
                            bottom: 10,
                          }}
                        >
                          <CartesianGrid strokeDasharray="3 3" />
                          <XAxis dataKey="name" />
                          <YAxis
                            domain={[0, 100]}
                            allowDecimals={false}
                          />
                          <Tooltip />
                          <Line
                            type="monotone"
                            dataKey="score"
                            name="Risk Score"
                            stroke="#8b5cf6"
                            strokeWidth={3}
                            dot={{ r: 5 }}
                            activeDot={{ r: 7 }}
                          />
                        </LineChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </div>
              </section>

              <section className="tools-grid">
                <div className="tool-card">
                  <div className="tool-icon">🛡️</div>

                  <h2>Threat Analyzer</h2>

                  <p>
                    Analyze suspicious SMS, emails and messages for social
                    engineering threats.
                  </p>

                  <button onClick={showAnalyzer}>
                    Analyze Message →
                  </button>
                </div>

                <div className="tool-card">
                  <div className="tool-icon">🌐</div>

                  <h2>URL Threat Scanner</h2>

                  <p>
                    Scan suspicious websites and links for phishing and
                    other security risks.
                  </p>

                  <button onClick={showUrlScanner}>
                    Scan URL →
                  </button>
                </div>
              </section>

              <section className="recent-card">
                <div className="section-heading">
                  <div>
                    <h2>Recent Security Activity</h2>
                    <p>Your latest scans</p>
                  </div>

                  <button
                    className="secondary-button"
                    onClick={() => {
                      setActivePage("history");
                      fetchHistory();
                    }}
                  >
                    View All
                  </button>
                </div>

                <HistoryTable
                  history={history.slice(0, 5)}
                  loading={historyLoading}
                  riskClass={riskClass}
                  formatDate={formatDate}
                />
              </section>
            </>
          )}

          {activePage === "analyzer" && (
            <section id="threat-analyzer">
              <PageTitle
                badge="THREAT DETECTION"
                title="Threat Analyzer"
                description="Paste a suspicious message and let CyberShield AI analyze it."
                icon="🛡️"
              />

              <section className="analyzer-card">
                <div className="card-header">
                  <div>
                    <h2>Analyze Suspicious Message</h2>

                    <p>
                      SMS, email, chat message or social engineering attempt
                    </p>
                  </div>

                  <span className="shield-small">🔐</span>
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
                    {loading ? "Analyzing..." : "🔍 Analyze Threat"}
                  </button>
                </div>

                {error && <div className="error">{error}</div>}
              </section>

              {result && (
                <ResultCard
                  result={result}
                  riskClass={riskClass(result.risk_level)}
                  title="THREAT ASSESSMENT"
                />
              )}
            </section>
          )}

          {activePage === "url" && (
            <section id="url-scanner">
              <PageTitle
                badge="URL SECURITY"
                title="URL Threat Scanner"
                description="Check websites and links for phishing and security risks."
                icon="🌐"
              />

              <section className="analyzer-card">
                <div className="card-header">
                  <div>
                    <h2>Scan Suspicious URL</h2>

                    <p>
                      Enter a website or phishing link to analyze it
                    </p>
                  </div>

                  <span className="shield-small">🌐</span>
                </div>

                <input
                  className="url-input"
                  type="text"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  placeholder="https://example.com/login"
                />

                <div className="action-row">
                  <span>{url.length} characters</span>

                  <button
                    onClick={scanUrl}
                    disabled={urlLoading}
                  >
                    {urlLoading ? "Scanning..." : "🔎 Scan URL"}
                  </button>
                </div>

                {urlError && (
                  <div className="error">{urlError}</div>
                )}
              </section>

              {urlResult && (
                <ResultCard
                  result={urlResult}
                  riskClass={riskClass(urlResult.risk_level)}
                  title="URL SECURITY ASSESSMENT"
                  isUrl
                  scannedUrl={url}
                />
              )}
            </section>
          )}

          {activePage === "history" && (
            <section>
              <PageTitle
                badge="SECURITY LOG"
                title="Scan History"
                description="Review previous CyberShield AI security scans."
                icon="📜"
              />

              <section className="recent-card history-page">
                <div className="section-heading">
                  <div>
                    <h2>All Security Activity</h2>

                    <p>
                      {history.length} scan(s) recorded
                    </p>
                  </div>

                  <button
                    className="secondary-button"
                    onClick={fetchHistory}
                    disabled={historyLoading}
                  >
                    {historyLoading ? "Refreshing..." : "↻ Refresh"}
                  </button>
                </div>

                <HistoryTable
                  history={history}
                  loading={historyLoading}
                  riskClass={riskClass}
                  formatDate={formatDate}
                />
              </section>
            </section>
          )}

          <footer>
            <strong>CyberShield AI</strong>
            <span>AI-powered threat intelligence</span>
          </footer>
        </main>
      </div>
    </div>
  );
}

function PageTitle({
  badge,
  title,
  description,
  icon,
}) {
  return (
    <section className="page-title">
      <div>
        <div className="badge">{badge}</div>

        <h1>
          {title} <span>{icon}</span>
        </h1>

        <p>{description}</p>
      </div>
    </section>
  );
}

function ResultCard({
  result,
  riskClass,
  title,
  isUrl = false,
  scannedUrl = "",
}) {
  return (
    <section className="result-card">
      <div className="result-top">
        <div>
          <p className="result-label">{title}</p>

          <h2 className={riskClass}>
            {result.risk_level} RISK
          </h2>
        </div>

        <div className={`score ${riskClass}`}>
          <strong>{result.risk_score}</strong>
          <span>/100</span>
        </div>
      </div>

      <div className="result-grid">
        <div className="info-box">
          <span>Threat Type</span>

          <strong>
            {result.threat_type || "Not available"}
          </strong>
        </div>

        <div className="info-box">
          <span>AI Confidence</span>

          <strong>
            {result.confidence ?? 0}%
          </strong>
        </div>
      </div>

      {isUrl && (
        <>
          <div className="section">
            <h3>🔗 Scanned URL</h3>

            <p>
              {result.url || scannedUrl}
            </p>
          </div>

          <div className="section">
            <h3>🌐 Domain</h3>

            <p>
              {result.domain || "Not available"}
            </p>
          </div>
        </>
      )}

      <div className="section">
        <h3>🚨 Security Indicators</h3>

        <div className="keywords">
          {result.indicators?.length > 0 ? (
            result.indicators.map((item, index) => (
              <span key={index}>{item}</span>
            ))
          ) : (
            <span className="safe-indicator">
              ✓ No suspicious indicators
            </span>
          )}
        </div>
      </div>

      <div className="section">
        <h3>🧠 AI Explanation</h3>

        <p>
          {result.explanation ||
            "No explanation available."}
        </p>
      </div>

      <div className="recommendation">
        <h3>🛡️ Security Recommendation</h3>

        <p>
          {result.recommendation ||
            "No recommendation available."}
        </p>
      </div>
    </section>
  );
}

function HistoryTable({
  history,
  loading,
  riskClass,
  formatDate,
}) {
  if (loading) {
    return (
      <div className="empty-state">
        Loading security history...
      </div>
    );
  }

  if (!history.length) {
    return (
      <div className="empty-state">
        <span>📭</span>

        <strong>No scans yet</strong>

        <p>
          Your security activity will appear here.
        </p>
      </div>
    );
  }

  return (
    <div className="table-wrapper">
      <table>
        <thead>
          <tr>
            <th>Type</th>
            <th>Target</th>
            <th>Risk</th>
            <th>Score</th>
            <th>Threat Type</th>
            <th>Date</th>
          </tr>
        </thead>

        <tbody>
          {history.map((item, index) => {
            const scanType = String(
              item.scan_type || ""
            ).toUpperCase();

            const isUrl = scanType === "URL";

            return (
              <tr key={item.id || index}>
                <td>
                  <span className="type-badge">
                    {isUrl
                      ? "🌐 URL"
                      : "🛡️ Message"}
                  </span>
                </td>

                <td className="target-cell">
                  {item.input_data ||
                    "Security scan"}
                </td>

                <td>
                  <span
                    className={`risk-badge ${riskClass(
                      item.risk_level
                    )}`}
                  >
                    {item.risk_level ||
                      "UNKNOWN"}
                  </span>
                </td>

                <td>
                  {item.risk_score ?? "-"}/100
                </td>

                <td>
                  {item.threat_type ||
                    "Unknown"}
                </td>

                <td>
                  {formatDate(item.created_at)}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export default App;