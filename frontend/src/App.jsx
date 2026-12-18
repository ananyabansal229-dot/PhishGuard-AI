
import { useEffect, useState } from "react";
import axios from "axios";
import {
  ShieldCheck,
  LayoutDashboard,
  Globe,
  Mail,
  MessageSquare,
  History,
  Activity,
  LockKeyhole,
  Menu,
  ArrowUpRight,
  AlertTriangle,
  CheckCircle2,
  LoaderCircle,
  ScanSearch
} from "lucide-react";

const API =
  import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000";

const navigation = [
  { label: "Dashboard", icon: LayoutDashboard },
  { label: "URL Scanner", icon: Globe },
  { label: "Email Scanner", icon: Mail },
  { label: "Message Scanner", icon: MessageSquare },
  { label: "Scan History", icon: History }
];

const scannerConfig = {
  "URL Scanner": {
    endpoint: "/api/scan/url",
    type: "url",
    title: "URL Security Scanner",
    description: "Analyze a web address for suspicious characteristics.",
    button: "Analyze URL"
  },
  "Email Scanner": {
    endpoint: "/api/scan/email",
    type: "email",
    title: "Email Security Scanner",
    description: "Check email sender details, subject and message content.",
    button: "Analyze Email"
  },
  "Message Scanner": {
    endpoint: "/api/scan/message",
    type: "message",
    title: "Message Security Scanner",
    description: "Analyze an SMS or text message for phishing indicators.",
    button: "Analyze Message"
  }
};

function RiskResult({ result }) {
  if (!result) return null;

  const riskClass = (result.risk_level || "Low").toLowerCase();

  return (
    <section className="result-card">
      <div className="result-heading">
        <div>
          <p className="eyebrow">SCAN COMPLETED</p>
          <h2>Security assessment</h2>
        </div>
        <span className={`risk-badge ${riskClass}`}>
          {result.risk_level} Risk
        </span>
      </div>

      <div className="result-score-row">
        <div className={`score-circle ${riskClass}`}>
          <strong>{Number(result.risk_score).toFixed(1)}</strong>
          <span>/ 100</span>
        </div>

        <div className="result-verdict">
          <h3>{result.is_flagged ? "Potential threat detected" : "No phishing classification detected"}</h3>
          <p>{result.verdict}</p>
          <span className="result-type">
            Scan type: {result.scan_type}
          </span>
        </div>
      </div>

      <div className="result-section">
        <h3>Detection indicators</h3>
        {result.reasons?.length ? (
          <ul className="reason-list">
            {result.reasons.map((reason, index) => (
              <li key={index}>
                <AlertTriangle size={16} />
                {reason}
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted-text">No specific indicators were returned.</p>
        )}
      </div>

      <div className="recommendation-box">
        <LockKeyhole size={19} />
        <div>
          <h3>Recommended action</h3>
          <p>{result.recommendation}</p>
        </div>
      </div>

      <p className="assessment-version">
        Assessment engine version: {result.assessment_version || "Not provided"}
      </p>
    </section>
  );
}

function Scanner({ page }) {
  const config = scannerConfig[page];

  const [url, setUrl] = useState("");
  const [sender, setSender] = useState("");
  const [subject, setSubject] = useState("");
  const [body, setBody] = useState("");
  const [message, setMessage] = useState("");

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  function resetResult() {
    setResult(null);
    setError("");
  }

  async function handleScan(event) {
    event.preventDefault();
    setError("");
    setResult(null);

    let payload;

    if (config.type === "url") {
      const cleanUrl = url.trim();

      if (!/^https?:\/\/\S+$/i.test(cleanUrl)) {
        setError("Enter a valid web address beginning with http:// or https://.");
        return;
      }

      payload = { url: cleanUrl };
    }

    if (config.type === "email") {
      if (!sender.trim() || !subject.trim() || !body.trim()) {
        setError("Please complete all three email fields.");
        return;
      }

      payload = {
        sender: sender.trim(),
        subject: subject.trim(),
        body: body.trim()
      };
    }

    if (config.type === "message") {
      if (!message.trim()) {
        setError("Please enter a message to analyze.");
        return;
      }

      payload = { message: message.trim() };
    }

    setLoading(true);

    try {
      const response = await axios.post(
        `${API}${config.endpoint}`,
        payload,
        { timeout: 30000 }
      );

      setResult(response.data);
    } catch (err) {
      const detail = err.response?.data?.detail;

      setError(
        typeof detail === "string"
          ? detail
          : Array.isArray(detail)
            ? detail.map(item => item.msg).join(", ")
            : err.code === "ECONNABORTED"
              ? "The request timed out. Please try again."
              : "Unable to connect to the detection API. Check that the backend is running and CORS is configured."
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="scanner-page">
      <div className="scanner-intro">
        <div className="scanner-icon">
          {config.type === "url" ? <Globe size={25} /> :
           config.type === "email" ? <Mail size={25} /> :
           <MessageSquare size={25} />}
        </div>
        <div>
          <p className="eyebrow">THREAT DETECTION MODULE</p>
          <h2>{config.title}</h2>
          <p className="subheading">{config.description}</p>
        </div>
      </div>

      <form className="scanner-form" onSubmit={handleScan}>
        <div className="form-heading">
          <ScanSearch size={20} />
          <h3>Enter content for analysis</h3>
        </div>

        {config.type === "url" && (
          <div className="form-group">
            <label htmlFor="url">Website URL</label>
            <input
              id="url"
              type="url"
              value={url}
              onChange={e => {
                setUrl(e.target.value);
                resetResult();
              }}
              placeholder="https://example.com"
              required
            />
            <p className="field-hint">
              Use a harmless example or a URL you want to inspect. Do not open suspicious links.
            </p>
          </div>
        )}

        {config.type === "email" && (
          <>
            <div className="form-group">
              <label htmlFor="sender">Sender email address</label>
              <input
                id="sender"
                type="text"
                value={sender}
                onChange={e => {
                  setSender(e.target.value);
                  resetResult();
                }}
                placeholder="sender@example.com"
                required
              />
            </div>

            <div className="form-group">
              <label htmlFor="subject">Email subject</label>
              <input
                id="subject"
                type="text"
                value={subject}
                onChange={e => {
                  setSubject(e.target.value);
                  resetResult();
                }}
                placeholder="Enter the email subject"
                required
              />
            </div>

            <div className="form-group">
              <label htmlFor="body">Email content</label>
              <textarea
                id="body"
                rows="7"
                value={body}
                onChange={e => {
                  setBody(e.target.value);
                  resetResult();
                }}
                placeholder="Paste sample email text here..."
                required
              />
            </div>
            <p className="field-hint">
              Use synthetic or safely obtained sample text. Avoid including personal or confidential information.
            </p>
          </>
        )}

        {config.type === "message" && (
          <div className="form-group">
            <label htmlFor="message">Message content</label>
            <textarea
              id="message"
              rows="7"
              value={message}
              onChange={e => {
                setMessage(e.target.value);
                resetResult();
              }}
              placeholder="Enter a sample text message for analysis..."
              required
            />
            <p className="field-hint">
              Do not reply to or follow instructions in suspicious messages.
            </p>
          </div>
        )}

        {error && (
          <div className="error-message" role="alert">
            <AlertTriangle size={17} />
            <span>{error}</span>
          </div>
        )}

        <button
          type="submit"
          className="primary-button scan-button"
          disabled={loading}
        >
          {loading ? (
            <>
              <LoaderCircle className="spin" size={18} />
              Analyzing...
            </>
          ) : (
            <>
              <ScanSearch size={18} />
              {config.button}
            </>
          )}
        </button>
      </form>

      {result && <RiskResult result={result} />}

      <div className="scanner-disclaimer">
        <LockKeyhole size={17} />
        <p>
          Automated detection can make mistakes. A low-risk result does not
          prove that content is safe. Verify unexpected requests independently.
        </p>
      </div>
    </div>
  );
}

function Dashboard({ setActivePage, backendStatus }) {
  return (
    <>
      <div className="welcome-row">
        <div>
          <p className="eyebrow">THREAT MONITORING CENTER</p>
          <h2>Security at a glance.</h2>
          <p className="subheading">
            Analyze URLs, emails and messages through one phishing detection platform.
          </p>
        </div>
        <div className="date-label">
          <Activity size={16} />
          Detection system overview
        </div>
      </div>

      <div className="hero-card">
        <div className="hero-content">
          <div className="hero-label">
            <span className="live-dot" />
            INTELLIGENT THREAT ANALYSIS
          </div>
          <h2>Don't trust the link.<br />
            <span>Verify it first.</span>
          </h2>
          <p>
            Analyze URLs, emails and messages through one unified phishing detection platform.
          </p>
          <button
            className="primary-button"
            onClick={() => setActivePage("URL Scanner")}
          >
            Start a security scan <ArrowUpRight size={18} />
          </button>
        </div>
        <div className="hero-graphic">
          <div className="graphic-ring ring-one" />
          <div className="graphic-ring ring-two" />
          <div className="graphic-core">
            <ShieldCheck size={62} />
          </div>
          <div className="graphic-tag">
            <ShieldCheck size={15} /> Threat intelligence
          </div>
        </div>
      </div>

      <div className="section-heading">
        <div>
          <h3>Detection modules</h3>
          <p>Choose the content you want to analyze.</p>
        </div>
      </div>

      <div className="module-grid">
        {[
          {
            title: "URL Analysis",
            description: "Inspect URLs for suspicious characteristics.",
            icon: Globe,
            color: "blue",
            page: "URL Scanner"
          },
          {
            title: "Email Analysis",
            description: "Evaluate email sender and content.",
            icon: Mail,
            color: "purple",
            page: "Email Scanner"
          },
          {
            title: "Message Analysis",
            description: "Check text messages for phishing indicators.",
            icon: MessageSquare,
            color: "green",
            page: "Message Scanner"
          }
        ].map(({ title, description, icon: Icon, color, page }) => (
          <button
            className="module-card"
            key={title}
            onClick={() => setActivePage(page)}
          >
            <div className={`module-icon ${color}`}>
              <Icon size={23} />
            </div>
            <h3>{title}</h3>
            <p>{description}</p>
            <span className="module-link">
              Open scanner <ArrowUpRight size={16} />
            </span>
          </button>
        ))}
      </div>

      <div className="section-heading status-heading">
        <div>
          <h3>System connectivity</h3>
          <p>Connection status of the detection backend.</p>
        </div>
      </div>

      <div className="connectivity-card">
        <div className="connectivity-icon"><Activity size={22} /></div>
        <div className="connectivity-info">
          <h3>PhishGuard API</h3>
          <p>{API}</p>
        </div>
        <div className={`connection-result ${
          backendStatus === "Connected" ? "connected" :
          backendStatus === "Disconnected" ? "disconnected" : ""
        }`}>
          <span className="status-dot" />
          {backendStatus}
        </div>
      </div>
    </>
  );
}

function App() {
  const [backendStatus, setBackendStatus] = useState("Checking...");
  const [menuOpen, setMenuOpen] = useState(false);
  const [activePage, setActivePage] = useState("Dashboard");

  useEffect(() => {
    let active = true;

    axios.get(`${API}/api/health`)
      .then(() => {
        if (active) setBackendStatus("Connected");
      })
      .catch(() => {
        if (active) setBackendStatus("Disconnected");
      });

    return () => {
      active = false;
    };
  }, []);

  return (
    <div className="app-shell">
      <aside className={`sidebar ${menuOpen ? "sidebar-open" : ""}`}>
        <div className="brand">
          <div className="brand-icon"><ShieldCheck size={25} /></div>
          <div>
            <h2>PhishGuard<span>AI</span></h2>
            <p>SECURITY INTELLIGENCE</p>
          </div>
        </div>

        <div className="nav-heading">WORKSPACE</div>

        <nav>
          {navigation.map(({ label, icon: Icon }) => (
            <button
              key={label}
              className={`nav-item ${activePage === label ? "active" : ""}`}
              onClick={() => {
                setActivePage(label);
                setMenuOpen(false);
              }}
            >
              <Icon size={19} />
              <span>{label}</span>
              {activePage === label && <span className="nav-indicator" />}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="protection-card">
            <div className="protection-icon"><LockKeyhole size={19} /></div>
            <h3>Stay protected</h3>
            <p>Analyze suspicious content before interacting with it.</p>
          </div>
          <p className="sidebar-footer">PHISHGUARD AI · VERSION 1.0</p>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button
              className="mobile-menu"
              onClick={() => setMenuOpen(!menuOpen)}
              aria-label="Toggle navigation"
            >
              <Menu size={22} />
            </button>
            <div>
              <p className="breadcrumb">WORKSPACE / OVERVIEW</p>
              <h1>{activePage}</h1>
            </div>
          </div>

          <div className="topbar-actions">
            <div className={`status-pill ${
              backendStatus === "Connected" ? "online" :
              backendStatus === "Disconnected" ? "offline" : ""
            }`}>
              <span className="status-dot" />
              API {backendStatus}
            </div>
            <div className="avatar">PG</div>
          </div>
        </header>

        <section className="content">
          {activePage === "Dashboard" && (
            <Dashboard
              setActivePage={setActivePage}
              backendStatus={backendStatus}
            />
          )}

          {scannerConfig[activePage] && (
            <Scanner key={activePage} page={activePage} />
          )}

          {activePage === "Scan History" && (
            <div className="scanner-page">
              <h2>Scan History</h2>
              <p className="subheading">
                Scan history will be connected in the next development step.
              </p>
            </div>
          )}

          <div className="notice">
            <CheckCircle2 size={17} />
            <p>
              PhishGuard AI provides automated assessments. Always verify
              unexpected requests independently.
            </p>
          </div>
        </section>
      </main>
    </div>
  );
}

export default App;
