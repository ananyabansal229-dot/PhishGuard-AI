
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
  Bell,
  Search,
  ArrowUpRight,
  ShieldAlert
} from "lucide-react";

const API = import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000";

const navigation = [
  { label: "Dashboard", icon: LayoutDashboard },
  { label: "URL Scanner", icon: Globe },
  { label: "Email Scanner", icon: Mail },
  { label: "Message Scanner", icon: MessageSquare },
  { label: "Scan History", icon: History }
];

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
          <div className="brand-icon">
            <ShieldCheck size={25} />
          </div>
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
              {label === "Dashboard" && (
                <span className="nav-indicator" />
              )}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="protection-card">
            <div className="protection-icon">
              <LockKeyhole size={19} />
            </div>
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
            <button className="icon-button" aria-label="Search">
              <Search size={19} />
            </button>
            <button className="icon-button" aria-label="Notifications">
              <Bell size={19} />
            </button>
            <div className="avatar">PG</div>
          </div>
        </header>

        <section className="content">
          <div className="welcome-row">
            <div>
              <p className="eyebrow">THREAT MONITORING CENTER</p>
              <h2>Security at a glance.</h2>
              <p className="subheading">
                Monitor suspicious digital content with intelligent risk analysis.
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
                Analyze URLs, emails and messages through one unified
                phishing detection platform.
              </p>
              <button
                className="primary-button"
                onClick={() => setActivePage("URL Scanner")}
              >
                Start a security scan
                <ArrowUpRight size={18} />
              </button>
            </div>
            <div className="hero-graphic">
              <div className="graphic-ring ring-one" />
              <div className="graphic-ring ring-two" />
              <div className="graphic-core">
                <ShieldCheck size={62} />
              </div>
              <div className="graphic-tag">
                <ShieldAlert size={15} />
                Threat intelligence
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
                description: "Evaluate email content and sender information.",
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
              <p>Live connection check for the detection backend.</p>
            </div>
          </div>

          <div className="connectivity-card">
            <div className="connectivity-icon">
              <Activity size={22} />
            </div>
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

          <div className="notice">
            <LockKeyhole size={17} />
            <p>
              Detection results are automated assessments, not guarantees.
              Always verify unexpected requests independently.
            </p>
          </div>
        </section>
      </main>
    </div>
  );
}

export default App;
