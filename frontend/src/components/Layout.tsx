import { NavLink, Outlet } from "react-router-dom";
import { DEMO_MODE } from "../api/client";
import { useAuth } from "../auth/AuthContext";
import { Icon } from "./ui";

const NAV = [
  { to: "/overview", label: "Overview", icon: "overview" },
  { to: "/events", label: "Events", icon: "events" },
  { to: "/alerts", label: "Alerts", icon: "alerts" },
  { to: "/databases", label: "Databases", icon: "database" },
  { to: "/audit", label: "Audit log", icon: "audit" },
  { to: "/settings/alerts", label: "Alerting & blocks", icon: "bell" },
  { to: "/settings/data-retention", label: "Data retention", icon: "retention" },
];

export function Layout() {
  const { user, organizations, activeOrganizationId, organizationError, logout, switchOrganization } = useAuth();
  const initials = (user?.username ?? "?").slice(0, 2).toUpperCase();
  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark"><Icon name="shield" size={20} /></div>
          <div><b>IDSF</b><small>Database security</small></div>
        </div>
        <nav className="nav" aria-label="Main">
          <div className="nav-label">Monitor</div>
          {NAV.map((item) => (
            <NavLink key={item.to} to={item.to} className={({ isActive }) => (isActive ? "active" : "")}>
              <Icon name={item.icon} /> {item.label}
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-foot">
          <span className="chip" title="IDSF analyses normalized, masked audit metadata and recommends actions. It does not execute queries or enforce blocks.">
            <Icon name="check" size={14} /> Advisory mode
          </span>
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          {organizations.length > 1 ? (
            <select className="toolbar-select" aria-label="Organization" value={activeOrganizationId ?? ""} onChange={(event) => switchOrganization(event.target.value)}>
              {organizations.map((org) => <option key={org.organizationId} value={org.organizationId}>{org.name}</option>)}
            </select>
          ) : (
            <strong>{organizations[0]?.name ?? "No organization"}</strong>
          )}
          {DEMO_MODE ? <span className="chip demo">Demo data</span> : null}
          {organizationError ? <span className="error">{organizationError}</span> : null}
          <span className="spacer" />
          <div className="user-chip">
            <div className="avatar">{initials}</div>
            <div><b>{user?.username}</b><small>{user?.role}</small></div>
          </div>
          <button className="ghost small" onClick={() => void logout()}><Icon name="logout" size={14} /> Sign out</button>
        </header>
        <main className="content"><Outlet /></main>
      </div>
    </div>
  );
}
