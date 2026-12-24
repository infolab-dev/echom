import { useState, type ReactNode } from "react";
import { NavLink } from "react-router-dom";
import { api, sessionKey, type Me } from "./api";
import { Logo } from "./ui";

const traffic = [
  ["Endpoints", "/endpoints", Activity],
  ["Domains", "/domains", Globe],
  ["Projects", "/projects", Folder],
] as const;

const account = [
  ["Authtokens", "/authtokens", Key],
  ["Account", "/account", Person],
] as const;
const instance = [
  ["Users", "/users", People],
  ["Settings", "/settings", Sliders],
] as const;

export function Shell({
  me,
  onSignedOut,
  children,
}: {
  me: Me;
  onSignedOut: () => void;
  onProfile: (me: Me) => void;
  children: ReactNode;
}) {
  const admin = me.role === "admin";
  const projectAdmin = me.projects.some((project) => project.role === "admin");
  const [notice] = useState(() => {
    const value = sessionStorage.getItem("echom-notice") || "";
    sessionStorage.removeItem("echom-notice");
    return value;
  });
  const role = admin ? "Administrator" : projectAdmin ? "Project admin" : "Member";
  return (
    <div className="shell">
      <aside className="side">
        <div className="side-top">
          <Logo />
          <div className="domain">{me.base_domain}</div>
        </div>
        <nav>
          <div className="nav-label">Traffic</div>
          {traffic.map(([label, to, Icon]) => (
            <Item key={to} to={to} label={label} icon={<Icon />} />
          ))}
          <div className="nav-label">Account</div>
          {account.map(([label, to, Icon]) => (
            <Item key={to} to={to} label={label} icon={<Icon />} />
          ))}
          {admin ? (
            <>
              <div className="nav-label">Instance</div>
              {instance.map(([label, to, Icon]) => (
                <Item key={to} to={to} label={label} icon={<Icon />} />
              ))}
            </>
          ) : null}
        </nav>
        <div className="side-foot">
          <div className="who">{me.name}</div>
          <div className="role">{role}</div>
          <button
            className="secondary"
            type="button"
            onClick={() => {
              api("/api/logout", { method: "POST" }).catch(() => undefined);
              sessionStorage.removeItem(sessionKey);
              onSignedOut();
            }}
          >
            Sign out
          </button>
        </div>
      </aside>
      <main className="main">
        {notice ? <p className="notice">{notice}</p> : null}
        {me.email && !me.email_verified ? (
          <p className="warn">Confirm {me.email} before using it to sign in. Username and password already work.</p>
        ) : null}
        {children}
      </main>
    </div>
  );
}

function Item({ to, label, icon }: { to: string; label: string; icon: ReactNode }) {
  return (
    <NavLink to={to} className={({ isActive }) => (isActive ? "nav active" : "nav")}>
      {icon}
      {label}
    </NavLink>
  );
}

function Activity() {
  return (
    <svg viewBox="0 0 24 24">
      <path d="M4 13h4l2-5 4 10 2-5h4" />
    </svg>
  );
}
function Globe() {
  return (
    <svg viewBox="0 0 24 24">
      <circle cx="12" cy="12" r="8" />
      <path d="M4 12h16M12 4c2.5 2.4 2.5 13.6 0 16M12 4c-2.5 2.4-2.5 13.6 0 16" />
    </svg>
  );
}
function Folder() {
  return (
    <svg viewBox="0 0 24 24">
      <path d="M3 7.5A1.5 1.5 0 0 1 4.5 6H9l2 2h8.5A1.5 1.5 0 0 1 21 9.5v7A1.5 1.5 0 0 1 19.5 18h-15A1.5 1.5 0 0 1 3 16.5z" />
    </svg>
  );
}
function Key() {
  return (
    <svg viewBox="0 0 24 24">
      <circle cx="8" cy="14" r="3.2" />
      <path d="M11 14h9l-2 2M18 14l2-2" />
    </svg>
  );
}
function Person() {
  return (
    <svg viewBox="0 0 24 24">
      <circle cx="12" cy="8" r="3.2" />
      <path d="M5 19c.8-3 3.2-4.5 7-4.5s6.2 1.5 7 4.5" />
    </svg>
  );
}
function People() {
  return (
    <svg viewBox="0 0 24 24">
      <circle cx="9" cy="9" r="3" />
      <path d="M4 18c.6-2.4 2.5-3.5 5-3.5s4.4 1.1 5 3.5" />
      <circle cx="17" cy="9.5" r="2.2" />
      <path d="M16 14.6c1.8.3 3.2 1.3 3.8 3.4" />
    </svg>
  );
}
function Sliders() {
  return (
    <svg viewBox="0 0 24 24">
      <path d="M4 8h16M4 16h16" />
      <circle cx="9" cy="8" r="2" />
      <circle cx="15" cy="16" r="2" />
    </svg>
  );
}
