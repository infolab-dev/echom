import { useEffect, useState } from "react";
import { Navigate, Route, Routes, useNavigate } from "react-router-dom";
import { api, sessionKey, type Me, type SetupStatus } from "./api";
import { AuthScreen } from "./auth";
import { Account, Authtokens, Domains, Endpoints, Projects, SettingsPage, Users } from "./pages";
import { Shell } from "./shell";
import { Logo } from "./ui";

export function App() {
  const navigate = useNavigate();
  const [status, setStatus] = useState<SetupStatus | null>(null);
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let gone = false;
    api<SetupStatus>("/api/setup")
      .then(async (next) => {
        if (gone) return;
        setStatus(next);
        if (!sessionStorage.getItem(sessionKey)) return;
        try {
          const profile = await api<Me>("/api/me");
          if (!gone) setMe(profile);
        } catch {
          sessionStorage.removeItem(sessionKey);
        }
      })
      .catch((err: unknown) => {
        if (!gone) setError(err instanceof Error ? err.message : "The panel could not be reached");
      });
    return () => {
      gone = true;
    };
  }, []);

  async function enter(token: string) {
    sessionStorage.setItem(sessionKey, token);
    const profile = await api<Me>("/api/me");
    const next = await api<SetupStatus>("/api/setup");
    setStatus(next);
    setMe(profile);
    navigate("/endpoints", { replace: true });
  }

  if (error) {
    return <main className="auth"><p className="error">{error}</p></main>;
  }
  if (!status) {
    return (
      <main className="auth">
        <LogoWait />
      </main>
    );
  }
  if (!me) {
    return <AuthScreen status={status} onEnter={enter} />;
  }
  return (
    <Shell
      me={me}
      onSignedOut={() => {
        setMe(null);
        api<SetupStatus>("/api/setup").then(setStatus).catch(() => undefined);
      }}
      onProfile={setMe}
    >
      <Routes>
        <Route path="/" element={<Navigate to="/endpoints" replace />} />
        <Route path="/endpoints" element={<Endpoints me={me} />} />
        <Route path="/domains" element={<Domains me={me} />} />
        <Route path="/projects" element={<Projects me={me} />} />
        <Route path="/authtokens" element={<Authtokens />} />
        <Route path="/account" element={<Account me={me} onProfile={setMe} />} />
        <Route path="/users" element={me.role === "admin" ? <Users me={me} /> : <Navigate to="/endpoints" replace />} />
        <Route path="/settings" element={me.role === "admin" ? <SettingsPage /> : <Navigate to="/endpoints" replace />} />
        <Route path="*" element={<Navigate to="/endpoints" replace />} />
      </Routes>
    </Shell>
  );
}

function LogoWait() {
  return (
    <div className="wait">
      <Logo compact />
      <p>Loading…</p>
    </div>
  );
}
