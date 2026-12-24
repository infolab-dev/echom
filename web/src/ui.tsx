import { useState, type ReactNode } from "react";

export function Logo({ compact = false }: { compact?: boolean }) {
  return (
    <span className={compact ? "logo compact" : "logo"}>
      <svg viewBox="0 0 24 24" aria-hidden="true">
        <rect x="2.5" y="4" width="6.5" height="16" rx="1.6" />
        <rect x="15" y="7" width="6.5" height="10" rx="1.6" />
        <path d="M9 12h6" />
      </svg>
      echom
    </span>
  );
}

export function Copy({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="ghost"
      onClick={() => {
        navigator.clipboard?.writeText(text).then(() => {
          setDone(true);
          window.setTimeout(() => setDone(false), 1200);
        });
      }}
    >
      {done ? "Copied" : "Copy"}
    </button>
  );
}

export function Cli({ command }: { command: string }) {
  return (
    <div className="cli">
      <code>
        <span>$</span> {command}
      </code>
      <Copy text={command} />
    </div>
  );
}

export function Status({ live }: { live: boolean }) {
  return (
    <span className={live ? "status online" : "status draining"}>
      <i />
      {live ? "online" : "draining"}
    </span>
  );
}

export function Page({
  title,
  lede,
  children,
}: {
  title: string;
  lede: string;
  children: ReactNode;
}) {
  return (
    <section className="page">
      <header className="page-head">
        <h1>{title}</h1>
        <p>{lede}</p>
      </header>
      {children}
    </section>
  );
}

export function ErrorText({ children }: { children: string }) {
  if (!children) return null;
  return <p className="error">{children}</p>;
}

export function confirmAction(message: string): boolean {
  return window.confirm(message);
}
