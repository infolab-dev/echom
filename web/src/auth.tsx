import { useState, type FormEvent, type ReactNode } from "react";
import { api, type AuthResult, type SetupStatus } from "./api";
import { ErrorText, Logo } from "./ui";

export function AuthScreen({
  status,
  onEnter,
}: {
  status: SetupStatus;
  onEnter: (token: string) => Promise<void>;
}) {
  if (status.setup_required) {
    return (
      <Gate title="Create the administrator" lede="This instance has no administrator yet. The first account manages users, projects, and signup.">
        <AccountForm
          path="/api/setup"
          submit="Create administrator"
          onEnter={onEnter}
        />
      </Gate>
    );
  }
  return <Login status={status} onEnter={onEnter} />;
}

function Login({
  status,
  onEnter,
}: {
  status: SetupStatus;
  onEnter: (token: string) => Promise<void>;
}) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [error, setError] = useState("");

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    const values = Object.fromEntries(new FormData(event.currentTarget).entries());
    try {
      if (mode === "login") {
        const body = await api<AuthResult>("/api/login", {
          method: "POST",
          body: JSON.stringify({ login: values.login, password: values.password }),
        });
        await onEnter(body.token);
        return;
      }
      const body = await api<AuthResult>("/api/register", {
        method: "POST",
        body: JSON.stringify(values),
      });
      if (body.notice) sessionStorage.setItem("echom-notice", body.notice);
      await onEnter(body.token);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    }
  }

  return (
    <Gate
      title={mode === "login" ? "Log in to echom" : "Create an account"}
      lede={status.base_domain}
    >
      <form className="stack" onSubmit={submit}>
        {mode === "register" ? (
          <>
            <Field name="name" label="Username" autoComplete="username" />
            <Field name="email" label="Email (optional)" type="email" autoComplete="email" optional />
          </>
        ) : (
          <Field name="login" label="Username or email" autoComplete="username" />
        )}
        <Field
          name="password"
          label="Password"
          type="password"
          autoComplete={mode === "login" ? "current-password" : "new-password"}
          minLength={8}
        />
        <ErrorText>{error}</ErrorText>
        <button className="primary full" type="submit">
          {mode === "login" ? "Sign in" : "Create account"}
        </button>
      </form>
      {status.signup_enabled ? (
        <p className="switch">
          {mode === "login" ? "New here?" : "Already have an account?"}{" "}
          <button type="button" onClick={() => setMode(mode === "login" ? "register" : "login")}>
            {mode === "login" ? "Create an account" : "Sign in"}
          </button>
        </p>
      ) : null}
    </Gate>
  );
}

function AccountForm({
  path,
  submit,
  onEnter,
}: {
  path: string;
  submit: string;
  onEnter: (token: string) => Promise<void>;
}) {
  const [error, setError] = useState("");
  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    const values = Object.fromEntries(new FormData(event.currentTarget).entries());
    try {
      const body = await api<AuthResult>(path, { method: "POST", body: JSON.stringify(values) });
      await onEnter(body.token);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    }
  }
  return (
    <form className="stack" onSubmit={onSubmit}>
      <Field name="name" label="Username" autoComplete="username" />
      <Field name="email" label="Email (optional)" type="email" autoComplete="email" optional />
      <Field name="password" label="Password" type="password" autoComplete="new-password" minLength={8} />
      <ErrorText>{error}</ErrorText>
      <button className="primary full" type="submit">{submit}</button>
    </form>
  );
}

function Field({
  name,
  label,
  type = "text",
  autoComplete,
  optional = false,
  minLength,
}: {
  name: string;
  label: string;
  type?: string;
  autoComplete: string;
  optional?: boolean;
  minLength?: number;
}) {
  return (
    <label className="field">
      {label}
      <input name={name} type={type} autoComplete={autoComplete} required={!optional} minLength={minLength} />
    </label>
  );
}

function Gate({ title, lede, children }: { title: string; lede: string; children: ReactNode }) {
  return (
    <main className="auth">
      <section className="card">
        <Logo compact />
        <h1>{title}</h1>
        <p className="lede">{lede}</p>
        {children}
      </section>
    </main>
  );
}
