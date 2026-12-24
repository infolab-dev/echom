import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import {
  api,
  endpointUrl,
  formatStamp,
  quoteDomain,
  startCommand,
  type Domain,
  type DomainGuide,
  type Grant,
  type Me,
  type Project,
  type Session,
  type Settings,
  type Token,
  type User,
} from "./api";
import { Cli, confirmAction, Copy, ErrorText, Page, Status } from "./ui";

function useLoad<T>(path: string, intervalMs = 0) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let gone = false;
    const load = () => {
      api<T>(path)
        .then((value) => {
          if (!gone) {
            setData(value);
            setError("");
          }
        })
        .catch((err: unknown) => {
          if (!gone) setError(err instanceof Error ? err.message : "Request failed");
        });
    };
    load();
    if (intervalMs <= 0) {
      return () => {
        gone = true;
      };
    }
    const timer = window.setInterval(load, intervalMs);
    return () => {
      gone = true;
      window.clearInterval(timer);
    };
  }, [path, tick, intervalMs]);
  return { data, error, setError, reload: () => setTick((value) => value + 1) };
}

export function Endpoints({ me }: { me: Me }) {
  const live = useLoad<{ sessions: Session[] }>("/api/sessions", 3000);
  const grants = useLoad<{ grants: Grant[] }>("/api/grants", 3000);
  const sessions = live.data?.sessions ?? [];
  const names = grants.data?.grants ?? [];
  const command = startCommand(me, names);
  return (
    <Page title="Endpoints" lede="Tunnels connected to this instance, and the hostnames you can start.">
      <ErrorText>{live.error || grants.error}</ErrorText>
      {live.data && sessions.length === 0 ? (
        <div className="empty">
          <h2>No endpoints yet</h2>
          <p>
            Create an authtoken, save it in the agent config, then start a tunnel.
            The public URL shows up here while the agent is connected.
          </p>
          {command ? <Cli command={command} /> : (
            <p>Ask a project administrator to assign you a hostname before starting an agent.</p>
          )}
          <p className="hint"><Link to="/authtokens">Open Authtokens</Link></p>
        </div>
      ) : null}
      {sessions.length > 0 ? (
        <div className="panel table-wrap">
          <table>
            <thead>
              <tr>
                <th>Status</th>
                <th>Endpoint</th>
                <th>Agent</th>
                <th>Upstream</th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((item) => {
                const url = endpointUrl(item.hostname, me.base_domain, me.public_port);
                return (
                  <tr key={`${item.hostname}-${item.user}-${item.local}`}>
                    <td><Status live={item.live} /></td>
                    <td>
                      <div className="url">
                        <a className="mono" href={url}>{url}</a>
                        <Copy text={url} />
                      </div>
                    </td>
                    <td>{item.user}</td>
                    <td className="mono">{item.local}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : null}
      {names.length > 0 ? (
        <div className="panel table-wrap">
          <h2>Your hostnames</h2>
          <table>
            <thead>
              <tr>
                <th>Hostname</th>
                <th>Start</th>
              </tr>
            </thead>
            <tbody>
              {names.map((grant) => (
                <tr key={grant.pattern}>
                  <td className="mono">{grant.pattern}</td>
                  <td><Cli command={`echom http 3000 --domain ${quoteDomain(grant.pattern)}`} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </Page>
  );
}

export function Domains({ me }: { me: Me }) {
  const loaded = useLoad<{ domains: Domain[] }>("/api/domains");
  const projects = useLoad<{ projects: Project[] }>("/api/projects");
  const [error, setError] = useState("");
  const managed = me.role === "admin" || (projects.data?.projects ?? []).some((project) => project.role === "admin");
  const choices = (projects.data?.projects ?? []).filter((project) => me.role === "admin" || project.role === "admin");

  async function connect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    const form = event.currentTarget;
    const values = Object.fromEntries(new FormData(form).entries());
    try {
      await api("/api/domains", {
        method: "POST",
        body: JSON.stringify({ project_id: values.project, pattern: values.pattern }),
      });
      form.reset();
      loaded.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    }
  }

  return (
    <Page
      title="Domains"
      lede={managed
        ? "Connect a name to a project, point DNS at this server, then give the name to a member."
        : "Names connected to your projects, and the command that starts each one."}
    >
      <ErrorText>{loaded.error || error}</ErrorText>
      {managed && projects.data && choices.length === 0 ? (
        <div className="empty">
          <h2>Create a project first</h2>
          <p>A domain belongs to a project. <Link to="/projects">Open Projects</Link> and add one, then come back here.</p>
        </div>
      ) : null}
      {managed && choices.length > 0 ? (
        <form className="panel stack" onSubmit={connect}>
          <label className="field">
            Project
            <select name="project" required defaultValue="">
              <option value="" disabled>Choose a project</option>
              {choices.map((project) => (
                <option key={project.id} value={project.id}>{project.name}</option>
              ))}
            </select>
          </label>
          <label className="field">
            Hostname
            <input name="pattern" placeholder="app.example.com or *.example.com" required />
          </label>
          <button className="primary" type="submit">Connect domain</button>
        </form>
      ) : null}
      {(loaded.data?.domains ?? []).map((domain) => (
        <DomainCard key={domain.pattern} domain={domain} onChange={loaded.reload} />
      ))}
      {loaded.data && loaded.data.domains.length === 0 && !(managed && choices.length === 0) ? (
        <div className="empty">
          <h2>No domains connected</h2>
          <p>A domain is a hostname, or a one-label wildcard, that this instance is allowed to serve.</p>
        </div>
      ) : null}
    </Page>
  );
}

function DomainGuideView({
  guide,
  busy,
  onRefresh,
}: {
  guide: DomainGuide;
  busy: boolean;
  onRefresh?: () => void;
}) {
  return (
    <div className="guide">
      {guide.records.length > 0 ? (
        <>
          <h3>DNS</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Type</th><th>Name</th><th>Value</th></tr>
              </thead>
              <tbody>
                {guide.records.map((record) => (
                  <tr key={`${record.type}-${record.name}-${record.value}`}>
                    <td>{record.type}</td>
                    <td className="mono">{record.name}</td>
                    <td>
                      <div className="url">
                        <span className="mono">{record.value}</span>
                        <Copy text={record.value} />
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      ) : null}
      {onRefresh ? (
        <div className="guide-actions">
          <button className="primary" type="button" disabled={busy} onClick={onRefresh}>
            {busy ? "Checking DNS…" : "Refresh"}
          </button>
          <span className="pill">{guide.ready ? "Certificate ready" : "Certificate not issued"}</span>
        </div>
      ) : null}
      <p>{guide.note}</p>
      {guide.certificate.length > 0 ? (
        <>
          <h3>Certificate</h3>
          {guide.certificate.map((file) => (
            <div className="cli" key={file}>
              <code>{file}</code>
              <Copy text={file} />
            </div>
          ))}
        </>
      ) : null}
      <h3>Agent</h3>
      <p className="hint">~/.config/echom/config.toml</p>
      <div className="cli">
        <pre>{guide.config}</pre>
        <Copy text={guide.config} />
      </div>
      <Cli command={guide.command} />
    </div>
  );
}

function DomainCard({ domain, onChange }: { domain: Domain; onChange: () => void }) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    setError("");
  }, [domain.pattern, domain.grants.length, domain.guide.ready]);
  async function refresh() {
    setError("");
    setBusy(true);
    try {
      await api("/api/domains/refresh", {
        method: "POST",
        body: JSON.stringify({ domain: domain.pattern }),
      });
      onChange();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    } finally {
      setBusy(false);
    }
  }
  async function run(path: string, body: unknown) {
    setError("");
    try {
      await api(path, { method: "POST", body: JSON.stringify(body) });
      onChange();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    }
  }
  return (
    <article className="panel domain-card">
      <div className="domain-top">
        <div>
          <h2>{domain.pattern}</h2>
          <span className="pill">{domain.project}</span>
        </div>
        {domain.can_manage ? (
          <button
            className="danger"
            type="button"
            onClick={() => {
              if (!confirmAction(`Disconnect ${domain.pattern}? Assigned names on this domain will stop working.`)) return;
              run("/api/domains/remove", { domain: domain.pattern });
            }}
          >
            Disconnect
          </button>
        ) : null}
      </div>
      <DomainGuideView
        guide={domain.guide}
        busy={busy}
        onRefresh={domain.can_manage && domain.guide.issue ? refresh : undefined}
      />
      {domain.grants.length > 0 ? (
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Assigned</th><th>User</th><th /></tr>
            </thead>
            <tbody>
              {domain.grants.map((grant) => (
                <tr key={`${grant.pattern}-${grant.user}`}>
                  <td className="mono">{grant.pattern}</td>
                  <td>{grant.user}</td>
                  <td>
                    {domain.can_manage ? (
                      <button
                        className="ghost"
                        type="button"
                        onClick={() => {
                          if (!confirmAction(`Unassign ${grant.pattern} from ${grant.user}?`)) return;
                          run("/api/grants/remove", { domain: grant.pattern });
                        }}
                      >
                        Unassign
                      </button>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      {domain.can_manage ? (
        domain.members.length === 0 ? (
          <p className="hint">Add a member to the project before assigning this name.</p>
        ) : (
          <form
            className="stack assign"
            onSubmit={(event) => {
              event.preventDefault();
              const form = event.currentTarget;
              const values = Object.fromEntries(new FormData(form).entries());
              run("/api/domains/assign", { domain: domain.pattern, user: values.user, pattern: values.pattern });
            }}
          >
            <label className="field">
              Member
              <select name="user" required defaultValue={domain.members[0] || ""}>
                {domain.members.map((member) => <option key={member}>{member}</option>)}
              </select>
            </label>
            <label className="field">
              Name to assign
              <input name="pattern" defaultValue={domain.pattern} />
            </label>
            <button className="secondary" type="submit">Assign</button>
          </form>
        )
      ) : null}
      <ErrorText>{error}</ErrorText>
    </article>
  );
}

export function Projects({ me }: { me: Me }) {
  const loaded = useLoad<{ projects: Project[] }>("/api/projects");
  const [error, setError] = useState("");
  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    const form = event.currentTarget;
    const values = Object.fromEntries(new FormData(form).entries());
    try {
      await api("/api/projects", { method: "POST", body: JSON.stringify(values) });
      form.reset();
      loaded.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    }
  }
  return (
    <Page title="Projects" lede="A project groups people and the domains they can use.">
      <ErrorText>{loaded.error || error}</ErrorText>
      {me.role === "admin" ? (
        <form className="panel row" onSubmit={create}>
          <label className="field grow">
            Project name
            <input name="name" placeholder="Project name" required />
          </label>
          <button className="primary" type="submit">Create project</button>
        </form>
      ) : null}
      {loaded.data && loaded.data.projects.length === 0 ? (
        <div className="empty">
          <h2>No projects yet</h2>
          <p>Create a project, add people, then connect the domains they can use.</p>
        </div>
      ) : null}
      {(loaded.data?.projects ?? []).map((project) => (
        <ProjectCard key={project.id} project={project} admin={me.role === "admin"} onChange={loaded.reload} />
      ))}
    </Page>
  );
}

function ProjectCard({ project, admin, onChange }: { project: Project; admin: boolean; onChange: () => void }) {
  const [error, setError] = useState("");
  const can = admin || project.role === "admin";
  async function call(path: string, body?: unknown) {
    setError("");
    try {
      await api(path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) });
      onChange();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    }
  }
  return (
    <article className="panel">
      <div className="domain-top">
        <h2>{project.name} <span className="pill">{project.role === "admin" ? "project admin" : "member"}</span></h2>
        {admin ? (
          <button
            className="danger"
            type="button"
            onClick={() => {
              if (!confirmAction(`Delete project ${project.name}? Its domains and the names assigned from them will be removed.`)) return;
              call(`/api/projects/${project.id}/remove`);
            }}
          >
            Delete project
          </button>
        ) : null}
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr><th>Member</th><th>Role</th><th /></tr>
          </thead>
          <tbody>
            {project.members.map((member) => (
              <tr key={member.name}>
                <td>{member.name}</td>
                <td>{member.role === "admin" ? "project admin" : "member"}</td>
                <td>
                  <div className="row">
                    {admin ? (
                      <button
                        className="ghost"
                        type="button"
                        onClick={() => call(`/api/projects/${project.id}/members/role`, {
                          user: member.name,
                          role: member.role === "admin" ? "member" : "admin",
                        })}
                      >
                        {member.role === "admin" ? "Make member" : "Make project admin"}
                      </button>
                    ) : null}
                    {can ? (
                      <button
                        className="ghost"
                        type="button"
                        onClick={() => {
                          if (!confirmAction(`Remove ${member.name} from ${project.name}? Names assigned from this project will be taken back.`)) return;
                          call(`/api/projects/${project.id}/members/remove`, { user: member.name });
                        }}
                      >
                        Remove
                      </button>
                    ) : null}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {can ? (
        <form
          className="row"
          onSubmit={(event) => {
            event.preventDefault();
            const form = event.currentTarget;
            const values = Object.fromEntries(new FormData(form).entries());
            form.reset();
            call(`/api/projects/${project.id}/members`, values);
          }}
        >
          <label className="field grow">
            Username
            <input name="user" placeholder="Username" required />
          </label>
          <label className="field">
            Role
            <select name="role" defaultValue="member">
              <option value="member">Member</option>
              {admin ? <option value="admin">Project admin</option> : null}
            </select>
          </label>
          <button className="secondary" type="submit">Add</button>
        </form>
      ) : null}
      <ErrorText>{error}</ErrorText>
    </article>
  );
}

export function Authtokens() {
  const loaded = useLoad<{ tokens: Token[] }>("/api/tokens");
  const [issued, setIssued] = useState("");
  const [error, setError] = useState("");
  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    const form = event.currentTarget;
    const values = Object.fromEntries(new FormData(form).entries());
    try {
      const body = await api<{ token: string }>("/api/tokens", { method: "POST", body: JSON.stringify(values) });
      setIssued(body.token);
      form.reset();
      loaded.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    }
  }
  const tokens = loaded.data?.tokens ?? [];
  return (
    <Page title="Authtokens" lede="An authtoken lets the agent open tunnels. It is not your panel password, and it is shown once.">
      <ErrorText>{loaded.error || error}</ErrorText>
      {issued ? (
        <div className="banner">
          <div>
            <strong>Copy this authtoken</strong>
            <p>Save it in the agent config. It will not be shown again.</p>
            <code>{issued}</code>
          </div>
          <Copy text={issued} />
        </div>
      ) : null}
      <form className="panel row" onSubmit={create}>
        <label className="field grow">
          Token name
          <input name="name" placeholder="laptop" required />
        </label>
        <button className="primary" type="submit">Create authtoken</button>
      </form>
      {loaded.data && tokens.length === 0 ? (
        <div className="empty">
          <h2>No authtokens yet</h2>
          <p>Create one, then put it in ~/.config/echom/config.toml as the token value.</p>
        </div>
      ) : (
        <div className="panel table-wrap">
          <table>
            <thead>
              <tr><th>Name</th><th>Created</th><th /></tr>
            </thead>
            <tbody>
              {tokens.map((token) => (
                <tr key={token.id}>
                  <td>{token.name}</td>
                  <td className="mono">{formatStamp(token.created_at)}</td>
                  <td>
                    {token.revoked_at ? "Revoked" : (
                      <button
                        className="ghost"
                        type="button"
                        onClick={async () => {
                          if (!confirmAction(`Revoke authtoken ${token.name}? Agents using it will stop connecting.`)) return;
                          try {
                            await api(`/api/tokens/${token.id}/revoke`, { method: "POST" });
                            loaded.reload();
                          } catch (err) {
                            setError(err instanceof Error ? err.message : "Request failed");
                          }
                        }}
                      >
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Page>
  );
}

export function Account({ me, onProfile }: { me: Me; onProfile: (me: Me) => void }) {
  const [error, setError] = useState("");
  const [saved, setSaved] = useState("");
  async function change(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setSaved("");
    const form = event.currentTarget;
    const values = Object.fromEntries(new FormData(form).entries());
    try {
      await api("/api/me/password", {
        method: "POST",
        body: JSON.stringify({ current: values.current, password: values.password }),
      });
      form.reset();
      setSaved("Password updated");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    }
  }
  async function resend() {
    setError("");
    setSaved("");
    try {
      const body = await api<{ notice: string }>("/api/me/verify", { method: "POST" });
      setSaved(body.notice);
      onProfile(await api<Me>("/api/me"));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    }
  }
  return (
    <Page title="Account" lede="Your sign-in details for this panel.">
      <ErrorText>{error}</ErrorText>
      {saved ? <p className="notice">{saved}</p> : null}
      <div className="panel stack">
        <p><strong>{me.name}</strong></p>
        <p className="hint">{me.email || "No email address"}{me.email && !me.email_verified ? " · not confirmed" : ""}</p>
        {me.email && !me.email_verified ? (
          <button className="secondary" type="button" onClick={resend}>Send confirmation again</button>
        ) : null}
      </div>
      <form className="panel stack" onSubmit={change}>
        <h2>Password</h2>
        <label className="field">Current password<input name="current" type="password" autoComplete="current-password" required minLength={8} /></label>
        <label className="field">New password<input name="password" type="password" autoComplete="new-password" required minLength={8} /></label>
        <button className="primary" type="submit">Update password</button>
      </form>
    </Page>
  );
}

export function Users({ me }: { me: Me }) {
  const loaded = useLoad<{ users: User[] }>("/api/users");
  const [error, setError] = useState("");
  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    const form = event.currentTarget;
    const values = Object.fromEntries(new FormData(form).entries());
    try {
      await api("/api/users", {
        method: "POST",
        body: JSON.stringify({
          name: values.name,
          email: values.email,
          password: values.password,
          role: values.role,
          ephemeral: form.querySelector<HTMLInputElement>("[name=ephemeral]")?.checked ?? false,
        }),
      });
      form.reset();
      loaded.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    }
  }
  return (
    <Page title="Users" lede="People who can sign in. An existing tunnel user can sign in after you set a password.">
      <ErrorText>{loaded.error || error}</ErrorText>
      <form className="panel stack" onSubmit={create}>
        <div className="split">
          <label className="field">Username<input name="name" required /></label>
          <label className="field">Email (optional)<input name="email" type="email" /></label>
          <label className="field">Password<input name="password" type="password" required minLength={8} /></label>
          <label className="field">
            Role
            <select name="role" defaultValue="user">
              <option value="user">User</option>
              <option value="admin">Administrator</option>
            </select>
          </label>
        </div>
        <label className="check"><input name="ephemeral" type="checkbox" /> Allow ephemeral names</label>
        <button className="primary" type="submit">Add user</button>
      </form>
      <div className="panel table-wrap">
        <table>
          <thead>
            <tr><th>Name</th><th>Email</th><th>Role</th><th>Ephemeral</th><th /></tr>
          </thead>
          <tbody>
            {(loaded.data?.users ?? []).map((user) => (
              <UserRow key={user.name} user={user} self={user.name === me.name} onChange={loaded.reload} />
            ))}
          </tbody>
        </table>
      </div>
    </Page>
  );
}

function UserRow({ user, self, onChange }: { user: User; self: boolean; onChange: () => void }) {
  const [error, setError] = useState("");
  async function call(path: string, body?: unknown) {
    setError("");
    try {
      await api(path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) });
      onChange();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    }
  }
  const email = user.email
    ? `${user.email}${user.email_verified ? "" : " · not confirmed"}`
    : "—";
  return (
    <tr>
      <td>{user.name}</td>
      <td>{email}</td>
      <td><span className="pill">{user.role}</span></td>
      <td>{user.ephemeral ? "yes" : "no"}</td>
      <td>
        <div className="stack tight">
          <div className="row">
            <button
              className="ghost"
              type="button"
              onClick={() => {
                const next = user.role === "admin" ? "user" : "admin";
                if (!confirmAction(next === "user" ? `Make ${user.name} a user?` : `Make ${user.name} an administrator?`)) return;
                call(`/api/users/${user.name}/role`, { role: next });
              }}
            >
              {user.role === "admin" ? "Make user" : "Make administrator"}
            </button>
            <button className="ghost" type="button" onClick={() => call(`/api/users/${user.name}/ephemeral`, { enabled: !user.ephemeral })}>
              {user.ephemeral ? "Disable ephemeral" : "Enable ephemeral"}
            </button>
            {self ? null : (
              <button
                className="danger"
                type="button"
                onClick={() => {
                  if (!confirmAction(`Delete ${user.name}? Their tokens, sessions, and hostname grants will be removed.`)) return;
                  call(`/api/users/${user.name}/remove`);
                }}
              >
                Delete
              </button>
            )}
          </div>
          <form
            className="row"
            onSubmit={(event) => {
              event.preventDefault();
              const form = event.currentTarget;
              const password = new FormData(form).get("password");
              form.reset();
              call(`/api/users/${user.name}/password`, { password });
            }}
          >
            <input name="password" type="password" placeholder="New password" required minLength={8} />
            <button className="secondary" type="submit">Set password</button>
          </form>
        </div>
        <ErrorText>{error}</ErrorText>
      </td>
    </tr>
  );
}

export function SettingsPage() {
  const loaded = useLoad<Settings>("/api/settings");
  const [error, setError] = useState("");
  const [saved, setSaved] = useState("");
  const settings = loaded.data;
  async function save(next: Settings) {
    setError("");
    setSaved("");
    try {
      await api("/api/settings", { method: "POST", body: JSON.stringify(next) });
      setSaved("Saved");
      loaded.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    }
  }
  async function check(next: Settings) {
    setError("");
    setSaved("");
    try {
      await api("/api/settings/check", { method: "POST", body: JSON.stringify(next) });
      setSaved("The mail server accepted the connection");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    }
  }
  if (!settings) {
    return <Page title="Settings" lede="Signup and the mail server used for confirmation links."><ErrorText>{loaded.error}</ErrorText></Page>;
  }
  return (
    <Page title="Settings" lede="Signup and the mail server used for confirmation links.">
      <ErrorText>{error}</ErrorText>
      {saved ? <p className="notice">{saved}</p> : null}
      <form
        className="panel"
        key={String(settings.signup_enabled)}
        onSubmit={(event) => {
          event.preventDefault();
          const enabled = event.currentTarget.querySelector<HTMLInputElement>("[name=enabled]")?.checked ?? false;
          save({ ...settings, signup_enabled: enabled, smtp_password: "" });
        }}
      >
        <h2>Signup</h2>
        <label className="check">
          <input name="enabled" type="checkbox" defaultChecked={settings.signup_enabled} />
          Allow people to create their own accounts
        </label>
        <div className="row" style={{ marginTop: 12 }}>
          <button className="primary" type="submit">Save</button>
        </div>
      </form>
      <form
        className="panel stack"
        key={`${settings.smtp_host}:${settings.smtp_port}:${settings.smtp_tls}:${settings.smtp_username}:${settings.smtp_from}`}
        onSubmit={(event) => {
          event.preventDefault();
          const values = Object.fromEntries(new FormData(event.currentTarget).entries());
          save({
            signup_enabled: settings.signup_enabled,
            smtp_host: String(values.host || ""),
            smtp_port: Number(values.port || 587),
            smtp_tls: String(values.tls || "starttls"),
            smtp_username: String(values.username || ""),
            smtp_password: String(values.password || ""),
            smtp_from: String(values.from || ""),
          });
        }}
      >
        <h2>Email</h2>
        <p className="lede" style={{ color: "var(--muted)", fontSize: 13 }}>
          When this is set, a new account with an email address gets a confirmation link. Leave the password blank to keep the saved one. Saving checks that the server answers.
        </p>
        <label className="field">Host<input name="host" defaultValue={settings.smtp_host} /></label>
        <label className="field">Port<input name="port" defaultValue={settings.smtp_port} inputMode="numeric" /></label>
        <label className="field">
          Security
          <select name="tls" defaultValue={settings.smtp_tls}>
            <option value="starttls">STARTTLS</option>
            <option value="plain">Plain</option>
          </select>
        </label>
        <label className="field">Username<input name="username" defaultValue={settings.smtp_username} /></label>
        <label className="field">Password<input name="password" type="password" placeholder="Unchanged if blank" autoComplete="new-password" /></label>
        <label className="field">From<input name="from" type="email" defaultValue={settings.smtp_from} /></label>
        <div className="row">
          <button className="primary" type="submit">Save email</button>
          <button
            className="secondary"
            type="button"
            onClick={(event) => {
              const form = event.currentTarget.form;
              if (!form) return;
              const values = Object.fromEntries(new FormData(form).entries());
              check({
                signup_enabled: settings.signup_enabled,
                smtp_host: String(values.host || ""),
                smtp_port: Number(values.port || 587),
                smtp_tls: String(values.tls || "starttls"),
                smtp_username: String(values.username || ""),
                smtp_password: String(values.password || ""),
                smtp_from: String(values.from || ""),
              });
            }}
          >
            Check connection
          </button>
        </div>
      </form>
    </Page>
  );
}
