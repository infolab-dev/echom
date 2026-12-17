export const sessionKey = "echom-session";

export class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export type SetupStatus = {
  setup_required: boolean;
  signup_enabled: boolean;
  base_domain: string;
};

export type Me = {
  name: string;
  email: string | null;
  role: string;
  ephemeral: boolean;
  email_verified: boolean;
  base_domain: string;
  projects: { id: string; name: string; role: string }[];
};

export type Session = {
  hostname: string;
  user: string;
  local: string;
  live: boolean;
};

export type Token = {
  id: string;
  name: string;
  created_at: string;
  revoked_at: string | null;
};

export type Member = { name: string; role: string };

export type Project = {
  id: string;
  name: string;
  role: string;
  members: Member[];
};

export type Grant = { pattern: string; user: string };

export type DnsRecord = { type: string; name: string; value: string };

export type DomainGuide = {
  records: DnsRecord[];
  certificate: string[];
  note: string;
  command: string;
  config: string;
  issue: boolean;
  ready: boolean;
};

export type Domain = {
  pattern: string;
  project: string;
  guide: DomainGuide;
  grants: Grant[];
  members: string[];
  can_manage: boolean;
};

export type User = {
  name: string;
  email: string | null;
  role: string;
  ephemeral: boolean;
  email_verified: boolean;
};

export type Settings = {
  signup_enabled: boolean;
  smtp_host: string;
  smtp_port: number;
  smtp_username: string;
  smtp_password: string;
  smtp_from: string;
  smtp_tls: string;
};

export type AuthResult = {
  token: string;
  name: string;
  role: string;
  notice: string | null;
};

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const token = sessionStorage.getItem(sessionKey) || "";
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (init.body) headers.set("Content-Type", "application/json");
  const response = await fetch(path, { ...init, headers });
  const text = await response.text();
  const body = text ? (JSON.parse(text) as { error?: string }) : null;
  if (!response.ok) {
    throw new ApiError(body?.error || response.statusText, response.status);
  }
  return body as T;
}

export function endpointUrl(hostname: string, baseDomain: string): string {
  if (hostname.startsWith("tcp:")) {
    return `tcp://${baseDomain}:${hostname.slice(4)}`;
  }
  return `https://${hostname}`;
}

export function quoteDomain(pattern: string): string {
  return pattern.startsWith("*.") ? `'${pattern}'` : pattern;
}
