const API_BASE = import.meta.env.VITE_API_BASE || "http://localhost:4000";

async function request(url, options = {}) {
  const response = await fetch(`${API_BASE}${url}`, {
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {})
    },
    ...options
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.error || "Request failed");
  }
  return data;
}

export const githubLoginUrl = `${API_BASE}/api/auth/github`;

export function getSession() {
  return request("/api/auth/session", { method: "GET" });
}

export function logout() {
  return request("/api/auth/logout", { method: "POST" });
}

export function analyzeLiveFix(payload) {
  return request("/api/livefix/analyze", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export function scanRepo(repoUrl) {
  return request("/api/retrofix/scan", {
    method: "POST",
    body: JSON.stringify({ repoUrl })
  });
}

export function autoFixRepo(repoUrl) {
  return request("/api/retrofix/autofix", {
    method: "POST",
    body: JSON.stringify({ repoUrl })
  });
}
