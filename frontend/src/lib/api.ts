/**
 * Dynamic API & WebSocket URL resolution.
 *
 * Works seamlessly on localhost, 127.0.0.1, and LAN IPs (when accessed from
 * another device on the same network) unless overridden via NEXT_PUBLIC_* env vars.
 */

export function getApiBase(): string {
  if (process.env.NEXT_PUBLIC_API_URL) {
    return process.env.NEXT_PUBLIC_API_URL;
  }
  if (typeof window !== "undefined") {
    return `${window.location.protocol}//${window.location.hostname}:8000`;
  }
  return "http://localhost:8000";
}

export function getWsUrl(): string {
  if (process.env.NEXT_PUBLIC_WS_URL) {
    return process.env.NEXT_PUBLIC_WS_URL;
  }
  if (typeof window !== "undefined") {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    return `${proto}//${window.location.hostname}:8000/ws`;
  }
  return "ws://localhost:8000/ws";
}

export function getStoredToken(): string {
  if (typeof window === "undefined") return "";
  const token = localStorage.getItem("sentinel_token") ?? "";
  if (!token) return "";
  try {
    const parts = token.split(".");
    if (parts.length === 3) {
      const base64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
      const payload = JSON.parse(atob(base64));
      if (typeof payload.exp === "number" && payload.exp * 1000 <= Date.now()) {
        localStorage.removeItem("sentinel_token");
        localStorage.removeItem("sentinel_user");
        return "";
      }
    }
  } catch {
    // Ignore decode failures; backend remains source of truth
  }
  return token;
}

export function getAuthHeaders(): Record<string, string> {
  const token = getStoredToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

export function clearSessionAndRedirect(): void {
  if (typeof window === "undefined") return;
  localStorage.removeItem("sentinel_token");
  localStorage.removeItem("sentinel_user");
  if (window.location.pathname !== "/login") {
    window.location.href = "/login";
  }
}

