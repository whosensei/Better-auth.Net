import { useEffect, useState } from "react";
import { ArrowLeft, Monitor, Smartphone } from "lucide-react";
import { describeDevice, localTime, type DeviceSession } from "./device-info";
import "./devices.css";

type Action = "refresh-session" | "revoke-session" | "revoke-other-sessions" | "revoke-sessions";

async function loadDevices(): Promise<DeviceSession[]> {
  const response = await fetch("/api/auth/list-sessions", { cache: "no-store" });
  if (response.status === 401) location.reload();
  if (!response.ok) throw new Error("Session lookup failed");
  return response.json();
}

export default function Devices({ onBack }: { onBack: () => void }) {
  const [sessions, setSessions] = useState<DeviceSession[]>([]);
  const [busy, setBusy] = useState(true);
  const [message, setMessage] = useState("");

  useEffect(() => {
    loadDevices().then(setSessions)
      .catch(() => setMessage("Could not load devices. Please try again."))
      .finally(() => setBusy(false));
  }, []);

  async function update(action: Action, sessionId?: string) {
    if (action === "revoke-sessions" && !window.confirm("Sign out on all devices, including this one?")) return;
    setBusy(true);
    setMessage("");
    try {
      const response = await fetch("/api/auth/" + action, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sessionId }),
      });
      if (response.status === 401 || (response.ok && action === "revoke-sessions")) {
        location.reload();
        return;
      }
      if (!response.ok) throw new Error("Session update failed");
      setSessions(await loadDevices());
      setMessage(action === "refresh-session" ? "Session refreshed." : "Signed out successfully.");
    } catch {
      setMessage("Could not update devices. Please try again.");
    } finally {
      setBusy(false);
    }
  }

  return <section className="devices">
    <button className="back" onClick={onBack}><ArrowLeft size={16} />Account</button>
    <h1>Active devices</h1>
    <ul aria-busy={busy}>
      {sessions.map(session => {
        const device = describeDevice(session.userAgent);
        const Icon = device.mobile ? Smartphone : Monitor;
        return <li key={session.id}>
          <Icon size={21} aria-hidden />
          <div>
            <strong>{device.label}</strong>
            {session.isCurrent && <small>This device</small>}
            {session.lastSeenAt && <span>Last active {localTime(session.lastSeenAt)}</span>}
            <span>Expires {localTime(session.expiresAt)}</span>
            {session.isCurrent
              ? <button disabled={busy} onClick={() => update("refresh-session")}>Refresh session</button>
              : <button disabled={busy} onClick={() => update("revoke-session", session.id)}>Sign out device</button>}
          </div>
        </li>;
      })}
    </ul>
    <div role="status">{message || (busy ? "Updating devices…" : "")}</div>
    {sessions.length > 1 && <button className="primary" disabled={busy}
      onClick={() => update("revoke-other-sessions")}>Sign out other devices</button>}
    <button className="all" disabled={busy} onClick={() => update("revoke-sessions")}>Sign out everywhere</button>
  </section>;
}
