import { securityMessage } from "../../lib/security-message";
import { useState } from "react";
import SocialButtons from "../social/social-buttons";
import type { Challenge } from "../two-factor/two-factor";

export default function AcceptInvitation({ workspace, allowPassword, challenge, cancel }: {
  workspace: string; allowPassword: boolean; challenge: (value: Challenge) => void; cancel: () => void;
}) {
  const [token, setToken] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  return <form onSubmit={async event => {
    event.preventDefault();
    if (!allowPassword) return;
    setBusy(true);
    const data = Object.fromEntries(new FormData(event.currentTarget));
    try {
      const response = await fetch("/api/auth/invitations/accept", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data)
      });
      if (!response.ok) { setError(await securityMessage(response) ?? "Check the invitation code or ask for a new invitation."); return; }
      const result = await response.json();
      if (result.twoFactorRequired) challenge(result);
      else location.reload();
    } catch { setError("Could not reach your workspace."); }
    finally { setBusy(false); }
  }}>
    <h1>Join {workspace}</h1><p>Use the invitation sent to your email.</p>
    <label>Invitation code<input value={token} name="token" required autoComplete="off" minLength={64} maxLength={64}
      onChange={event => setToken(event.target.value.trim())} /></label>
    {allowPassword && <>
      <label>Full name<input name="name" autoComplete="name" required maxLength={200} /></label>
      <label>New password<input name="password" type="password" autoComplete="new-password" minLength={8} maxLength={128} required /></label>
      <button className="primary" disabled={busy}>Accept invitation</button>
    </>}
    {token.length === 64 && <SocialButtons invitationToken={token} />}
    <div role="alert">{error}</div>
    <footer><button type="button" onClick={cancel}>Cancel</button></footer>
  </form>;
}
