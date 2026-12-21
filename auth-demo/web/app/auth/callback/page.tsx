"use client";

import { useEffect, useRef, useState } from "react";
import TwoFactor, { type Challenge } from "../../two-factor/two-factor";

export default function SocialCallback() {
  const started = useRef(false);
  const [challenge, setChallenge] = useState<Challenge | null>(null);
  const [confirm, setConfirm] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function finish(path: string, data: object) {
    setBusy(true);
    try {
      const response = await fetch("/api/auth/social/" + path, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data)
      });
      if (!response.ok) {
        setError(response.status === 409 ? "Sign in to your existing account and link this provider from settings."
          : "Could not confirm your identity. Start again.");
        return;
      }
      const result = await response.json();
      if (result.socialVerificationRequired) setConfirm(true);
      else if (result.twoFactorRequired) setChallenge(result);
      else location.replace("/");
    } catch {
      setError("Could not reach Studio. Start again.");
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    const query = new URLSearchParams(location.search || location.hash.slice(1));
    history.replaceState(null, "", "/");
    const code = query.get("code");
    const state = query.get("state");
    if (query.has("error") || !code || !state || ["state", "code", "iss"].some(key => query.getAll(key).length > 1)) setError("Sign-in was cancelled or expired.");
    else void finish("complete", { code, state, issuer: query.get("iss") });
  }, []);

  if (challenge) return <TwoFactor initial={challenge} enabled={false} emailVerified
    cancel={() => location.replace("/")} />;
  return <form onSubmit={event => {
    event.preventDefault();
    void finish("confirm-email", { token: new FormData(event.currentTarget).get("token") });
  }}>
    <h1>{error ? "Sign-in interrupted" : confirm ? "Confirm your email" : "Completing sign-in…"}</h1>
    {error ? <p role="alert">{error}</p> : confirm && <>
      <p>Enter the code sent to your email to continue.</p>
      <label>Email code<input name="token" autoComplete="one-time-code" required maxLength={64} /></label>
      <button disabled={busy} className="primary">Confirm email</button>
    </>}
    <footer><a href="/">Back to Studio</a></footer>
  </form>;
}
