"use client";

import { useState, type FormEvent } from "react";
import type { Challenge } from "../two-factor/two-factor";

type Mode = "code" | "password" | "reset";

export default function PhoneForm({ link, remove, password, challenge, cancel }: {
  link: boolean; remove: boolean; password: boolean; challenge: (value: Challenge) => void; cancel: () => void;
}) {
  const [mode, setMode] = useState<Mode>("code");
  const [sent, setSent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const reset = mode === "reset";

  function select(next: Mode) {
    setMode(next);
    setSent(false);
    setError("");
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    const data = Object.fromEntries(new FormData(event.currentTarget));
    const path = remove ? "phone-number/remove" : mode === "password" ? "sign-in/phone-number"
      : reset ? sent ? "phone-number/reset-password" : "phone-number/request-password-reset"
      : sent ? "phone-number/verify" : "phone-number/send-otp";
    try {
      const response = await fetch("/api/auth/" + path, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(link && sent ? { ...data, updatePhoneNumber: true } : data),
      });
      if (!response.ok) {
        setError(response.status === 429 ? "Please wait before trying again."
          : "Check the number and credentials, then try again.");
        return;
      }
      if (remove) return location.reload();
      if (!sent && mode !== "password") return setSent(true);
      if (reset) return select("password");
      const result = await response.json();
      if (result.twoFactorRequired) return challenge(result);
      location.reload();
    } catch {
      setError("Connection failed. Please try again.");
    } finally {
      setBusy(false);
    }
  }

  if (remove) return <form onSubmit={submit}>
    <h1>Remove phone number</h1>
    <p>This disables phone sign-in and signs you out on all devices.</p>
    {password && <label>Current password<input name="currentPassword" type="password" required autoComplete="current-password" /></label>}
    <div role="alert">{error}</div>
    <button className="primary danger" disabled={busy}>Confirm removal</button>
    <footer><button type="button" disabled={busy} onClick={cancel}>Back</button></footer>
  </form>;

  return <form onSubmit={submit}>
    <h1>{link ? "Change phone number" : reset ? "Reset password" : "Continue with phone"}</h1>
    <p>{sent ? "Read the code from the local test inbox." : "Include the country code, with no spaces."}</p>
    <label>Phone number<input name="phoneNumber" type="tel" autoComplete="tel" required readOnly={sent}
      pattern="[+][1-9][0-9]{1,14}" placeholder="+12025550123" /></label>
    {sent && <label>Verification code<input name={reset ? "otp" : "code"} inputMode="numeric" required
      autoComplete="one-time-code" pattern="[0-9]{6}" /></label>}
    {(mode === "password" || (sent && (reset || (link && password)))) &&
      <label>{reset ? "New password" : "Password"}<input key={mode} type="password" required maxLength={128}
        minLength={reset ? 8 : 1} name={reset ? "newPassword" : link ? "currentPassword" : "password"}
        autoComplete={reset ? "new-password" : "current-password"} /></label>}
    {link && <p>Updating your number signs you out on all devices.</p>}
    <div role="alert">{error}</div>
    <button className="primary" disabled={busy}>{mode === "password" ? "Sign in" : !sent ? "Send code"
      : reset ? "Save password" : "Verify code"}</button>
    {sent && <footer><button type="button" disabled={busy} onClick={() => select(mode)}>Change number</button></footer>}
    {!link && password && !sent && <footer>
      <button type="button" disabled={busy} onClick={() => select(mode === "code" ? "password" : "code")}>
        {mode === "code" ? "Use password" : "Use verification code"}</button>
      {mode === "password" && <> · <button type="button" disabled={busy} onClick={() => select("reset")}>Reset password</button></>}
    </footer>}
    <footer><button type="button" disabled={busy} onClick={cancel}>Back</button></footer>
  </form>;
}
