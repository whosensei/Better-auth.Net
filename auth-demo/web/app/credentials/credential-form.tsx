import { credentialHeaders } from "../../lib/recaptcha";
import { securityMessage } from "../../lib/security-message";
import { useState, type FormEvent } from "react";
import { steps, nextStep, type Step } from "./steps";

export type AccountAction = "recover" | "verify" | "confirm" | "password" | "email";

type Props = { action: AccountAction; email?: string; cancel: () => void };

export default function CredentialForm({ action, email, cancel }: Props) {
  const [step, setStep] = useState<Step>(action);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const { title, route, button } = steps[step];
  const needsCode = step === "reset" || step === "confirm" || step === "switch";

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    if (step === "verify" && email) data.set("email", email);
    setBusy(true);
    setError("");
    try {
      const response = await fetch("/api/auth/" + route, {
        method: "POST",
        headers: await credentialHeaders(route),
        body: JSON.stringify(Object.fromEntries(data)),
      });
      if (!response.ok) {
        const message = await securityMessage(response);
        if (message) setError(message);
        else if (response.status === 401) setError("Check your current password and sign in again if needed.");
        else if (response.status === 409) setError("This email is already in use.");
        else if (needsCode) setError("Check your code or request a new one.");
        else setError("Could not complete your request. Please try again.");
        return;
      }
      const next = nextStep[step];
      if (next) setStep(next);
      else location.reload();
    } catch {
      setError("Connection failed. Please try again.");
    } finally {
      setBusy(false);
    }
  }

  return <form key={step} onSubmit={submit}>
    <h1>{title}</h1>
    {step === "verify" && (email ? <p>Send a code to {email}.</p>
      : <label>Email address<input name="email" type="email" autoComplete="email" required /></label>)}
    {step === "recover" && <label>Email address<input name="email" type="email" autoComplete="email" required /></label>}
    {step === "email" && <label>New email address<input name="newEmail" type="email" required /></label>}
    {(step === "password" || step === "email") && <label>Current password
      <input type="password" name="currentPassword" autoComplete="current-password" required />
    </label>}
    {needsCode && <>
      <p>{step === "reset" ? "If your account exists, check your email for a code." : "Check your email for a confirmation code."}</p>
      <label>Email code<input name="token" autoComplete="one-time-code" required /></label>
    </>}
    {(step === "reset" || step === "password") && <label>New password
      <input type="password" name="newPassword" autoComplete="new-password" minLength={8} maxLength={128} required />
    </label>}
    {["password", "reset", "switch"].includes(step) && <p>You’ll need to sign in again on all devices.</p>}
    <div role="alert">{error}</div>
    <button className="primary" disabled={busy}>{busy ? "Please wait…" : button}</button>
    <footer><button type="button" onClick={cancel} disabled={busy}>Cancel</button></footer>
  </form>;
}
