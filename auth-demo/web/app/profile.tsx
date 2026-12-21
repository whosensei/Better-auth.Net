import { useState, type FormEvent } from "react";
import { securityMessage } from "../lib/security-message";

type Props = {
  user: { username?: string; displayUsername?: string; name: string; image?: string; emailVerified: boolean };
  password: boolean;
  cancel: () => void;
};

export default function Profile({ user, password, cancel }: Props) {
  const [step, setStep] = useState<"edit" | "request" | "confirm">("edit");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    const route = { edit: "update-user", request: "delete-user", confirm: "delete-user/confirm" }[step];
    const input = step === "edit" ? { name: fields.get("name"),
      username: fields.get("username") || undefined, displayUsername: fields.get("displayUsername") || undefined,
      image: fields.get("image") || null }
      : Object.fromEntries(fields);
    setBusy(true);
    setError("");
    try {
      const result = await fetch("/api/auth/" + route, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(input)
      });
      if (result.ok) {
        if (step === "request") setStep("confirm");
        else location.reload();
      } else {
        setError(await securityMessage(result) ?? (step === "edit" ? "Check your name and HTTPS image URL."
          : step === "confirm" ? "Check the code or request a new one." : "Check your password or sign in again."));
      }
    } catch { setError("Connection failed. Please try again."); }
    finally { setBusy(false); }
  }

  return <form key={step} onSubmit={submit}>
    {step === "edit" ? <>
      <h1>Edit profile</h1>
      <label>Display name<input name="name" defaultValue={user.name} required maxLength={200} /></label>
      <label>Username<input name="username" autoComplete="username" defaultValue={user.username ?? ""}
        required={!!user.username} minLength={3} maxLength={30} pattern="[a-zA-Z0-9_.]+" /></label>
      <label>Display username<input name="displayUsername" defaultValue={user.displayUsername ?? ""} maxLength={256} /></label>
      <label>Image URL<input name="image" type="url" placeholder="https://" defaultValue={user.image ?? ""}
        maxLength={2048} /></label>
      <p>Leave the URL blank to remove your image.</p>
      <button className="primary" disabled={busy}>Save changes</button>
      {user.emailVerified ? <button className="danger" type="button" disabled={busy}
        onClick={() => { setError(""); setStep("request"); }}>Delete account</button>
        : <p>Verify your email before deleting your account.</p>}
    </> : <>
      <h1>Delete account</h1>
      <p>This permanently removes your account and linked sign-ins from this workspace and signs you out everywhere.</p>
      {step === "request" ? <>
        {password && <label>Current password<input name="currentPassword" autoComplete="current-password" type="password" required /></label>}
        <button className="primary" disabled={busy}>Send deletion code</button>
      </> : <>
        <label>Deletion code from your email<input name="token" autoComplete="one-time-code" required /></label>
        <button className="primary danger" disabled={busy}>Permanently delete account</button>
      </>}
    </>}
    {error && <p role="alert">{error}</p>}
    <footer><button type="button" disabled={busy} onClick={cancel}>Cancel</button></footer>
  </form>;
}
