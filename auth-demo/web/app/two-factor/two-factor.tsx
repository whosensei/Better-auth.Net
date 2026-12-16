import { securityMessage } from "../../lib/security-message";
import { useState, type FormEvent } from "react";
import { useFactorSettings } from "./use-factor-settings";
import ChallengeFields from "./challenge-fields";
import RecoveryCodes from "./recovery-codes";
import "./two-factor.css";

export type Challenge = {
  operation: "sign-in" | "enroll" | "disable" | "verify";
  challenge: string;
  totpDigits: number;
  emailDigits: number;
  method: "email" | "totp" | "recovery";
  twoFactorMethods: ("totp" | "otp")[];
  canRecover: boolean;
  canTrustDevice: boolean;
  secret?: string;
  qrCode?: string;
};

type Props = {
  initial: Challenge | "settings";
  enabled: boolean;
  hasPassword?: boolean;
  emailVerified: boolean;
  cancel: () => void;
};

export default function TwoFactor({ initial, enabled, emailVerified, cancel, hasPassword = true }: Props) {
  const [challenge, setChallenge] = useState(initial === "settings" ? null : initial);
  const [codes, setCodes] = useState<string[]>([]);
  const [provision, setProvision] = useState<{ qrCode: string; totpUri: string }>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  const { settings, failed } = useFactorSettings(!challenge);
  const canManage = settings && (hasPassword || settings.allowPasswordless);
  const canChange = canManage && (enabled ? !settings.required : settings.twoFactorMethods.length > 0);

  async function send(route: string, data: object): Promise<boolean> {
    setBusy(true);
    setMessage("");
    try {
      const response = await fetch("/api/auth/two-factor/" + route, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data),
      });
      if (!response.ok) {
        const message = await securityMessage(response);
        if (message) setMessage(message);
        else if (response.status === 403) setMessage("Your workspace policy prevents this change.");
        else if (response.status === 503) setMessage("Email delivery failed. Try again or choose another method.");
        else if (challenge) setMessage("Check the code or start again if your challenge expired.");
        else setMessage("Check your password and try again.");
        return false;
      }
      const body = await response.json();
      if (route === "send-otp") {
        setMessage("A new code was sent. Use the latest email.");
        return true;
      }
      if (route === "get-totp-uri") setProvision(body);
      else if (body.twoFactorRequired) setChallenge(body);
      else if (challenge?.operation === "verify") { setChallenge(null); setMessage("Verification successful."); }
      else if (body.recoveryCodes) setCodes(body.recoveryCodes);
      else if (route === "forget-devices") setMessage("Trusted devices cleared.");
      else location.reload();
    } catch {
      setMessage("Could not reach the server. Please try again.");
    } finally {
      setBusy(false);
    }
    return true;
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    if (challenge) {
      const route = { email: "verify-otp", totp: "verify-totp", recovery: "verify-backup-code" }[String(values.get("method"))];
      return send(route, {
        challenge: challenge.challenge,
        method: values.get("method"),
        code: String(values.get("code")).trim(),
        trustDevice: values.has("trustDevice"),
      });
    }
    const action = ((event.nativeEvent as SubmitEvent).submitter as HTMLButtonElement | null)?.value;
    if (action === "generate-backup-codes" && !confirm("Replace all recovery codes? Your existing codes will stop working immediately.")) return;
    if (action === "get-totp-uri" || action === "generate-backup-codes")
      return send(action, { currentPassword: values.get("password") });
    if (enabled && !canChange) return;
    return send(enabled ? "disable" : "enable", {
      currentPassword: values.get("password"),
      method: values.get("method") ?? "totp",
    });
  }

  if (provision) return <form className="factor" onSubmit={event => { event.preventDefault(); setProvision(undefined); }}>
    <h1>Authenticator setup</h1>
    <p>Scan this code in your authenticator app. Anyone with this key can generate your codes.</p>
    <img src={provision.qrCode} alt="Authenticator setup QR code" width={210} height={210} />
    <details><summary>Enter a setup key instead</summary><code>{new URL(provision.totpUri).searchParams.get("secret")}</code></details>
    <button className="primary">Done</button>
  </form>;

  if (codes.length) return <RecoveryCodes codes={codes} />;

  return <form className="factor" onSubmit={submit} key={challenge?.challenge ?? "setup"}>
    <h1>Two-step verification</h1>
    {challenge ? <ChallengeFields challenge={challenge} busy={busy} clearMessage={() => setMessage("")}
      sendEmail={() => send("send-otp", { challenge: challenge.challenge })} />
      : !settings ? <p>{failed ? "Could not load verification methods." : "Loading verification methods…"}</p>
      : !canManage || (!enabled && !canChange) ? <p>{enabled ? "Two-step verification is on."
        : emailVerified ? "No verification methods are available." : "Verify your email to continue."}</p> : <>
      <p>{enabled ? settings.required ? "Two-step verification is required for this account." : "Two-step verification is on."
        : "Choose how to confirm your identity when signing in."}</p>
      {!enabled && <label>Verification method
        <select name="method">
          {settings.twoFactorMethods.includes("totp") && <option value="totp">Authenticator app</option>}
          {settings.twoFactorMethods.includes("otp") && <option value="email">Email code</option>}
        </select>
      </label>}
      {hasPassword && <label>Current password<input type="password" name="password" autoComplete="current-password" required /></label>}
      {enabled && <div className="factor-options">
        {settings.hasAuthenticator && <button disabled={busy} value="get-totp-uri">Show authenticator QR code</button>}
        {settings.canGenerateBackupCodes && <button disabled={busy} value="generate-backup-codes">Regenerate recovery codes</button>}
      </div>}
    </>}
    <div role="status">{message}</div>
    {(challenge || canChange) && <button className="primary" disabled={busy}>
      {busy ? "Please wait…" : challenge ? "Verify code" : enabled ? "Turn off verification" : "Continue"}
    </button>}
    {enabled && !challenge && <footer><button type="button" disabled={busy}
      onClick={() => send("challenge", {})}>Test verification</button></footer>}
    {enabled && !challenge && <footer><button type="button" disabled={busy}
      onClick={() => send("forget-devices", {})}>Forget trusted devices</button></footer>}
    <footer><button type="button" disabled={busy} onClick={cancel}>Cancel</button></footer>
  </form>;
}
