import { useState } from "react";
import type { Challenge } from "./two-factor";

type Props = {
  challenge: Challenge;
  busy: boolean;
  sendEmail: () => Promise<boolean>;
  clearMessage: () => void;
};

export default function ChallengeFields({ challenge, busy, sendEmail, clearMessage }: Props) {
  const [method, setMethod] = useState(challenge.method);
  const [sent, setSent] = useState(challenge.method === "email");
  const recovery = method === "recovery";
  const email = method === "email";
  const length = recovery ? 32 : email ? challenge.emailDigits : challenge.totpDigits;
  const label = recovery ? "Recovery code" : email ? "Email code" : "Authenticator code";

  async function choose(next: Challenge["method"]) {
    clearMessage();
    if (next === "email" && !sent) {
      if (!(await sendEmail())) return;
      setSent(true);
    }
    setMethod(next);
  }

  return <>
    {challenge.qrCode && method === "totp" && <>
      <p>Scan this QR code in your authenticator app.</p>
      <img src={challenge.qrCode} alt="Authenticator setup QR code" width={210} height={210} />
      <details>
        <summary>Enter a setup key instead</summary>
        <code>{challenge.secret}</code>
      </details>
    </>}
    {challenge.operation === "disable" && <p>Confirm removal of two-step verification.</p>}
    {email && <p>Check your verified email for a {challenge.emailDigits}-digit code.</p>}
    {recovery && <p>Each recovery code works once.</p>}
    <input type="hidden" name="method" value={method} />
    <label key={method}>{label}
      <input name="code" required autoComplete="one-time-code" inputMode={recovery ? "text" : "numeric"}
        minLength={length} maxLength={length} />
    </label>
    {challenge.canTrustDevice && !recovery && <label className="trust">
      <input type="checkbox" name="trustDevice" />Trust this device
    </label>}
    <div className="factor-options">
      {method !== "totp" && challenge.twoFactorMethods.includes("totp") &&
        <button type="button" disabled={busy} onClick={() => choose("totp")}>Use authenticator app</button>}
      {!email && challenge.twoFactorMethods.includes("otp") &&
        <button type="button" disabled={busy} onClick={() => choose("email")}>
          {sent ? "Use email code" : "Send a code to my email"}
        </button>}
      {email && <button type="button" disabled={busy} onClick={sendEmail}>Resend email code</button>}
      {!recovery && challenge.canRecover &&
        <button type="button" disabled={busy} onClick={() => choose("recovery")}>Use a recovery code</button>}
    </div>
  </>;
}
