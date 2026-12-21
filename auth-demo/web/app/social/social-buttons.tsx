import { securityMessage } from "../../lib/security-message";
import { useEffect, useState } from "react";
import "./social.css";

type Connection = { accountId: string; providerId: string; scopes: string[] };
type Props = { passwordRequired?: boolean; invitationToken?: string; link?: boolean; cancel?: () => void; onLink?: () => void };
function label(provider: string) {
  switch (provider) {
    case "google": return "Google";
    case "microsoft": return "Microsoft";
    case "keycloak": return "Keycloak";
    default: return provider.replace(/[-_]/g, " ").replace(/\b[a-z]/g, c => c.toUpperCase());
  }
}

export default function SocialButtons({ link, passwordRequired, cancel, onLink, invitationToken }: Props) {
  const [providers, setProviders] = useState<string[]>([]);
  const [accounts, setLinked] = useState<Connection[]>([]);
  const linked = accounts.map(a => a.providerId);
  const [details, setDetails] = useState("");
  const [password, setPassword] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (link || onLink) fetch("/api/auth/social/accounts").then(async response => {
      if (response.ok) setLinked(await response.json());
    }).catch(() => setMessage("Could not load linked accounts."));
    fetch("/api/auth/social/providers").then(async response => {
      if (response.ok) setProviders(await response.json());
    }).catch(() => setMessage("Could not load sign-in options."));
  }, [link, Boolean(onLink)]);

  async function start(provider: string) {
    const unlink = link && accounts.find(a => a.providerId === provider);
    if (unlink && !window.confirm("Disconnect " + label(provider) + " and sign out on all devices?")) return;
    setBusy(true);
    try {
      const response = await fetch(unlink ? "/api/auth/social/unlink" : "/api/auth/social/start", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(unlink ? { accountId: unlink.accountId, currentPassword: password } : { provider, link, invitationToken, currentPassword: link ? password : undefined })
      });
      if (response.ok) {
        if (unlink) { location.reload(); return; }
        location.assign((await response.json()).url);
        return;
      }
      setMessage(await securityMessage(response) ?? (response.status === 401 ? "Check your password or sign in again."
        : response.status === 409 ? "Keep at least one sign-in method connected." : "This provider is unavailable."));
    } catch {
      setMessage("Could not connect. Try again.");
    }
    setBusy(false);
  }

  if (!providers.length && !linked.length && !link) return null;
  if (onLink) return <button type="button" className="link-social" onClick={onLink}>Link a sign-in provider</button>;
  const buttons = <div className="providers">
    {Array.from(new Set(link ? [...providers, ...linked] : providers)).map(provider => <button key={provider} type="button" disabled={busy || (link && passwordRequired && !password)}
      onClick={() => start(provider)}>{link ? (linked.includes(provider) ? "Unlink" : "Link") : "Continue with"} {label(provider)}</button>)}
    {message && <div role="alert">{message}</div>}
  </div>;
  if (!link) return buttons;
  return <form onSubmit={event => event.preventDefault()}>
    <h1>Link a sign-in provider</h1>
    <p>Unlinking signs you out on all devices.</p>
    {accounts.map(account => <div key={account.accountId}>
      <button type="button" disabled={busy} onClick={async () => {
        setBusy(true);
        try {
          const response = await fetch("/api/auth/social/account-info", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ accountId: account.accountId })
          });
          if (!response.ok) throw new Error();
          const profile = await response.json();
          setDetails([profile.name, profile.email, account.scopes.join(", ")].filter(Boolean).join(" · "));
        } catch { setDetails("Could not load this profile. Try signing in with the provider again."); }
        finally { setBusy(false); }
      }}>View {label(account.providerId)} profile</button>
    </div>)}
    {details && <p role="status">{details}</p>}
    {passwordRequired && <label>Current password<input type="password" autoComplete="current-password" required
      value={password} onChange={event => setPassword(event.target.value)} /></label>}
    {buttons}
    <footer><button type="button" onClick={cancel}>Cancel</button></footer>
  </form>;
}
