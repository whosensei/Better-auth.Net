import { useEffect, useState } from "react";
import { ArrowLeft, UserRound } from "lucide-react";
import "./devices.css";

type Account = {
  user: { name: string; email: string; phoneNumber?: string };
  session: { id: string; isCurrent: boolean };
};

export default function Accounts({ onBack, onAdd }: { onBack: () => void; onAdd: () => void }) {
  const [accounts, setAccounts] = useState<Account[]>([]);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    fetch("/api/auth/multi-session/list-device-sessions", { cache: "no-store" })
      .then(response => {
        if (!response.ok) throw new Error();
        return response.json();
      })
      .then(setAccounts)
      .catch(() => setError("Could not load accounts. Please try again."))
      .finally(() => setBusy(false));
  }, []);

  async function update(action: "set-active" | "revoke", sessionId: string) {
    setBusy(true);
    try {
      const response = await fetch("/api/auth/multi-session/" + action, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ sessionId }),
      });
      if (!response.ok && response.status !== 401) throw new Error();
      location.reload();
    } catch {
      setError("Could not update accounts. Please try again.");
      setBusy(false);
    }
  }

  return <section className="devices">
    <button className="back" onClick={onBack}><ArrowLeft size={16} />Back</button>
    <h1>Switch accounts</h1>
    <p>Sign out from the main screen to end all listed sessions in this browser.</p>
    <ul aria-busy={busy}>
      {accounts.map(({ user, session }) => <li key={session.id}>
        <UserRound size={21} aria-hidden />
        <div>
          <strong>{user.name}</strong>
          <span>{user.email.endsWith("@phone.invalid") ? user.phoneNumber : user.email}</span>
          {session.isCurrent ? <small>Current account</small> :
            <button disabled={busy} onClick={() => update("set-active", session.id)}>Switch to account</button>}
          <button disabled={busy} onClick={() => update("revoke", session.id)}>Remove from browser</button>
        </div>
      </li>)}
    </ul>
    <div role="status">{error || (busy ? "Loading…" : !accounts.length ? "No saved accounts." : "")}</div>
    <button className="primary" disabled={busy} onClick={onAdd}>Add account</button>
  </section>;
}
