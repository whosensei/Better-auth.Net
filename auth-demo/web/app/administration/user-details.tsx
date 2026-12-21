import { useEffect, useState } from "react";
import { platform, type Person, type Run } from "./platform";

type Session = { id: string; userAgent?: string; expiresAt: string; lastSeenAt?: string; impersonatedBy?: string };

export default function UserDetails({ path, user, password, run, close }: {
  path: string; user: Person; password: boolean; run: Run; close: () => void;
}) {
  const target = path + "/" + user.id;
  const [sessions, setSessions] = useState<Session[]>();
  const [error, setError] = useState("");
  useEffect(() => {
    platform<Session[]>(target + "/sessions").then(setSessions).catch(e => setError(e.message));
  }, [target]);

  function submit(route: string, input: object, message: string) {
    run(async () => { await platform(target + "/" + route, input); close(); }, message);
  }

  return <>
    <div className="admin-line"><button onClick={close}>← Back to users</button>
      {!user.suspended && <button onClick={() => {
        if (confirm("Impersonate " + user.email + " for up to 15 minutes?"))
          submit("impersonate", {}, "Impersonation started.");
      }}>Impersonate user</button>}
    </div>
    <h2>{user.email}</h2><small>{user.id} · {user.emailVerified ? "Verified" : "Unverified"} · {user.twoFactorEnabled ? "MFA enabled" : "MFA off"}</small>
    <div className="admin-grid">
      <section>
        <form onSubmit={event => {
          event.preventDefault();
          const data = new FormData(event.currentTarget);
          const image = String(data.get("image"));
          const email = String(data.get("email"));
          const verified = data.has("verified");
          if (email !== user.email && !confirm("Changing email signs this user out and resets email verification. Continue?")) return;
          submit("update", { username: data.get("username") || undefined,
            displayUsername: data.get("displayUsername") || undefined, name: data.get("name"), email, image: image || null, removeImage: !image,
            emailVerified: email === user.email ? verified : false }, "User updated.");
        }}>
          <h2>User details</h2>
          <label>Full name<input name="name" required maxLength={200} defaultValue={user.name} /></label>
          <label>Email address<input name="email" required type="email" defaultValue={user.email} /></label>
          <label>Username<input name="username" defaultValue={user.username ?? ""} required={!!user.username}
            minLength={3} maxLength={30} pattern="[a-zA-Z0-9_.]+" /></label>
          <label>Display username<input name="displayUsername" defaultValue={user.displayUsername ?? ""} maxLength={256} /></label>
          <label>Image URL<input name="image" type="url" defaultValue={user.image ?? ""} maxLength={2048} /></label>
          <label className="admin-check"><input type="checkbox" name="verified" defaultChecked={user.emailVerified} />Email verified</label>
          <button className="primary">Save user</button>
        </form>
        <h2>Active sessions</h2>
        {error && <p role="alert">{error}</p>}
        {sessions?.length === 0 && <p>No active sessions.</p>}
        {sessions?.map(session => <article key={session.id}>
          <strong>{session.userAgent || "Unknown device"}</strong>
          <small>{session.id} · Expires {new Date(session.expiresAt).toLocaleString()}</small>
          <button onClick={() => run(async () => {
            await platform(target + "/sessions/" + session.id + "/revoke", {});
            setSessions(await platform<Session[]>(target + "/sessions"));
          }, "Session revoked.")}>Revoke session</button>
        </article>)}
      </section>
      <section>
        {password && <form onSubmit={event => {
          event.preventDefault();
          submit("set-password", Object.fromEntries(new FormData(event.currentTarget)), "Password set. All sessions revoked.");
        }}>
          <h2>Set password</h2><small>Signs the user out on all devices.</small>
          <label>New password<input type="password" autoComplete="new-password" name="password" minLength={8} maxLength={128} required /></label>
          <button className="primary">Set password</button>
        </form>}
        <form onSubmit={event => {
          event.preventDefault();
          const data = new FormData(event.currentTarget);
          submit("suspend", { reason: data.get("reason"), durationSeconds: Number(data.get("minutes")) * 60 }, "Timed suspension applied.");
        }}>
          <h2>Timed suspension</h2>
          <label>Reason<input required maxLength={500} name="reason" /></label>
          <label>Duration in minutes<input required type="number" name="minutes" min="1" max="35791394" defaultValue="60" /></label>
          <button className="primary">Apply suspension</button>
        </form>
        <button className="danger" onClick={() => {
          if (confirm("Permanently delete " + user.email + " and all their sign-ins? This cannot be undone."))
            submit("delete", {}, "User deleted.");
        }}>Delete user</button>
      </section>
    </div>
  </>;
}
