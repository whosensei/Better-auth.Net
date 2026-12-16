import { useEffect, useState } from "react";
import UserDetails from "./user-details";
import Impersonation from "./impersonation";
import { platform, type Settings, type Person, type Run } from "./platform";

export default function Directory({ tenant, invitations, run, history }: {
  tenant: Settings; invitations: boolean; run: Run; history: (id: string) => void;
}) {
  const [people, setPeople] = useState<Person[]>([]);
  const [offset, setOffset] = useState(0);
  const [error, setError] = useState("");
  const path = "tenants/" + tenant.slug + (invitations ? "/invitations" : "/users");
  const [filters, setFilters] = useState("");
  const [total, setTotal] = useState(0);
  const [selection, select] = useState<Person | null>(null);
  const [revision, refresh] = useState(0);
  const list = path + "?offset=" + offset + (filters ? "&" + filters : "");
  const reload = () => refresh(value => value + 1);

  useEffect(() => {
    let current = true;
    platform<Person[] | { users: Person[]; total: number }>(list).then(result => {
      if (!current) return;
      setPeople(Array.isArray(result) ? result : result.users);
      setTotal(Array.isArray(result) ? result.length : result.total);
      setError("");
    })
      .catch(e => { if (current) setError(e.message); });
    return () => { current = false; };
  }, [list, revision]);

  function action(person: Person, route: string, label: string) {
    const messages = {
      resend: "Invitation sent again.", revoke: "Invitation revoked.", suspend: "User suspended.",
      reactivate: "User reactivated.", "revoke-sessions": "Sessions revoked."
    };
    return <button onClick={() => run(async () => {
      await platform(path + "/" + person.id + "/" + route, {});
      select(null); reload();
    }, messages[route])}>{label}</button>;
  }

  const domains = tenant.firstLoginSsoDomains ?? [];
  const [address, setAddress] = useState("");
  const sso = domains.some(domain => address.trim().toLowerCase().endsWith("@" + domain.toLowerCase()));
  const allowed = invitations ? tenant.registrationMode !== "admin-only" : tenant.allowPassword || domains.length > 0;
  if (selection) return <UserDetails path={path} user={selection} run={run} password={tenant.allowPassword}
    close={() => { select(null); reload(); }} />;
  return <>
  {!invitations && <Impersonation path={path} run={run} revision={revision} reload={reload} />}
  <div className="admin-grid"><section>
    <h2>{invitations ? "Invitation history" : "Workspace users"}</h2>
    {!invitations && <form className="user-search" onSubmit={event => {
      event.preventDefault();
      const query = new URLSearchParams();
      new FormData(event.currentTarget).forEach((value, key) => { if (value) query.set(key, String(value)); });
      setOffset(0); setFilters(query.toString());
    }}>
      <input name="search" aria-label="Search users" placeholder="Name or email" maxLength={254} />
      <select name="suspended" aria-label="Account status"><option value="">All statuses</option><option value="false">Active</option><option value="true">Suspended</option></select>
      <select name="verified" aria-label="Mailbox"><option value="">All mailboxes</option><option value="true">Verified</option><option value="false">Unverified</option></select>
      <select name="external" aria-label="Membership"><option value="">All members</option><option value="false">Organization</option><option value="true">External</option></select>
      <select name="twoFactor" aria-label="MFA"><option value="">All MFA states</option><option value="true">MFA enabled</option><option value="false">MFA off</option></select>
      <select name="sort" aria-label="Order by"><option value="email">Email</option><option value="name">Name</option><option value="id">User ID</option></select>
      <select name="descending" aria-label="Direction"><option value="false">Ascending</option><option value="true">Descending</option></select>
      <button>Apply filters</button><button type="reset" onClick={() => { setFilters(""); setOffset(0); }}>Reset filters</button>
    </form>}
    {!invitations && <small>{total} matching {total === 1 ? "user" : "users"}</small>}
    {error ? <p role="alert">{error}</p> : people.length === 0 && <p>No entries on this page.</p>}
    {people.map(person => <article key={person.id}>
      <strong>{person.email}</strong>
      <small>{person.name && person.name + " · "}{person.externalType ?? "Org user"} · {
        person.status ?? (person.suspended ? "Suspended" : "Active")}</small>
      {person.expiresAt && <small>Expires {new Date(person.expiresAt).toLocaleString()}</small>}
      {person.suspended && <small>{person.suspensionReason} · {person.suspendedUntil ? "Until " + new Date(person.suspendedUntil).toLocaleString() : "Indefinite"}</small>}
      <div>{!invitations && <button onClick={() => run(async () => select(await platform<Person>(path + "/" + person.id)))}>Manage user</button>}
      {invitations ? allowed && ["pending", "expired"].includes(person.status) && <>
        {action(person, "resend", "Resend")}{action(person, "revoke", "Revoke invitation")}
      </> : person.suspended ? action(person, "reactivate", "Reactivate user") : <>
        {action(person, "revoke-sessions", "Revoke sessions")}{action(person, "suspend", "Suspend user")}
      </>}<button onClick={() => history(person.id)}>View history</button></div>
    </article>)}
    {offset > 0 && <button onClick={() => setOffset(offset - 100)}>Previous page</button>}
    {(invitations ? people.length === 100 : total > offset + 100) && <button onClick={() => setOffset(offset + 100)}>Next page</button>}
  </section>
  {allowed ? <form onSubmit={event => {
    event.preventDefault();
    const form = event.currentTarget;
    const data = Object.fromEntries(new FormData(form));
    if (data.password === "") delete data.password;
    run(async () => {
      await platform(path, { ...data, externalType: data.externalType || null, isExternal: !!data.externalType });
      form.reset(); setAddress(""); setOffset(0); setFilters(""); reload();
    }, invitations ? "Invitation sent." : "User created.");
  }}>
    <h2>{invitations ? "Invite a user" : "New user"}</h2>
    <label>Email address<input type="email" name="email" onChange={event => setAddress(event.target.value)} required maxLength={254} /></label>
    <label>User category<select name="externalType"><option value="">Org user</option>
      <option value="supplier">External · Supplier</option><option value="invited">External · Invited participant</option>
    </select></label>
    {!invitations && <><label>Full name<input name="name" required maxLength={200} /></label>
      {tenant.allowPassword && <label>Initial password{sso && " (optional for SSO)"}<input type="password" name="password" autoComplete="new-password" required={!sso} minLength={8} maxLength={128} /></label>}
      {!!domains.length && <p>Users at {domains.join(", ")} can sign in with enterprise SSO without an initial password.</p>}</>}
    <button className="primary" disabled={!invitations && !tenant.allowPassword && !sso}>{invitations ? "Send invitation" : "Create user"}</button>
  </form> : <p>{invitations ? "Invitations are disabled for this workspace." : "Password provisioning is disabled."}</p>}
  </div></>;
}
