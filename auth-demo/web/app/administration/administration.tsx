"use client";

import { useState } from "react";
import { Building2, LogOut, ShieldCheck } from "lucide-react";
import { platform, type Tenant, type Settings, type Run } from "./platform";
import PolicyForm, { RegistrationMode } from "./policy-form";
import Audit from "./audit";
import Directory from "./directory";
import "./administration.css";

export default function Administration({ initial }: { initial: Tenant[] | null }) {
  const [tenants, setTenants] = useState(initial);
  const [offset, setOffset] = useState(0);
  const [target, setTarget] = useState<Settings | null>(null);
  const [tab, setTab] = useState("Users");
  const [record, setRecord] = useState("");
  const [audit, setAudit] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  const run: Run = async (work, message = "") => {
    setBusy(true);
    setNotice("");
    setError("");
    try { await work(); setNotice(message); }
    catch (e) { setError(e instanceof Error ? e.message : "Request failed."); }
    finally { setBusy(false); }
  };

  function page(offset: number) {
    run(async () => {
      setTenants(await platform<Tenant[]>("tenants?offset=" + offset));
      setOffset(offset);
    });
  }

  if (!tenants) return <form onSubmit={event => {
    event.preventDefault();
    const data = Object.fromEntries(new FormData(event.currentTarget));
    run(async () => { await platform("sign-in/email", data); location.reload(); });
  }}>
    <ShieldCheck size={34} color="#166848" />
    <h1>Platform sign-in</h1><p>Manage workspaces and user access.</p>
    <label>Administrator email<input type="email" name="email" autoComplete="username" required /></label>
    <label>Password<input type="password" name="password" autoComplete="current-password" required /></label>
    <div role="alert">{error}</div><button className="primary" disabled={busy}>Sign in</button>
  </form>;

  return <section className="administration">
    <div className="admin-line"><h1>{target?.slug ?? "Workspaces"}</h1>
      <button onClick={() => { setNotice(""); setError(""); setRecord(""); setAudit(!audit); }}>{audit ? "Back to management" : "Audit history"}</button>
      <button disabled={busy} onClick={() => run(async () => { await platform("sign-out", {}); location.reload(); })}>
        Sign out <LogOut size={15} /></button></div>
    <div role="status">{notice}</div><div role="alert">{error}</div>
    <fieldset disabled={busy}>
      {audit ? <Audit initialSearch={record} tenant={target?.slug} /> : !target ? <div className="admin-grid">
        <section><h2>All workspaces</h2>
          <form onSubmit={event => {
            event.preventDefault();
            const slug = String(new FormData(event.currentTarget).get("lookup")).trim().toLowerCase();
            run(async () => {
              setTarget(await platform<Settings>("tenants/" + slug));
              setTab("Settings");
            });
          }}>
            <label>Find by exact slug<input name="lookup" maxLength={63} pattern="[a-zA-Z0-9\-]+" required /></label>
            <button type="submit">Open settings</button>
          </form>
          {tenants.map(tenant => <button key={tenant.id} className="tenant-row" onClick={() => run(async () => {
            setTarget(await platform<Settings>("tenants/" + tenant.slug)); setTab("Users");
          })}><Building2 size={17} />{tenant.slug}<span>{tenant.active ? "Active" : "Suspended"}</span></button>)}
          {offset > 0 && <button onClick={() => page(offset - 100)}>Previous workspaces</button>}
          {tenants.length === 100 && <button onClick={() => page(offset + 100)}>Next workspaces</button>}
        </section>
        <form onSubmit={event => {
          event.preventDefault();
          const data = Object.fromEntries(new FormData(event.currentTarget));
          run(async () => {
            const tenant = await platform<Tenant>("tenants", data);
            setTarget(await platform<Settings>("tenants/" + tenant.slug));
            setTab("Users");
          }, "Workspace created.");
        }}>
          <h2>New workspace</h2>
          <label>Workspace slug<input name="slug" required maxLength={63} placeholder="northwind" /></label>
          <RegistrationMode value="invitation-only" />
          <button className="primary">Create workspace</button>
        </form>
      </div> : <>
        <div className="admin-line"><button onClick={() => { setTarget(null); page(0); }}>← All workspaces</button>
          <a href={target.slug === "studio" ? "http://localhost:3210" : "http://" + target.slug + ".localhost:3210"}
            target="_blank" rel="noreferrer">Open workspace ↗</a></div>
        {!target.active ? <><p>This workspace is suspended.</p>
          <button onClick={() => run(async () => setTarget(await platform<Settings>("tenants/" + target.slug + "/reactivate", {})),
            "Workspace reactivated.")}>Reactivate workspace</button></> : <>
          <nav>{["Users", "Invitations", "Settings"].map(item =>
            <button key={item} aria-pressed={tab === item} onClick={() => {
              setTab(item); setError(""); setNotice("");
            }}>{item}</button>)}</nav>
          {tab === "Settings" ? <PolicyForm tenant={target} run={run} update={setTarget} /> :
            <Directory history={id => { setRecord(id); setAudit(true); setNotice(""); setError(""); }} key={tab} tenant={target} invitations={tab === "Invitations"} run={run} />}
        </>}
      </>}
    </fieldset>
  </section>;
}
