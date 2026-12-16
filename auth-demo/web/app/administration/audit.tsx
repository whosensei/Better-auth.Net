import { useEffect, useState } from "react";
import { Download, RefreshCw, ChevronDown, ShieldCheck } from "lucide-react";
import { platform } from "./platform";
import "./audit.css";

type Entry = {
  id: number; occurredAt: string; tenant: string | null; tenantId: string | null;
  action: string; outcome: string; status: number; errorCode: string | null;
  adminId: string | null; userId: string | null; resourceId: string | null;
  provider: string | null; address: string | null; source: string; traceId: string; details: string | null; sessionIssued: boolean;
};
type HistoryPage = { events: Entry[]; total: number; failed: number; limited: number; pending: number; next: number | null };

function download(events: Entry[]) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(events, null, 2)], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = "auth-events-" + events[0].id + ".json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export default function Audit({ tenant, initialSearch }: { tenant?: string; initialSearch: string }) {
  const [page, setPage] = useState<HistoryPage>();
  const [days, setDays] = useState(7);
  const [outcome, setOutcome] = useState("");
  const [text, setText] = useState(initialSearch);
  const [search, setSearch] = useState(initialSearch);
  const [sessionsOnly, setSessionsOnly] = useState(false);
  const [cursors, setCursors] = useState<number[]>([]);
  const [refresh, setRefresh] = useState(0);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let current = true;
    setPage(undefined);
    setError("");
    platform<HistoryPage>("audit/search", { tenant, days, search, sessionsOnly, outcome: outcome || null, before: cursors.at(-1) })
      .then(data => { if (current) setPage(data); })
      .catch(e => { if (current) setError(e.message); });
    return () => { current = false; };
  }, [tenant, days, search, sessionsOnly, outcome, cursors, refresh]);

  async function revoke(event: Entry) {
    if (!window.confirm("Revoke all sessions, trusted devices and pending challenges for " + event.userId + " in " + event.tenant + "?")) return;
    setBusy(true); setError(""); setNotice("");
    try {
      await platform("tenants/" + event.tenant + "/users/" + event.userId + "/revoke-sessions", {});
      setNotice("Sessions revoked for " + event.userId);
      setCursors([]);
    } catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }

  function filter(value: string) {
    setText(value); setSearch(value.trim()); setCursors([]); setNotice("");
  }

  return <section className="history">
    <div className="admin-line">
      <h2><ShieldCheck size={20}/> Audit history</h2>
      <button onClick={() => setRefresh(refresh + 1)}><RefreshCw size={15}/> Refresh</button>
      <button disabled={!page?.events.length} onClick={() => page && download(page.events)}><Download size={15}/> Export page</button>
    </div>
    <nav aria-label="History type">
      <button aria-pressed={!sessionsOnly} onClick={() => { setSessionsOnly(false); setCursors([]); }}>All events</button>
      <button aria-pressed={sessionsOnly} onClick={() => { setSessionsOnly(true); setOutcome(""); setCursors([]); }}>Login history</button>
    </nav>
    <form onSubmit={e => { e.preventDefault(); filter(text); }}>
      <label>Search<input type="search" maxLength={120} value={text} placeholder="Action, workspace, IP or ID" onChange={e => setText(e.target.value)}/></label>
      <label>Period<select value={days} onChange={e => { setDays(Number(e.target.value)); setCursors([]); }}>
        {[1,7,30,90].map(n => <option key={n} value={n}>{n === 1 ? "24 hours" : n + " days"}</option>)}
      </select></label>
      <label>Outcome<select disabled={sessionsOnly} value={outcome} onChange={e => { setOutcome(e.target.value); setCursors([]); }}>
        <option value="">All outcomes</option>
        {["Success","Failed","Limited","Pending"].map(o => <option key={o}>{o}</option>)}
      </select></label>
      <button className="primary">Apply</button>
      <button type="button" onClick={() => { setSessionsOnly(false); setDays(7); setOutcome(""); filter(""); }}>Reset</button>
    </form>
    <div role="alert">{error}</div><div role="status">{notice}</div>
    {!page && !error && <p>Loading history…</p>}
    {page && <>
      <div className="metrics">
        <div>Events<strong>{page.total.toLocaleString()}</strong></div>
        <div>Failed<strong>{page.failed.toLocaleString()}</strong></div>
        <div>Rate limited<strong>{page.limited.toLocaleString()}</strong></div>
        <div>Pending<strong>{page.pending.toLocaleString()}</strong></div>
      </div>
      {!page.events.length && <p>No events match these filters.</p>}
      {page.events.map(event => <details key={event.id}>
        <summary>
          <strong>{event.action}</strong><span className={event.outcome}>{event.outcome}</span>
          <span>{event.tenant ?? "Platform"}</span>
          <time dateTime={event.occurredAt}>{new Date(event.occurredAt).toLocaleString()}</time>
          <ChevronDown size={16}/>
        </summary>
        <dl>{Object.entries({ "Event ID": event.id, "Time (UTC)": new Date(event.occurredAt).toISOString(),
          "Status": event.status, "Session issued": event.sessionIssued ? "Yes" : "No",
          "Details": event.details || null, "Reason": event.errorCode, "Administrator": event.adminId,
          "Affected user": event.userId, "Workspace ID": event.tenantId, "Resource": event.resourceId,
          "Provider": event.provider, "Source": event.source, "Client IP": event.address,
          "Trace ID": event.traceId }).map(([label, value]) => value != null &&
            <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
        {event.userId && event.tenant && <div className="admin-line">
          <button onClick={() => filter(event.userId!)}>View user history</button>
          <button className="danger" disabled={busy} onClick={() => revoke(event)}>Revoke all sessions</button>
        </div>}
      </details>)}
      <footer className="admin-line">
        <button disabled={!cursors.length} onClick={() => setCursors(cursors.slice(0,-1))}>Newer</button>
        Page {cursors.length + 1}
        <button disabled={!page.next} onClick={() => setCursors([...cursors, page.next!])}>Older</button>
      </footer>
    </>}
  </section>;
}
