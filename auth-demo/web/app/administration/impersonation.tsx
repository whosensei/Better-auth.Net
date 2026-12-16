import { useEffect, useState } from "react";
import { platform, type Run } from "./platform";
import WorkspaceAccess, { type Access } from "../workspace-access";

type Delegation = { user: { email: string }; session: { expiresAt: string } };

export default function Impersonation({ path, revision, run, reload }: {
  path: string; revision: number; run: Run; reload: () => void;
}) {
  const [current, setCurrent] = useState<Delegation>();
  const [access, setAccess] = useState<Access>();
  const [error, setError] = useState("");
  const [result, setResult] = useState("");
  const workspace = path.replace(/\/users$/, "/workspace");
  const route = path + "/impersonation";
  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    async function read() {
      const response = await fetch("/api/platform/" + route, { cache: "no-store" });
      if (!active) return;
      setAccess(undefined); setError(""); setResult("");
      if (response.status === 404) { setCurrent(undefined); return; }
      if (!response.ok) throw new Error("Unable to check impersonation.");
      const value: Delegation = await response.json();
      if (!active) return;
      setCurrent(value);
      timer = setTimeout(() => { setCurrent(undefined); setAccess(undefined); },
        Math.max(0, Date.parse(value.session.expiresAt) - Date.now()));
      const permissions = await platform<Access>(workspace + "/access");
      if (active) setAccess(permissions);
    }
    read().catch(e => { if (active) setError(e.message); });
    return () => { active = false; clearTimeout(timer); };
  }, [route, revision, workspace]);

  async function open(area: "reports" | "billing") {
    setResult("");
    try {
      const response = await fetch("/api/platform/" + workspace + "/" + area, { cache: "no-store" });
      if (response.status === 403) { setResult("Access denied for this user."); return; }
      if (response.status === 401) { setCurrent(undefined); reload(); return; }
      if (!response.ok) throw new Error();
      const data = await response.json();
      setResult(area === "reports" ? data.join(", ") : "Plan · " + data.plan);
    } catch { setResult("Could not load workspace data."); }
  }
  return <>
    {error && <p role="alert">{error}</p>}
    {current && <section className="delegation">
      <div className="admin-line"><strong>Impersonating {current.user.email}</strong>
        <button onClick={() => run(async () => {
          await platform(route + "/stop", {}); setCurrent(undefined); reload();
        }, "Impersonation stopped.")}>Stop impersonation</button></div>
      <small>Workspace access uses this user’s permissions until {new Date(current.session.expiresAt).toLocaleTimeString()}. Management actions still use your administrator account.</small>
      {access && <>
        <WorkspaceAccess access={access} />
        <div className="admin-line">
          <button onClick={() => open("reports")}>Open reports</button>
          <button onClick={() => open("billing")}>Open billing</button>
        </div>
        {result && <p role="status">{result}</p>}
      </>}
    </section>}
  </>;
}
