import { useState } from "react";

export type Access = Record<string, string[]>;

export default function WorkspaceAccess({ access, allowPreview = false }: { access: Access; allowPreview?: boolean }) {
  const [report, setReport] = useState("");
  async function preview() {
    try {
      const response = await fetch("/api/workspace/report-preview", { cache: "no-store" });
      setReport(response.ok ? (await response.json()).join(", ") :
        response.status === 401 ? "Sign in again to view reports." : "Report unavailable.");
    } catch {
      setReport("Report unavailable.");
    }
  }
  return (
    <section aria-label="Workspace access">
      <h2>Workspace access</h2>
      <dl className="permissions">
        {Object.entries(access).map(([service, actions]) => (
          <div key={service}>
            <dt>{service}</dt>
            <dd>{actions.length ? actions.join(", ") : "No access"}</dd>
          </div>
        ))}
      </dl>
      {allowPreview && access.Reports?.includes("View") && <>
        <button type="button" onClick={preview}>Preview report</button>
        {report && <p role="status">{report}</p>}
      </>}
    </section>
  );
}
