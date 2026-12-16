export type Access = Record<string, string[]>;

export default function WorkspaceAccess({ access }: { access: Access }) {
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
    </section>
  );
}
