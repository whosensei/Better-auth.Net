import { readSecurityPolicies, RequestLimits, SessionSettings } from "./security-policies";
import PasswordPolicy, { readPasswordPolicy } from "./password-policy";
import { useState } from "react";
import { platform, type Settings, type Run } from "./platform";

export function RegistrationMode({ value }: { value: string }) {
  return <label>Registration<select name="registrationMode" defaultValue={value}>
    <option value="admin-only">Admin only</option>
    <option value="invitation-only">Invitation only</option>
    <option value="public">Public</option>
  </select></label>;
}

const flags = {
  genericOAuthEnabled: "Generic OAuth login", googleEnabled: "Google login", microsoftEnabled: "Microsoft login", requireMfa: "Require MFA",
  allowTotp: "Authenticator app", allowEmailOtp: "Email OTP"
};

export default function PolicyForm({ tenant, run, update }: {
  tenant: Settings; run: Run; update: (value: Settings) => void;
}) {
  const [confirm, setConfirm] = useState(false);
  const path = "tenants/" + tenant.slug;
  return <div>
    <form onSubmit={event => {
      event.preventDefault();
      const data = new FormData(event.currentTarget);
      const payload = { registrationMode: data.get("registrationMode"), allowPassword: data.has("allowPassword"),
        passwordPolicy: readPasswordPolicy(data),
        ...readSecurityPolicies(data),
        ...Object.fromEntries(Object.keys(flags).map(name => [name,
          data.get(name) === "inherit" ? null : data.get(name) === "true"])) };
      run(async () => update(await platform<Settings>(path + "/settings", payload)), "Settings saved.");
    }}>
      <div className="admin-grid">
      <section><h2>Sign-in policy</h2>
      <RegistrationMode value={tenant.registrationMode} />
      <label className="admin-check"><input name="allowPassword" type="checkbox" defaultChecked={tenant.allowPassword} />Password login</label>
      {Object.entries(flags).map(([key, name]) => <label key={key}>{name}
        <select name={key} defaultValue={String(tenant[key] ?? "inherit")}>
          <option value="inherit">Use host settings</option>
          <option value="true">Enabled</option><option value="false">Disabled</option>
        </select>
      </label>)}
      </section>
      <PasswordPolicy policy={tenant.passwordPolicy} />
      <RequestLimits tenant={tenant} />
      <SessionSettings tenant={tenant} />
      </div>
      <button className="primary">Save settings</button>
    </form>
    <section style={{ marginTop: 28 }}><h2>Workspace access</h2>
      <p>Suspending this workspace signs everyone out and blocks new sign-ins until reactivation.</p>
      {confirm ? <div className="admin-line"><button className="danger" onClick={() => run(async () =>
        update(await platform<Settings>(path + "/suspend", {})), "Workspace suspended.")}>Confirm suspension</button>
        <button onClick={() => setConfirm(false)}>Cancel</button></div> :
        <button className="danger" onClick={() => setConfirm(true)}>Suspend workspace</button>}
    </section>
  </div>;
}
