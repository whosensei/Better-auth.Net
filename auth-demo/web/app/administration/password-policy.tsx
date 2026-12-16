import type { Settings } from "./platform";

const day = 86400;

export function readPasswordPolicy(data: FormData): Settings["passwordPolicy"] {
  const days = data.get("expiryDays");
  return {
    passwordLifetimeSeconds: days ? Math.round(Number(days) * day) : null,
    failureLimit: Number(data.get("failureLimit")),
    failureWindowMinutes: Number(data.get("failureWindowMinutes")),
    lockDurationMinutes: Number(data.get("lockDurationMinutes"))
  };
}

export default function PasswordPolicy({ policy }: { policy: Settings["passwordPolicy"] }) {
  return <section>
    <h2>Password policy</h2>
    <label>Password expiry (days)
      <input name="expiryDays" type="number" min={1 / day} max={3650} step="any" placeholder="Never"
        defaultValue={policy.passwordLifetimeSeconds ? policy.passwordLifetimeSeconds / day : ""} />
    </label>
    <small>Leave blank to disable expiry. Expired passwords require a change or reset.</small>
    <label>Failed attempts before lockout
      <input name="failureLimit" type="number" min={1} max={100} required defaultValue={policy.failureLimit} />
    </label>
    <label>Count failures over (minutes)
      <input name="failureWindowMinutes" type="number" min={1} max={43200} required defaultValue={policy.failureWindowMinutes} />
    </label>
    <label>Lock duration (minutes)
      <input name="lockDurationMinutes" type="number" min={1} max={43200} required defaultValue={policy.lockDurationMinutes} />
    </label>
    <small>Locks apply to password sign-in for this workspace only.</small>
  </section>;
}
