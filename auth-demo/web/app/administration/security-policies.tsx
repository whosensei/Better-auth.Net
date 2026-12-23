import { useState } from "react";
import type { Settings } from "./platform";

export type SecurityPolicies = {
  rateLimits: {
    requestLimit: number | null;
    sensitiveRequestLimit: number | null;
    deliveryLimit: number | null;
    requestWindowSeconds: number | null;
  };
  sessions: {
    lifetimeMinutes: number | null;
    maximumLifetimeMinutes: number | null;
    accessTokenMinutes: number | null;
    slidingExpiration: boolean | null;
    renewalIntervalMinutes: number | null;
  };
  factors: { trustedDeviceMinutes: number | null; allowRecoveryCodes: boolean | null };
  screening: { checkPwnedPasswords: boolean | null };
};

export function readSecurityPolicies(data: FormData): SecurityPolicies {
  const number = (name: string) => data.get(name) ? Number(data.get(name)) : null;
  const flag = (name: string) => data.get(name) === "inherit" ? null : data.get(name) === "true";
  return {
    rateLimits: {
      requestLimit: number("requestLimit"),
      sensitiveRequestLimit: number("sensitiveRequestLimit"),
      deliveryLimit: number("deliveryLimit"),
      requestWindowSeconds: number("requestWindowSeconds")
    },
    sessions: {
      lifetimeMinutes: number("lifetimeMinutes"),
      maximumLifetimeMinutes: number("maximumLifetimeMinutes"),
      accessTokenMinutes: number("accessTokenMinutes"),
      slidingExpiration: data.has("slidingExpiration") ? flag("slidingExpiration") : null,
      renewalIntervalMinutes: number("renewalIntervalMinutes")
    },
    factors: {
      trustedDeviceMinutes: number("trustedDeviceMinutes"),
      allowRecoveryCodes: flag("allowRecoveryCodes")
    },
    screening: { checkPwnedPasswords: flag("checkPwnedPasswords") }
  };
}

function Override({ name, label, value }: { name: string; label: string; value: boolean | null }) {
  return <label>{label}
    <select name={name} defaultValue={String(value ?? "inherit")}>
      <option value="inherit">Use host settings</option>
      <option value="true">Enabled</option>
      <option value="false">Disabled</option>
    </select>
  </label>;
}

export function RequestLimits({ tenant }: { tenant: Settings }) {
  const limits = tenant.rateLimits;
  return <section>
    <h2>Rate limits</h2>
    <small>Leave individual fields blank to use the host defaults.</small>
    <label>Window (seconds)
      <input name="requestWindowSeconds" type="number" min={1} max={2592000} defaultValue={limits.requestWindowSeconds ?? ""} />
    </label>
    <label>Requests per address
      <input name="requestLimit" type="number" min={1} max={1000000} defaultValue={limits.requestLimit ?? ""} />
    </label>
    <label>POST requests per route and address
      <input name="sensitiveRequestLimit" type="number" min={1} max={1000000} defaultValue={limits.sensitiveRequestLimit ?? ""} />
    </label>
    <label>Emails per recipient and route
      <input name="deliveryLimit" type="number" min={1} max={1000000} defaultValue={limits.deliveryLimit ?? ""} />
    </label>
    <Override label="Pwned Passwords lookup" name="checkPwnedPasswords" value={tenant.screening.checkPwnedPasswords} />
    <small>Online checks share a five-character hash prefix with the provider. If unavailable, new passwords are blocked. Local checks stay active.</small>
  </section>;
}

export function SessionSettings({ tenant }: { tenant: Settings }) {
  const { sessions, factors } = tenant;
  const [custom, setCustom] = useState(sessions.lifetimeMinutes !== null);
  const [lifetime, setLifetime] = useState(sessions.lifetimeMinutes?.toString() ?? "");
  return <section>
    <h2>Sessions and MFA</h2>
    <label className="admin-check">
      <input type="checkbox" checked={custom} onChange={event => setCustom(event.target.checked)} />
      Set session lifetimes
    </label>
    {custom ? <>
      <label>Session lifetime (minutes)
        <input name="lifetimeMinutes" type="number" min={1} max={525600} required
          value={lifetime} onChange={event => setLifetime(event.target.value)} />
      </label>
      <label>Maximum lifetime including renewals (minutes)
        <input name="maximumLifetimeMinutes" type="number" min={Number(lifetime) || 1} max={525600}
          required defaultValue={sessions.maximumLifetimeMinutes ?? ""} />
      </label>
      <Override label="Sliding expiration" name="slidingExpiration" value={sessions.slidingExpiration} />
      <label>Automatic renewal interval (minutes)
        <input name="renewalIntervalMinutes" type="number" min={1} max={(Number(lifetime) || 525600) - 1}
          disabled={Number(lifetime) === 1} defaultValue={sessions.renewalIntervalMinutes ?? ""} />
      </label>
      <small>Leave blank to use the host interval or the shorter session default.</small>
      <label>JWT access token lifetime (minutes)
        <input name="accessTokenMinutes" type="number" min={1} max={Math.min(Number(lifetime) || 1440, 1440)}
          required defaultValue={sessions.accessTokenMinutes ?? ""} />
      </label>
    </> : <small>Session and access token lifetimes follow host settings.</small>}
    <label>Trusted device lifetime (minutes)
      <input name="trustedDeviceMinutes" type="number" min={0} max={525600}
        defaultValue={factors.trustedDeviceMinutes ?? ""} />
    </label>
    <small>Use 0 to disable device trust or leave blank to inherit.</small>
    <Override label="MFA recovery codes" name="allowRecoveryCodes" value={factors.allowRecoveryCodes} />
  </section>;
}
