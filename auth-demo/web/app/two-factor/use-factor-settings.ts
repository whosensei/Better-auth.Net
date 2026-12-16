import { useEffect, useState } from "react";

type Settings = { twoFactorMethods: ("totp" | "otp")[]; required: boolean; hasAuthenticator: boolean; canGenerateBackupCodes: boolean; allowPasswordless: boolean };

export function useFactorSettings(load: boolean) {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    if (!load) return;
    const controller = new AbortController();
    fetch("/api/auth/two-factor/methods", { signal: controller.signal })
      .then(async response => {
        if (!response.ok) throw new Error();
        setSettings(await response.json());
      })
      .catch(() => { if (!controller.signal.aborted) setFailed(true); });
    return () => controller.abort();
  }, [load]);

  return { settings, failed };
}
