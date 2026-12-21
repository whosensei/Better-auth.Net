const actions: Record<string, string> = {
  "sign-in/username": "sign_in_username",
  "sign-in/email": "sign_in",
  "sign-up/email": "sign_up",
  "request-password-reset": "password_reset",
};

type Google = {
  ready(callback: () => void): void;
  execute(key: string, options: { action: string }): Promise<string>;
};

let loading: Promise<Google> | undefined;

function load(key: string) {
  return loading ??= new Promise<Google>((resolve, reject) => {
    const script = document.createElement("script");
    script.src = "https://www.google.com/recaptcha/api.js?render=" + encodeURIComponent(key);
    script.onload = () => {
      const api = (window as Window & { grecaptcha?: Google }).grecaptcha;
      if (!api) reject(new Error("reCAPTCHA unavailable"));
      else api.ready(() => resolve(api));
    };
    script.onerror = reject;
    document.head.appendChild(script);
  });
}

export async function credentialHeaders(route: string) {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  const key = process.env.NEXT_PUBLIC_RECAPTCHA_SITE_KEY;
  const action = actions[route];
  if (!key || !action) return headers;
  let timer: number | undefined;
  try {
    headers["x-captcha-response"] = await Promise.race([
      load(key).then(api => api.execute(key, { action })),
      new Promise<never>((_, reject) => { timer = window.setTimeout(reject, 15000); }),
    ]);
    return headers;
  } catch {
    loading = undefined;
    throw new Error("reCAPTCHA unavailable");
  } finally {
    window.clearTimeout(timer);
  }
}
