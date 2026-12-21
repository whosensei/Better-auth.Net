export async function securityMessage(response: Response, platform = false): Promise<string | null> {
  if (response.status === 429) {
    const seconds = Number(response.headers.get("retry-after"));
    return seconds > 0
      ? `Too many requests. Try again in ${seconds} seconds.`
      : "Too many requests. Wait before trying again.";
  }
  if (response.status !== 422 && response.status !== 400 && response.status !== 403 && response.status !== 503) return null;
  const body = await response.json().catch(() => null);
  switch (body?.code) {
    case "USERNAME_IS_ALREADY_TAKEN":
      return "This username is taken. Choose another.";
    case "INVALID_USERNAME":
    case "USERNAME_TOO_LONG":
    case "USERNAME_TOO_SHORT":
      return "Use 3–30 letters, numbers, dots or underscores for your username.";
    case "INVALID_DISPLAY_USERNAME":
      return "Check the display username.";
    case "USERNAME_IS_IMMUTABLE":
      return "Your username cannot be changed.";
    case "MISSING_RESPONSE":
    case "VERIFICATION_FAILED":
      return "The reCAPTCHA check failed. Please try again.";
    case "CAPTCHA_UNAVAILABLE":
      return "reCAPTCHA is temporarily unavailable. Please try again later.";
    case "PASSWORD_EXPIRED":
      return platform
        ? "Your administrator password has expired. Contact your platform operator."
        : "Your password has expired. Change it or use Forgot password? to reset it.";
    case "PASSWORD_REUSED":
      return "Choose a password different from your current password.";
    case "PASSWORD_COMPROMISED":
      return "Choose a different password. This one is commonly used or has appeared in a breach.";
    case "PASSWORD_CHECK_UNAVAILABLE":
      return "Password screening is temporarily unavailable. Try again later.";
    default:
      return null;
  }
}
