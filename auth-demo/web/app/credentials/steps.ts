export const steps = {
  recover: { title: "Forgot password?", route: "request-password-reset", button: "Send reset code" },
  reset: { title: "Reset password", route: "reset-password", button: "Reset password" },
  password: { title: "Change password", route: "change-password", button: "Save password" },
  verify: { title: "Verify email", route: "send-verification-email", button: "Send verification code" },
  confirm: { title: "Verify email", route: "verify-email", button: "Confirm email" },
  email: { title: "Change email", route: "change-email", button: "Send confirmation code" },
  switch: { title: "Confirm new email", route: "confirm-email-change", button: "Confirm new email" },
};

export type Step = keyof typeof steps;

export const nextStep: Partial<Record<Step, Step>> = {
  recover: "reset",
  verify: "confirm",
  email: "switch",
};
