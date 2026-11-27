export function displayRisk(result) {
  return result.risk_level;
}

export function displayError(error) {
  const messages = {
    auth: "Sign in to NurtureShield to check links with NurtureShield.",
    forbidden: "This check isn’t available for your account. Please try again or contact support.",
    network: "We couldn’t reach NurtureShield. Please try again shortly.",
    service: "NurtureShield is temporarily unavailable. Please try again shortly.",
    response: "We couldn’t read this result. Please try again.",
    timeout: "This check is taking longer than expected. Please try again.",
    rate: "You’ve made several checks. Please wait a moment and try again.",
    expired: "This check has expired. Please check the link again.",
  };
  if (messages[error?.code]) return messages[error.code];
  if (error?.code === "validation") return "Paste a valid web address to check.";
  return "We couldn’t complete this check. Please try again.";
}
