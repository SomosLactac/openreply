import { timingSafeEqual } from "node:crypto";

/**
 * Constant-time string comparison for secrets (cron bearer tokens, webhook
 * verify token). A plain `===` leaks, byte by byte, how much of a guess was
 * right through response timing.
 */
export function safeEqual(actual: string, expected: string): boolean {
  const left = Buffer.from(actual, "utf8");
  const right = Buffer.from(expected, "utf8");
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}
