import { safeEqual } from "./safe-compare";

/**
 * Secret that authorizes Vercel Cron calls. CRON_SECRET is preferred; the
 * NEXTAUTH_SECRET fallback keeps existing deployments working, but it should
 * be a different value so that a leaked cron secret cannot forge sessions.
 *
 * Returns null when neither is set. The old check compared against the literal
 * string "Bearer undefined" in that case, so an unconfigured deployment let any
 * caller who sent that header run the cron jobs.
 */
export function getCronSecret(): string | null {
  const secret = process.env.CRON_SECRET || process.env.NEXTAUTH_SECRET || "";
  return secret.length > 0 ? secret : null;
}

export function isAuthorizedCronRequest(request: Request): boolean {
  const secret = getCronSecret();
  if (!secret) return false;
  const header = request.headers.get("authorization") ?? "";
  return safeEqual(header, `Bearer ${secret}`);
}
