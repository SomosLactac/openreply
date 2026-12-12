/**
 * NextAuth.js v5 — Auth Route Handler
 *
 * Uses the shared auth config from lib/auth.ts
 */

import { NextRequest, NextResponse } from "next/server";
import { handlers } from "@/lib/auth";
import { getClientIp, isRateLimited } from "@/lib/security/rate-limit";

export const { GET } = handlers;

// Each POST to a sign-in path sends a magic link (an email, billed by the mail
// provider). Without a limit, one client can use this endpoint to flood an
// inbox or run up the mail bill. 10 requests per IP per 15 minutes is far above
// what a person needs to sign in.
const SIGN_IN_LIMIT = 10;
const SIGN_IN_WINDOW_SECONDS = 15 * 60;

export async function POST(request: NextRequest) {
  const isSignIn = request.nextUrl.pathname.startsWith("/api/auth/signin");
  if (isSignIn && (await isRateLimited(`signin:${getClientIp(request)}`, SIGN_IN_LIMIT, SIGN_IN_WINDOW_SECONDS))) {
    return NextResponse.json(
      { error: "Too many sign-in requests. Try again in a few minutes." },
      { status: 429, headers: { "Retry-After": String(SIGN_IN_WINDOW_SECONDS) } }
    );
  }
  return handlers.POST(request);
}
