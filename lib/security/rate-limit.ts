import { getRedisConnection } from "@/lib/queue/client";

/**
 * Fixed-window counter in Redis. Returns true when the caller is over the
 * limit. If Redis is unreachable it returns false: a Redis outage should not
 * lock every user out of sign-in, and the request is still subject to the
 * other protections.
 */
const REDIS_TIMEOUT_MS = 1500;

export async function isRateLimited(
  key: string,
  limit: number,
  windowSeconds: number
): Promise<boolean> {
  try {
    const redis = getRedisConnection();
    // ioredis queues commands while disconnected, so without a timeout a dead
    // Redis would hold the request open instead of failing.
    const check = (async () => {
      const count = await redis.incr(`rl:${key}`);
      if (count === 1) {
        await redis.expire(`rl:${key}`, windowSeconds);
      }
      return count > limit;
    })();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error("Redis timeout")), REDIS_TIMEOUT_MS);
    });
    try {
      return await Promise.race([check, timeout]);
    } finally {
      clearTimeout(timer);
    }
  } catch (error) {
    console.warn(
      "[rate-limit] Redis unavailable, allowing request:",
      error instanceof Error ? error.message : "unknown error"
    );
    return false;
  }
}

/** Client IP as set by the Vercel edge (first hop of x-forwarded-for). */
export function getClientIp(request: Request): string {
  const forwarded = request.headers.get("x-forwarded-for");
  return forwarded?.split(",")[0]?.trim() || "unknown";
}
