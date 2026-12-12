import { beforeEach, describe, expect, it, vi } from "vitest";

const { mockPrisma } = vi.hoisted(() => ({
  mockPrisma: {
    webhookEvent: { deleteMany: vi.fn() },
    dmLog: { updateMany: vi.fn() },
  },
}));

vi.mock("@/lib/db/client", () => ({ prisma: mockPrisma }));

import { safeEqual } from "@/lib/security/safe-compare";
import { getCronSecret, isAuthorizedCronRequest } from "@/lib/security/cron-auth";
import { httpUrlSchema, isHttpUrl } from "@/lib/security/http-url";
import { applyPersonalDataRetention } from "@/lib/privacy/retention";
import { verifyWebhookSignature } from "@/lib/meta/webhook";
import { createHmac } from "node:crypto";

const ORIGINAL_ENV = { ...process.env };

beforeEach(() => {
  vi.clearAllMocks();
  process.env = { ...ORIGINAL_ENV };
});

describe("safeEqual", () => {
  it("accepts equal strings and rejects different or differently sized ones", () => {
    expect(safeEqual("abc", "abc")).toBe(true);
    expect(safeEqual("abc", "abd")).toBe(false);
    expect(safeEqual("abc", "abcd")).toBe(false);
    expect(safeEqual("", "")).toBe(true);
  });
});

describe("cron authorization", () => {
  const request = (auth?: string) =>
    new Request("https://example.test/api/cron/x", {
      headers: auth === undefined ? {} : { authorization: auth },
    });

  it("accepts the bearer CRON_SECRET", () => {
    process.env.CRON_SECRET = "cron-secret-value";
    expect(isAuthorizedCronRequest(request("Bearer cron-secret-value"))).toBe(true);
  });

  it("falls back to NEXTAUTH_SECRET when CRON_SECRET is not set", () => {
    delete process.env.CRON_SECRET;
    process.env.NEXTAUTH_SECRET = "nextauth-secret-value";
    expect(getCronSecret()).toBe("nextauth-secret-value");
    expect(isAuthorizedCronRequest(request("Bearer nextauth-secret-value"))).toBe(true);
  });

  it("fails closed when no secret is configured, even for the literal 'Bearer undefined'", () => {
    delete process.env.CRON_SECRET;
    delete process.env.NEXTAUTH_SECRET;
    expect(getCronSecret()).toBeNull();
    expect(isAuthorizedCronRequest(request("Bearer undefined"))).toBe(false);
    expect(isAuthorizedCronRequest(request())).toBe(false);
  });

  it("rejects a missing or wrong bearer", () => {
    process.env.CRON_SECRET = "cron-secret-value";
    expect(isAuthorizedCronRequest(request())).toBe(false);
    expect(isAuthorizedCronRequest(request("Bearer wrong"))).toBe(false);
    expect(isAuthorizedCronRequest(request("cron-secret-value"))).toBe(false);
  });
});

describe("http URL validation", () => {
  it("accepts http and https only", () => {
    expect(isHttpUrl("https://lactac.example/offer")).toBe(true);
    expect(isHttpUrl("http://example.com")).toBe(true);
    expect(isHttpUrl("javascript:alert(1)")).toBe(false);
    expect(isHttpUrl("data:text/html,<script>alert(1)</script>")).toBe(false);
    expect(isHttpUrl("file:///etc/passwd")).toBe(false);
    expect(isHttpUrl("not a url")).toBe(false);
  });

  it("rejects dangerous schemes in campaign input schemas", () => {
    expect(httpUrlSchema.safeParse("javascript:alert(1)").success).toBe(false);
    expect(httpUrlSchema.safeParse("https://example.com").success).toBe(true);
    expect(httpUrlSchema.safeParse(`https://example.com/${"a".repeat(2100)}`).success).toBe(false);
  });
});

describe("webhook signature", () => {
  it("accepts a correct X-Hub-Signature-256 and rejects a tampered body", () => {
    process.env.FACEBOOK_APP_SECRET = "app-secret";
    const body = '{"object":"instagram"}';
    const signature = "sha256=" + createHmac("sha256", "app-secret").update(body).digest("hex");
    expect(verifyWebhookSignature(body, signature)).toBe(true);
    expect(verifyWebhookSignature(body + " ", signature)).toBe(false);
    expect(verifyWebhookSignature(body, null)).toBe(false);
  });
});

describe("personal data retention", () => {
  it("deletes old non-pending webhook events and clears personal fields of old DM logs", async () => {
    mockPrisma.webhookEvent.deleteMany.mockResolvedValue({ count: 4 });
    mockPrisma.dmLog.updateMany.mockResolvedValue({ count: 7 });
    const now = new Date("2026-12-12T00:00:00Z");

    const result = await applyPersonalDataRetention(now, mockPrisma as never);

    expect(result).toEqual({ webhookEventsDeleted: 4, dmLogsRedacted: 7 });
    const webhookWhere = mockPrisma.webhookEvent.deleteMany.mock.calls[0][0].where;
    expect(webhookWhere.createdAt.lt).toEqual(new Date("2026-11-12T00:00:00Z"));
    expect(webhookWhere.status).toEqual({ not: "PENDING" });

    const dmCall = mockPrisma.dmLog.updateMany.mock.calls[0][0];
    expect(dmCall.where.createdAt.lt.getTime()).toBe(now.getTime() - 180 * 86400000);
    expect(dmCall.data).toEqual({ commenterName: null, commentText: "" });
  });
});

describe("sign-in rate limit", () => {
  it("counts per window and reports when the limit is exceeded", async () => {
    const incr = vi.fn();
    const expire = vi.fn().mockResolvedValue(1);
    vi.doMock("@/lib/queue/client", () => ({ getRedisConnection: () => ({ incr, expire }) }));
    const { isRateLimited } = await import("@/lib/security/rate-limit");

    incr.mockResolvedValueOnce(1);
    expect(await isRateLimited("signin:1.2.3.4", 10, 900)).toBe(false);
    expect(expire).toHaveBeenCalledWith("rl:signin:1.2.3.4", 900);

    incr.mockResolvedValueOnce(11);
    expect(await isRateLimited("signin:1.2.3.4", 10, 900)).toBe(true);
    vi.doUnmock("@/lib/queue/client");
  });

  it("fails open when Redis errors", async () => {
    vi.resetModules();
    vi.doMock("@/lib/queue/client", () => ({
      getRedisConnection: () => ({
        incr: () => Promise.reject(new Error("down")),
        expire: vi.fn(),
      }),
    }));
    const { isRateLimited } = await import("@/lib/security/rate-limit");
    expect(await isRateLimited("signin:x", 10, 900)).toBe(false);
    vi.doUnmock("@/lib/queue/client");
  });
});
