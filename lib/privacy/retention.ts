import { prisma } from "@/lib/db/client";

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * How long personal data is kept.
 *
 * - Raw webhook payloads contain commenter ids, names and comment text. They
 *   are only needed to retry or diagnose recent events, so they go after 30
 *   days. PENDING rows are kept: they may still be waiting to be processed.
 * - DM logs keep commenterId (needed to avoid double-DMing someone), but the
 *   display name and the comment text are cleared after 180 days. Status,
 *   ids and timestamps stay, so the stats and dedupe logic are unaffected.
 */
export const WEBHOOK_EVENT_RETENTION_DAYS = 30;
export const DM_PERSONAL_DATA_RETENTION_DAYS = 180;

type RetentionDb = Pick<typeof prisma, "webhookEvent" | "dmLog">;

export async function applyPersonalDataRetention(
  now: Date = new Date(),
  db: RetentionDb = prisma
) {
  const webhookCutoff = new Date(now.getTime() - WEBHOOK_EVENT_RETENTION_DAYS * DAY_MS);
  const dmCutoff = new Date(now.getTime() - DM_PERSONAL_DATA_RETENTION_DAYS * DAY_MS);

  const webhooks = await db.webhookEvent.deleteMany({
    where: { createdAt: { lt: webhookCutoff }, status: { not: "PENDING" } },
  });

  const dmLogs = await db.dmLog.updateMany({
    where: {
      createdAt: { lt: dmCutoff },
      OR: [{ commenterName: { not: null } }, { commentText: { not: "" } }],
    },
    data: { commenterName: null, commentText: "" },
  });

  return {
    webhookEventsDeleted: webhooks.count,
    dmLogsRedacted: dmLogs.count,
  };
}
