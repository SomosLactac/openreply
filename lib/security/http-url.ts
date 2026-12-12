import { z } from "zod";

/**
 * True only for absolute http and https URLs. Campaign links end up in a
 * redirect and in a DM, so `javascript:`, `data:`, `file:` and similar schemes
 * must never be accepted, even though `new URL()` parses them.
 */
export function isHttpUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return url.protocol === "http:" || url.protocol === "https:";
  } catch {
    return false;
  }
}

export const httpUrlSchema = z
  .string()
  .max(2048)
  .refine(isHttpUrl, { message: "Only http and https links are allowed" });
