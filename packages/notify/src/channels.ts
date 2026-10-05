import { z } from "zod";
import { channelAad, open } from "./box.ts";

export const CHANNEL_TYPES = ["email", "telegram", "discord", "slack", "webhook"] as const;
export type ChannelType = (typeof CHANNEL_TYPES)[number];

const https = (hosts?: RegExp) =>
  z
    .string()
    .trim()
    .max(512)
    .url()
    .refine((u) => {
      try {
        const url = new URL(u);
        return (
          url.protocol === "https:" &&
          !url.username &&
          !url.password &&
          !url.port &&
          (!hosts || hosts.test(url.hostname + url.pathname))
        );
      } catch {
        return false;
      }
    }, "Use the full https:// address from the service");

/** What a person enters when adding a channel. */
export const channelInput = {
  email: z.object({ to: z.email().max(254) }).strict(),
  telegram: z
    .object({
      chatId: z
        .string()
        .trim()
        .regex(/^-?\d{1,20}$/, "Telegram chat ids are numbers"),
    })
    .strict(),
  discord: z.object({ url: https(/^(discord|discordapp)\.com\/api\/webhooks\//) }).strict(),
  slack: z.object({ url: https(/^hooks\.slack\.com\/services\//) }).strict(),
  webhook: z.object({ url: https() }).strict(),
} as const;

export type ChannelConfig =
  | { type: "email"; to: string }
  | { type: "telegram"; chatId: string }
  | { type: "discord"; url: string }
  | { type: "slack"; url: string }
  | { type: "webhook"; url: string; secret: string };

/** A label safe to show back: never the secret, never the full webhook path. */
export function describeTarget(c: ChannelConfig): string {
  switch (c.type) {
    case "email":
      return c.to;
    case "telegram":
      return `chat ${c.chatId}`;
    default:
      return new URL(c.url).hostname;
  }
}

/** A stored channel row: its settings are sealed under its org and channel ids. */
export interface SealedChannel {
  id: string;
  orgId: string;
  type: ChannelType;
  configEncrypted: string;
}

/** Opens a stored channel's settings. Throws if they were tampered with or moved. */
export async function openChannel(secret: string, row: SealedChannel): Promise<ChannelConfig> {
  const plain = await open(secret, channelAad(row.orgId, row.id), row.configEncrypted);
  return { type: row.type, ...(JSON.parse(plain) as object) } as ChannelConfig;
}
