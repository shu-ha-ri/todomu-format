/**
 * Limits (6-relay.md §6.11). The first group shows in encodings and in
 * what a client checks; `RELAY_DEFAULTS` are Todomu's relay's defaults,
 * which a client MUST NOT rely on: the relay's answer is the authority.
 */

export const LIMITS = {
  /** `BODY_V1`. */
  bodyVersion: 1,
  /** `RECEIVED_V1`. */
  receivedVersion: 1,
  /** A client refuses a challenge asking for more proof of work. */
  powMaxBits: 32,
  /** A chunk: 1 MiB of file plus 17 bytes. */
  maxChunk: 1_048_593,
  maxChunkHashes: 1024,
  maxPairingBlob: 4096,
  maxHelpBlob: 256,
  maxHelpParts: 8,
  maxHelpPartsTotal: 100_000,
  maxPushToken: 512,
  maxSealedInvite: 4096,
  maxSnapshotEntry: 16 * 1024 * 1024,
  maxWebPushEndpoint: 1024,
  maxWebPushEntries: 64,
  /** 1,024 bytes padded, then sealed. */
  webPushPayload: 1126,
  /** 15 days. */
  webPushAheadMinutes: 15 * 24 * 60,
  /** A chunk stays 14 days from its latest upload. */
  fileStayMs: 14 * 24 * 3_600_000,
  /** A helper part stays 7 days. */
  helpStayMs: 7 * 24 * 3_600_000,
} as const;

/** Todomu's relay's defaults (§6.3, §6.5, §6.11). */
export const RELAY_DEFAULTS = {
  sessionTtlMs: 24 * 3_600_000,
  challengeTtlMs: 2 * 60_000,
  registerPowBits: 20,
  linkPowBits: 16,
  maxBatch: 500,
  maxEntryBytes: 256 * 1024,
  maxSnapshotBytes: 16 * 1024 * 1024,
  maxFetch: 1000,
  maxListEntries: 250_000,
  maxListBytes: 64 * 1024 * 1024,
  compactAtEntries: 125_000,
  compactAtBytes: 32 * 1024 * 1024,
  maxListsPerUser: 1000,
  maxWatch: 2000,
  maxListFileBytes: 1_000_000_000,
  /** A whole request body. */
  maxBody: 34 * 1024 * 1024,
} as const;

/** What the reference client does (§6.3 Sessions, §6.5). */
export const CLIENT_DEFAULTS = {
  /** It logs in again this long before the session ends. */
  renewBeforeMs: 5 * 60_000,
  /** It fetches this many entries at a time. */
  fetchLimit: 500,
  /** It sends at most this many entries per append. */
  appendBatch: 200,
} as const;
