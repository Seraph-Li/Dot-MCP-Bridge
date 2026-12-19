import type { Buffer } from 'node:buffer';

export type MessageKind = 'reply' | 'progress' | 'attention' | 'complete' | 'error';

export interface DotMessage {
  kind: MessageKind;
  text: string;
  /** For a reply, equals the messageId returned by send(). */
  eventId: string;
}

export interface BridgeOptions {
  /** HTTPS origin, e.g. https://memo.example.org, without a trailing slash. */
  origin: string;
  /** Existing absolute local directory dedicated to this owner and app. */
  dir: string;
  /** 32 random bytes. The caller is responsible for protecting and reloading this key. */
  key: Buffer;
  /** Port on 127.0.0.1, default 0 (let the OS select a port). */
  port?: number;
  /** Lowercase prefix for the event and tool names. Defaults to dot. */
  namespace?: string;
  /** Default false. Enable only with user consent. */
  allowNotifications?: boolean;
  /** Throw to reject a delivery. Observe signal before committing asynchronous work. */
  onMessage: (message: DotMessage, context: { signal: AbortSignal }) => void | Promise<void>;
}

export interface DeliveryResult {
  status: 'accepted' | 'offline' | 'invalid' | 'duplicate' | 'expired' | 'unconfirmed';
  messageId: string | null;
}

export interface BridgeStatus {
  authorized: boolean;
  subscribed: boolean;
  /** ISO 8601 subscription expiration, or null without an active subscription. */
  expiresAt: string | null;
  closed: boolean;
}

export interface DotBridge {
  readonly port: number;
  readonly endpoint: string;
  readonly eventName: string;
  readonly toolName: string;
  /** Only display locally to the owner initiating OAuth. Never log. */
  readonly consentCode: string;
  status(): BridgeStatus;
  /** 'accepted' indicates transport acknowledgement. Replies arrive via onMessage. */
  send(text: string): Promise<DeliveryResult>;
  /** The first close call decides whether the local profile is revoked. */
  close(options?: { revoke?: boolean }): Promise<void>;
}

export function startBridge(options: BridgeOptions): Promise<DotBridge>;
