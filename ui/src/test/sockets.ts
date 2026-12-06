import { expect } from "vitest";
import { act, waitFor } from "@testing-library/react";

/** The WebSocket test/setup.ts installs (`FakeWebSocket`): one per socket the page opened. */
export interface FakeSocket {
  open(): void;
  emit(data: unknown): void;
  onclose: (() => void) | null;
}

/** Every socket the page opened, oldest first. */
export const sockets = () => (globalThis.WebSocket as unknown as { instances: FakeSocket[] }).instances;
/** The page's newest socket. */
export const socket = () => sockets().at(-1)!;
/** Opens the page's newest socket. */
export const openSocket = () => act(() => socket().open());
export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * Core restarts: the socket closes, `meanwhile` runs while it is down, and the page opens a new one
 * (after its 1 s backoff), which opens.
 */
export async function reconnect(meanwhile: () => void = () => {}) {
  const n = sockets().length;
  act(() => socket().onclose?.());
  meanwhile();
  await waitFor(() => expect(sockets()).toHaveLength(n + 1), { timeout: 8000 });
  openSocket();
}
