import "@testing-library/jest-dom/vitest";
import { afterAll, afterEach, vi } from "vitest";
import { cleanup } from "@testing-library/react";
import { noteViolations, takeViolations } from "./mock-api";
import { eventViolations } from "./contract";
import { session } from "@/api/session";
// Not api/http.ts: its client takes the Request class below when it is first imported.
import { resetPageDataset } from "@/api/dataset";

function polyfill(target: object, key: PropertyKey, value: unknown) {
  if (Reflect.get(target, key) === undefined) Reflect.set(target, key, value);
}

// jsdom 31 supplies Blob/File reading APIs; Vitest 5 adapts them for Node's Request.
// Keep those constructors intact so Vitest can recognize their underlying bytes.
// jsdom still lacks stream(), which the import reader uses.
polyfill(Blob.prototype, "stream", function (this: Blob) {
  return new ReadableStream<Uint8Array<ArrayBuffer>>({
    start: async (controller) => {
      controller.enqueue(new Uint8Array(await this.arrayBuffer()));
      controller.close();
    },
  });
});

// The routers the file's tests rendered settle before its environment goes (test/render.tsx).
afterAll(async () => {
  const routers = (globalThis as { __picketTestRouters?: { routers: Set<{ state: { status: string } }> } }).__picketTestRouters?.routers;
  if (!routers) return;
  // At most 2 s: a router that never settles doesn't hold the file up.
  await vi
    .waitFor(
      () => {
        if ([...routers].some((r) => r.state.status !== "idle")) throw new Error("a router is still loading");
      },
      { timeout: 2000, interval: 20 },
    )
    .catch(() => undefined);
  routers.clear();
});

afterEach(() => {
  cleanup();
  // The sign-in state is the page's, module-wide: each test starts signed in.
  session.set("ok");
  // The dataset the page read is module-wide too: each test's page reads its own.
  resetPageDataset();
  const refused = takeViolations();
  if (refused.length) throw new Error(`The UI sent requests core would refuse (test/contract.ts):\n${[...new Set(refused)].join("\n")}`);
});

// Node's fetch Request needs absolute URLs and rejects jsdom's AbortSignal; the UI uses relative
// URLs (same origin). Resolve URLs the way a browser would and leave cancellation out of tests.
const NativeRequest = globalThis.Request;
class BrowserLikeRequest extends NativeRequest {
  constructor(input: RequestInfo | URL, init?: RequestInit) {
    if (typeof input === "string" && input.startsWith("/")) input = new URL(input, window.location.origin).toString();
    if (init?.signal) {
      const { signal: _drop, ...rest } = init;
      init = rest;
    }
    super(input, init);
  }
}
globalThis.Request = BrowserLikeRequest;

// A WebSocket that never connects; tests drive it through FakeWebSocket.instances.
export class FakeWebSocket {
  static instances: FakeWebSocket[] = [];
  url: string;
  readyState = 0;
  onopen: (() => void) | null = null;
  onmessage: ((m: { data: unknown }) => void) | null = null;
  /** Called without an event for a plain close; with `{ code }` for core's close codes. */
  onclose: ((e?: { code: number }) => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(url: string) {
    this.url = url;
    FakeWebSocket.instances.push(this);
  }
  close() {
    this.readyState = 3;
  }
  send() {}
  open() {
    this.readyState = 1;
    this.onopen?.();
  }
  /** Delivers a frame; one core wouldn't send in that shape fails the test (test/contract.ts `eventViolations`). */
  emit(data: unknown) {
    if (typeof data !== "string") noteViolations(eventViolations(data));
    this.onmessage?.({ data: typeof data === "string" ? data : JSON.stringify(data) });
  }
}
globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket;

// jsdom lacks these browser APIs that Radix, Recharts and CodeMirror use.
class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}
polyfill(globalThis, "ResizeObserver", ResizeObserverStub);
polyfill(window, "matchMedia", (query: string) => ({
  matches: false,
  media: query,
  onchange: null,
  addEventListener: () => {},
  removeEventListener: () => {},
  addListener: () => {},
  removeListener: () => {},
  dispatchEvent: () => false,
}));
polyfill(Element.prototype, "scrollIntoView", vi.fn());
polyfill(Element.prototype, "hasPointerCapture", () => false);
polyfill(Element.prototype, "releasePointerCapture", () => {});
polyfill(Element.prototype, "setPointerCapture", () => {});
const rect = () => ({ x: 0, y: 0, top: 0, left: 0, bottom: 0, right: 0, width: 0, height: 0, toJSON: () => ({}) }) as DOMRect;
polyfill(Range.prototype, "getBoundingClientRect", rect);
polyfill(Range.prototype, "getClientRects", () => ({ length: 0, item: () => null, [Symbol.iterator]: [][Symbol.iterator] }));
polyfill(document, "elementFromPoint", () => null);
