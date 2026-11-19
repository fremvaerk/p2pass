// Small fakes of the Chrome objects that the background uses, for the unit tests.

/** A fake of a native `chrome.runtime.Port`. As in Chrome, `disconnect()` does not fire
 * `onDisconnect` on this side; `drop()` is a close by the other end. `receive` delivers a frame
 * also after a close, so that a test can check that the background ignores an old port. */
export class FakePort {
  sent: any[] = [];
  disconnected = false;
  onPost: ((message: any) => void) | null = null;
  messageFns: ((message: any, port: FakePort) => void)[] = [];
  disconnectFns: ((port: FakePort) => void)[] = [];
  onMessage = { addListener: (fn: (message: any, port: FakePort) => void) => this.messageFns.push(fn) };
  onDisconnect = { addListener: (fn: (port: FakePort) => void) => this.disconnectFns.push(fn) };

  postMessage(message: any) {
    if (this.disconnected) {
      throw new Error("Attempting to use a disconnected port object");
    }
    // A copy, as Chrome serializes the message.
    this.sent.push(JSON.parse(JSON.stringify(message)));
    this.onPost?.(message);
  }

  disconnect() {
    this.disconnected = true;
  }

  /** A frame of the desktop. */
  receive(message: any) {
    for (const fn of this.messageFns) {
      fn(message, this);
    }
  }

  /** The other end closes. */
  drop() {
    if (this.disconnected) {
      return;
    }
    this.disconnected = true;
    for (const fn of this.disconnectFns) {
      fn(this);
    }
  }
}

/** A `connect` function that makes a new `FakePort` for each call; `onPost` sees each message. */
export function fakeConnect(onPost?: (port: FakePort, message: any) => void) {
  const ports: FakePort[] = [];
  const connect = () => {
    const port = new FakePort();
    if (onPost !== undefined) {
      port.onPost = (message) => onPost(port, message);
    }
    ports.push(port);
    return port;
  };
  return { ports, connect };
}

/** Installs a fake `chrome.storage.local` as `globalThis.chrome`. `log` lists the calls in order;
 * `setAccessLevel` completes one timer tick later and logs `setAccessLevel done` then. */
export function installStorage(initial: Record<string, unknown> = {}) {
  const items: Record<string, unknown> = { ...initial };
  const log: any[] = [];
  const local = {
    async setAccessLevel(options: any) {
      log.push(["setAccessLevel", options]);
      await new Promise((resolve) => setTimeout(resolve, 1));
      log.push(["setAccessLevel done"]);
    },
    async get(keys: string | string[]) {
      log.push(["get", keys]);
      const found: Record<string, unknown> = {};
      for (const key of typeof keys === "string" ? [keys] : keys) {
        if (Object.hasOwn(items, key)) {
          found[key] = items[key];
        }
      }
      return found;
    },
    async set(values: Record<string, unknown>) {
      log.push(["set", Object.keys(values)]);
      Object.assign(items, values);
    },
    async remove(keys: string | string[]) {
      log.push(["remove", keys]);
      for (const key of typeof keys === "string" ? [keys] : keys) {
        delete items[key];
      }
    },
  };
  (globalThis as any).chrome = { storage: { local } };
  return { items, log };
}

/** Waits until the timers and promises that are due now have run. */
export function settle(ms = 20) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
