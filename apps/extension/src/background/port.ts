// The native messaging port to p2pass (design 2026-11-19 §5, §6.1 "Stale answers", §7.5). It
// opens only at a request; after a close, only the next request opens it again. Each request gets
// a `request_id` and waits for the answer with that id.
//
// The epoch grows on the pushes `Locked`, `AclChanged`, `Unpaired` and on a close. An answer to a
// request of an older epoch is dropped: the request rejects with `Stale` (a `Credential` is then
// never delivered). One exception: the answer to `Pair`. It does not depend on the access state,
// and its `Paired` carries the token of a client that the desktop made after the user's Allow; if
// it were dropped, nobody would hold that token.

import { type Answer, type Push, type Request, parseInbound } from "../shared/protocol.ts";

/** A request without its `request_id`, which the port assigns. `Cancel` gets no answer, so it is
 * not a request here. */
export type Outgoing = WithoutId<Exclude<Request, { type: "Cancel" }>>;

type WithoutId<R> = R extends unknown ? Omit<R, "request_id"> : never;

export type PortErrorReason = "Disconnected" | "Stale";

/** Why a request has no answer: the port closed before the answer (`Disconnected`), or the answer
 * came in a later epoch (`Stale`). */
export class PortError extends Error {
  readonly reason: PortErrorReason;

  constructor(reason: PortErrorReason) {
    super(reason);
    this.name = "PortError";
    this.reason = reason;
  }
}

type Waiting = {
  resolve: (answer: Answer) => void;
  reject: (error: PortError) => void;
  /** The epoch at the send; `null` for a `Pair`, whose answer is never stale. */
  epoch: number | null;
};

export class HostPort {
  #connect: () => chrome.runtime.Port;
  #port: chrome.runtime.Port | null = null;
  #nextId = 1;
  #waiting = new Map<number, Waiting>();
  #epoch = 0;
  #locked: boolean | null = null;
  #pushFns: ((push: Push) => void)[] = [];

  constructor(connect: () => chrome.runtime.Port) {
    this.#connect = connect;
  }

  /** Increases on the pushes `Locked`, `AclChanged`, `Unpaired` and on a close. */
  get epoch(): number {
    return this.#epoch;
  }

  /** Whether the port is open. Never opens it. */
  get isOpen(): boolean {
    return this.#port !== null;
  }

  /** Whether p2pass is locked, from the latest `Status` answer, `Locked` answer and
   * `Locked`/`Unlocked` push; `null` before the first and after a close. Never opens the port. */
  get locked(): boolean | null {
    return this.#locked;
  }

  /** `fn` gets each push, after the epoch and `locked` changed for it. */
  onPush(fn: (push: Push) => void): void {
    this.#pushFns.push(fn);
  }

  /** Sends `message` (the port opens if it is closed) and waits for its answer. Rejects with a
   * `PortError` when the port closes first, or when the answer is stale. */
  request(message: Outgoing): Promise<Answer> {
    let port = this.#port;
    if (port === null) {
      try {
        port = this.#open();
      } catch {
        return Promise.reject(new PortError("Disconnected"));
      }
    }
    const request_id = this.#nextId++;
    const epoch = message.type === "Pair" ? null : this.#epoch;
    const answer = new Promise<Answer>((resolve, reject) => {
      this.#waiting.set(request_id, { resolve, reject, epoch });
    });
    try {
      port.postMessage({ ...message, request_id });
    } catch {
      // The port is gone, and its onDisconnect has not come yet.
      this.close();
    }
    return answer;
  }

  /** Closes the port: every open request rejects with `Disconnected`. */
  close(): void {
    const port = this.#port;
    if (port === null) {
      return;
    }
    this.#port = null;
    this.#epoch += 1;
    this.#locked = null;
    // Chrome does not fire onDisconnect on the side that disconnects.
    port.disconnect();
    const waiting = [...this.#waiting.values()];
    this.#waiting.clear();
    for (const request of waiting) {
      request.reject(new PortError("Disconnected"));
    }
  }

  #open(): chrome.runtime.Port {
    const port = this.#connect();
    port.onMessage.addListener((value: unknown) => {
      if (port === this.#port) {
        this.#receive(value);
      }
    });
    port.onDisconnect.addListener(() => {
      if (port === this.#port) {
        this.close();
      }
    });
    this.#port = port;
    return port;
  }

  #receive(value: unknown): void {
    const message = parseInbound(value);
    if (message === null) {
      // A message that is not one of the desktop's: the connection closes (design §5).
      this.close();
      return;
    }
    if (!("request_id" in message)) {
      if (message.type === "ProtocolError") {
        // The desktop closes the connection after it.
        this.close();
      } else {
        this.#push(message);
      }
      return;
    }
    const request = this.#waiting.get(message.request_id);
    if (request !== undefined) {
      this.#waiting.delete(message.request_id);
      if (request.epoch !== null && request.epoch !== this.#epoch) {
        request.reject(new PortError("Stale"));
      } else {
        if (message.type === "Status") {
          this.#locked = message.locked;
        } else if (message.type === "Locked") {
          this.#locked = true;
        }
        request.resolve(message);
      }
    }
    if (message.type === "ProtocolError") {
      // The desktop closes the connection after it; no request goes on it any more.
      this.close();
    }
  }

  #push(push: Push): void {
    switch (push.type) {
      case "Locked":
        this.#locked = true;
        this.#epoch += 1;
        break;
      case "Unlocked":
        this.#locked = false;
        break;
      case "AclChanged":
      case "Unpaired":
        this.#epoch += 1;
        break;
    }
    for (const fn of this.#pushFns) {
      fn(push);
    }
  }
}
