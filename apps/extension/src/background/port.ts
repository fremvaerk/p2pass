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

export type PortErrorReason = "Disconnected" | "Stale" | "TooLarge";

/** The longest frame that the desktop takes, in bytes of UTF-8 JSON (design §4.2, §5). */
export const MAX_FRAME = 1_048_576;
const encoder = new TextEncoder();

/** Why a request has no answer: the port closed before the answer (`Disconnected`), the answer
 * came in a later epoch (`Stale`), or the request was not sent because its frame would pass
 * `MAX_FRAME` (`TooLarge`; the desktop would close the connection). */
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
  /** The number of `Locked` and `Unlocked` pushes at the send. */
  lockPushes: number;
};

export class HostPort {
  #connect: () => chrome.runtime.Port;
  #port: chrome.runtime.Port | null = null;
  #nextId = 1;
  #waiting = new Map<number, Waiting>();
  #epoch = 0;
  #locked: boolean | null = null;
  /** The number of `Locked` and `Unlocked` pushes so far: an answer to a request sent before the
   * latest of them does not change `#locked`, because the desktop made it before that push. */
  #lockPushes = 0;
  #pushFns: ((push: Push) => void)[] = [];
  #closeFns: (() => void)[] = [];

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
   * `Locked`/`Unlocked` push; `null` before the first and after a close. An answer to a request
   * that was sent before the latest push does not change it (the push is newer). Never opens the
   * port. */
  get locked(): boolean | null {
    return this.#locked;
  }

  /** `fn` gets each push, after the epoch and `locked` changed for it. */
  onPush(fn: (push: Push) => void): void {
    this.#pushFns.push(fn);
  }

  /** `fn` runs at each close, whatever closed the port: the other end, a frame that did not
   * parse, a `ProtocolError`, a failed send or `close()`. */
  onClose(fn: () => void): void {
    this.#closeFns.push(fn);
  }

  /** Sends `message` (the port opens if it is closed) and waits for its answer. Rejects with a
   * `PortError` when the port closes first, when the answer is stale, or at once when the frame
   * would be too large (then nothing is sent and the port does not open). */
  request(message: Outgoing): Promise<Answer> {
    const request_id = this.#nextId;
    const frame = { ...message, request_id };
    if (encoder.encode(JSON.stringify(frame)).length > MAX_FRAME) {
      return Promise.reject(new PortError("TooLarge"));
    }
    let port = this.#port;
    if (port === null) {
      try {
        port = this.#open();
      } catch {
        return Promise.reject(new PortError("Disconnected"));
      }
    }
    this.#nextId += 1;
    const epoch = message.type === "Pair" ? null : this.#epoch;
    const answer = new Promise<Answer>((resolve, reject) => {
      this.#waiting.set(request_id, { resolve, reject, epoch, lockPushes: this.#lockPushes });
    });
    try {
      port.postMessage(frame);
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
    for (const fn of this.#closeFns) {
      fn();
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
        if (request.lockPushes === this.#lockPushes) {
          if (message.type === "Status") {
            this.#locked = message.locked;
          } else if (message.type === "Locked") {
            this.#locked = true;
          }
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
        this.#lockPushes += 1;
        this.#epoch += 1;
        break;
      case "Unlocked":
        this.#locked = false;
        this.#lockPushes += 1;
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
