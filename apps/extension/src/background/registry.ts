// The frames of a tab that have a login form (design 2026-11-19 §6.1). At each popup open the
// background probes the target tab again, so a service worker that stopped in between loses
// nothing. The frame data comes only from the sender of a `RegisterFrame` (Chrome sets it), never
// from a message's content.

import type { Probe } from "../shared/internal.ts";

/** A frame and the document in it, as Chrome named them at its `RegisterFrame`. */
export type FrameRef = {
  tabId: number;
  frameId: number;
  documentId: string;
  origin: string;
  top: boolean;
};

/** How long a probe waits for the frames' `RegisterFrame`, in ms. A content script answers at
 * once, so the wait is for the message hops; a frame that answers later counts at the next popup
 * open. */
export const PROBE_MS = 300;

export class FrameRegistry {
  #send: (tabId: number, message: Probe) => Promise<unknown>;
  #windowMs: number;
  /** For each tab, its frames by document id, in the order they registered. */
  #tabs = new Map<number, Map<string, FrameRef>>();

  /** `send` is `chrome.tabs.sendMessage` to every frame of the tab. */
  constructor(send: (tabId: number, message: Probe) => Promise<unknown>, windowMs = PROBE_MS) {
    this.#send = send;
    this.#windowMs = windowMs;
  }

  /**
   * Forgets the frames of `tabId`, asks every frame of it to register, and gives the frames that
   * registered within the wait, in that order. A tab where no content script runs (a `chrome:`
   * page, the PDF viewer, `about:blank`) gives no frame.
   */
  async probe(tabId: number): Promise<FrameRef[]> {
    this.#tabs.delete(tabId);
    // A tab with no receiver rejects; a frame's answer is its own RegisterFrame, not this reply.
    try {
      this.#send(tabId, { type: "Probe" }).catch(() => {});
    } catch {
      // A tab id that Chrome refuses at once: no frame either.
    }
    await new Promise((resolve) => setTimeout(resolve, this.#windowMs));
    return [...(this.#tabs.get(tabId)?.values() ?? [])];
  }

  /** Records the frame of a content script's `RegisterFrame`. A new document in a frame replaces
   * the frame's older one. A sender without the frame data is ignored. */
  register(sender: chrome.runtime.MessageSender): void {
    const tabId = sender.tab?.id;
    const { frameId, documentId, origin } = sender;
    if (
      typeof tabId !== "number" ||
      typeof frameId !== "number" ||
      typeof documentId !== "string" ||
      typeof origin !== "string"
    ) {
      return;
    }
    let frames = this.#tabs.get(tabId);
    if (frames === undefined) {
      frames = new Map();
      this.#tabs.set(tabId, frames);
    }
    for (const [id, frame] of frames) {
      if (frame.frameId === frameId) {
        frames.delete(id);
      }
    }
    frames.set(documentId, { tabId, frameId, documentId, origin, top: frameId === 0 });
  }

  /** Forgets the frame of `documentId` (its document is gone). */
  forgetDocument(documentId: string): void {
    for (const frames of this.#tabs.values()) {
      frames.delete(documentId);
    }
  }
}
