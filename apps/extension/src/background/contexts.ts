// Which context may send which message to the background (design 2026-11-19 §6.1). A message that
// fails these checks gets no answer. Missing or unusual sender data fails closed.

import type { ContentMessage, PopupMessage } from "../shared/internal.ts";

export type SenderKind = "content" | "popup";

/** The messages that a content script may send. */
const CONTENT: Record<ContentMessage["type"], true> = {
  RegisterFrame: true,
  PageState: true,
  Captured: true,
};

/** The messages that only the popup may send. */
const POPUP: Record<PopupMessage["type"], true> = {
  PopupState: true,
  PopupFill: true,
  PopupSearch: true,
  PopupPair: true,
  PopupOpenEntry: true,
  PopupShowApp: true,
  PopupSave: true,
  PopupUpdate: true,
  PopupNotNow: true,
};

/** `origin` is the serialized origin of an `http:` or `https:` URL (not opaque, no path). */
function isWebOrigin(origin: string | undefined): boolean {
  if (origin === undefined || origin === "null") {
    return false;
  }
  try {
    const url = new URL(origin);
    return (url.protocol === "http:" || url.protocol === "https:") && url.origin === origin;
  } catch {
    return false;
  }
}

/**
 * The context of `sender`; `null` when it is neither:
 * - `"content"`: a content script of this extension in a web frame: `sender.id` is `ownId`, it has
 *   a tab and a document id, an `http:` or `https:` origin and a URL that is not an extension URL.
 * - `"popup"`: the popup page of this extension (`popupUrl`, with a query or a fragment or not).
 */
export function classifySender(
  sender: chrome.runtime.MessageSender,
  ownId: string,
  popupUrl: string,
): SenderKind | null {
  if (sender.id !== ownId || typeof sender.url !== "string") {
    return null;
  }
  const url = sender.url;
  if (
    sender.tab !== undefined &&
    typeof sender.documentId === "string" &&
    sender.documentId !== "" &&
    isWebOrigin(sender.origin) &&
    !url.startsWith("chrome-extension:")
  ) {
    return "content";
  }
  if (url === popupUrl || url.startsWith(`${popupUrl}?`) || url.startsWith(`${popupUrl}#`)) {
    return "popup";
  }
  return null;
}

/** Whether a sender of `kind` may send a message of `type`. */
export function allowed(kind: SenderKind, type: string): boolean {
  return Object.hasOwn(kind === "content" ? CONTENT : POPUP, type);
}
