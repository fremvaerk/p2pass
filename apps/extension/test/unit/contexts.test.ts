import assert from "node:assert/strict";
import { test } from "node:test";

import { allowed, classifySender } from "../../src/background/contexts.ts";

const ownId = "ipogbahaohkgnnafjleojnlmaedbnlbe";
const popupUrl = `chrome-extension://${ownId}/popup.html`;

/** The sender of a content script in the top frame of an https page. */
function content(changes: Record<string, unknown> = {}): any {
  return {
    id: ownId,
    tab: { id: 7 },
    frameId: 0,
    documentId: "4F2A",
    origin: "https://a.example",
    url: "https://a.example/login",
    ...changes,
  };
}

test("a content script of an https frame with a documentId is content", () => {
  assert.equal(classifySender(content(), ownId, popupUrl), "content");
  assert.equal(classifySender(content({ frameId: 3 }), ownId, popupUrl), "content");
});

test("a content script of an http frame is content", () => {
  const sender = content({ origin: "http://h.example:8080", url: "http://h.example:8080/" });
  assert.equal(classifySender(sender, ownId, popupUrl), "content");
});

test("a sender without a documentId is refused", () => {
  const sender = content();
  delete sender.documentId;
  assert.equal(classifySender(sender, ownId, popupUrl), null);
  assert.equal(classifySender(content({ documentId: "" }), ownId, popupUrl), null);
});

test("an opaque origin is refused", () => {
  assert.equal(classifySender(content({ origin: "null" }), ownId, popupUrl), null);
  const sender = content();
  delete sender.origin;
  assert.equal(classifySender(sender, ownId, popupUrl), null);
});

test("an origin that is not http or https is refused", () => {
  const file = content({ origin: "file://", url: "file:///tmp/login.html" });
  assert.equal(classifySender(file, ownId, popupUrl), null);
  for (const origin of ["ftp://a.example", "chrome-extension://abc", "https://a.example/", "a.example"]) {
    assert.equal(classifySender(content({ origin }), ownId, popupUrl), null, origin);
  }
});

test("another extension is refused", () => {
  assert.equal(classifySender(content({ id: "abcdefghijklmnopabcdefghijklmnop" }), ownId, popupUrl), null);
  const sender = content();
  delete sender.id;
  assert.equal(classifySender(sender, ownId, popupUrl), null);
});

test("a sender without a tab is not content", () => {
  const sender = content();
  delete sender.tab;
  assert.equal(classifySender(sender, ownId, popupUrl), null);
});

test("a sender with an extension URL is not content", () => {
  const sender = content({ url: `chrome-extension://${ownId}/other.html` });
  assert.equal(classifySender(sender, ownId, popupUrl), null);
});

test("the popup page is popup", () => {
  assert.equal(classifySender({ id: ownId, url: popupUrl }, ownId, popupUrl), "popup");
  // Opened as a page in a tab, with the test-only target tab.
  const page = { id: ownId, url: `${popupUrl}?tab=12`, tab: { id: 13 }, documentId: "77" };
  assert.equal(classifySender(page, ownId, popupUrl), "popup");
});

test("another page or another extension is not popup", () => {
  assert.equal(classifySender({ id: ownId, url: `chrome-extension://${ownId}/other.html` }, ownId, popupUrl), null);
  assert.equal(classifySender({ id: ownId, url: `${popupUrl}.html` }, ownId, popupUrl), null);
  assert.equal(classifySender({ id: "abcdefghijklmnopabcdefghijklmnop", url: popupUrl }, ownId, popupUrl), null);
  assert.equal(classifySender({ id: ownId }, ownId, popupUrl), null);
});

test("a content script may send only RegisterFrame, PageState and Captured", () => {
  for (const type of ["RegisterFrame", "PageState", "Captured"]) {
    assert.equal(allowed("content", type), true, type);
  }
  for (const type of ["Fill", "PopupSearch", "Pair", "PopupState", "PopupFill", "PopupPair", "Probe", "Refresh", "GetCredential", "toString", "__proto__", ""]) {
    assert.equal(allowed("content", type), false, type);
  }
});

test("the popup may send only the popup actions", () => {
  for (const type of ["PopupState", "PopupFill", "PopupSearch", "PopupPair", "PopupOpenEntry", "PopupShowApp", "PopupSave", "PopupUpdate", "PopupNotNow"]) {
    assert.equal(allowed("popup", type), true, type);
  }
  for (const type of ["RegisterFrame", "PageState", "Captured", "Fill", "Probe", "Refresh", "Pair", "constructor", ""]) {
    assert.equal(allowed("popup", type), false, type);
  }
});
