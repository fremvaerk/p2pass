// Builds the unpacked extension into dist/: one bundle for each entry point, then the manifest, the
// popup page and the icons as they are. The esbuild target is the manifest's `minimum_chrome_version`.
// The icons are committed; `apps/desktop/bundle/icon/make-icons.swift --extension src/icons` draws them.
import { copyFile, mkdir, readFile, readdir, rm } from "node:fs/promises";
import { fileURLToPath } from "node:url";

import { build } from "esbuild";

const root = fileURLToPath(new URL(".", import.meta.url));
const manifest = JSON.parse(await readFile(`${root}src/manifest.json`, "utf8"));
const common = {
  absWorkingDir: root,
  bundle: true,
  outdir: "dist",
  target: `chrome${manifest.minimum_chrome_version}`,
  logLevel: "warning",
};

await rm(`${root}dist`, { recursive: true, force: true });
await mkdir(`${root}dist`);
// The service worker is a module (`"type": "module"` in the manifest), and so is the popup script.
await build({
  ...common,
  entryPoints: { background: "src/background/main.ts", popup: "src/popup/main.ts" },
  format: "esm",
});
// A content script is a classic script.
await build({ ...common, entryPoints: { content: "src/content/main.ts" }, format: "iife" });
for (const [from, to] of [
  ["src/manifest.json", "manifest.json"],
  ["src/popup/popup.html", "popup.html"],
  ["src/popup/popup.css", "popup.css"],
]) {
  await copyFile(`${root}${from}`, `${root}dist/${to}`);
}
await mkdir(`${root}dist/icons`);
for (const name of await readdir(`${root}src/icons`)) {
  if (name.endsWith(".png")) await copyFile(`${root}src/icons/${name}`, `${root}dist/icons/${name}`);
}
