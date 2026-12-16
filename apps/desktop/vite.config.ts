// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

const here = path.dirname(fileURLToPath(import.meta.url));
const previewBridge = path.resolve(here, "src/bridge.ts");
const nativeBridge = path.resolve(here, "src/bridge.native.ts");

function nativeOnlyBridgePlugin(): Plugin {
  return {
    name: "osm-native-only-bridge",
    enforce: "pre",
    resolveId(source, importer) {
      if (!importer) return null;
      const resolved = path.resolve(path.dirname(importer), source);
      if (resolved === previewBridge || `${resolved}.ts` === previewBridge) {
        return nativeBridge;
      }
      return null;
    },
  };
}

export default defineConfig(({ mode }) => {
  const nativeOnly = mode === "native" || process.env.OSM_NATIVE_ONLY === "1";
  return {
    plugins: nativeOnly ? [nativeOnlyBridgePlugin(), react()] : [react()],
    clearScreen: false,
    server: { strictPort: true, port: 1420 },
    envPrefix: ["VITE_", "TAURI_"],
  };
});
