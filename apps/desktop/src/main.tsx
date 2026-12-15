// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App, { StartupProblem } from "./App";
import { bridge } from "./bridge";
import { I18nProvider } from "./i18n";
import { ThemeProvider } from "./theme";
import "./styles.css";

// Before anything else asks the app for anything: whether it could start
// on this computer's files at all.
void bridge.startupProblem().catch(() => null).then((problem) => {
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <ThemeProvider>
        <I18nProvider>
          {problem ? <StartupProblem problem={problem} /> : <App />}
        </I18nProvider>
      </ThemeProvider>
    </StrictMode>,
  );
});
