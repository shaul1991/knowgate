import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles/tokens.css";
import "./styles/console.css";
import "./styles/desktop.css";
import "./styles/mobile.css";
import { StatusConsole } from "./App";

const rootEl = document.getElementById("root");
if (rootEl) {
  const orchestrationEnabled = rootEl.getAttribute("data-orchestration") === "on";
  const instructionsEnabled = rootEl.getAttribute("data-instructions") === "on";
  createRoot(rootEl).render(
    <StrictMode>
      <StatusConsole
        orchestrationEnabled={orchestrationEnabled}
        instructionsEnabled={instructionsEnabled}
      />
    </StrictMode>,
  );
}
