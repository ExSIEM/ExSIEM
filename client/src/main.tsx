import { createRoot } from "react-dom/client";
import { ThemeProvider } from "@/contexts/ThemeContext";
import App from "./App";
import "./index.css";

createRoot(document.getElementById("root")!).render(
  <ThemeProvider>
    <App />
  </ThemeProvider>
);

if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    // Pass the build version so the SW's cache name changes each deploy — this is
    // what lets its `activate` handler purge the previous build's cache instead of
    // serving stale, content-hashed chunks that the new server no longer has (the
    // cause of ChunkLoadErrors / feature pages that "don't load" after an update).
    const v = typeof __APP_VERSION__ !== "undefined" ? __APP_VERSION__ : "dev";
    navigator.serviceWorker.register(`/sw.js?v=${encodeURIComponent(v)}`).catch(() => {});
  });
}
