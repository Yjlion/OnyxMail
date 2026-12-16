// Loads the WebAssembly client. Kept as a separate file: the server's CSP
// forbids inline scripts.
import init from "/__JS__";

init({ module_or_path: "/__WASM__" })
  .then(() => document.getElementById("loading")?.remove())
  .catch((e) => {
    console.error(e);
    const el = document.getElementById("loading");
    if (el) el.innerHTML = "<p>OnyxMail could not start. Your browser needs WebAssembly support.</p>";
  });
