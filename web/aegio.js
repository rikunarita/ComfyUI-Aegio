import { app } from "../../scripts/app.js";

const STYLE = `
  :host {
    all: initial;
    position: fixed;
    right: 18px;
    bottom: 18px;
    z-index: 2147483000;
    color-scheme: dark light;
  }
  button {
    display: grid;
    width: 40px;
    height: 40px;
    padding: 0;
    place-items: center;
    border: 1px solid rgba(255, 255, 255, 0.2);
    border-radius: 13px;
    background: rgba(14, 20, 31, 0.52);
    color: rgba(240, 248, 255, 0.76);
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.2), inset 0 1px 0 rgba(255, 255, 255, 0.14);
    backdrop-filter: blur(18px) saturate(160%);
    -webkit-backdrop-filter: blur(18px) saturate(160%);
    cursor: pointer;
    transition: transform 160ms ease, color 160ms ease, border-color 160ms ease, background 160ms ease;
  }
  button:hover {
    color: #fff;
    border-color: rgba(168, 231, 255, 0.5);
    background: rgba(20, 31, 47, 0.72);
    transform: translateY(-1px);
  }
  button:active { transform: translateY(1px); }
  button:focus-visible { outline: 2px solid #9de5ff; outline-offset: 3px; }
  button:disabled { cursor: wait; opacity: 0.6; }
  svg { width: 18px; height: 18px; }
  @media (prefers-color-scheme: light) {
    button {
      border-color: rgba(255, 255, 255, 0.8);
      background: rgba(255, 255, 255, 0.52);
      color: rgba(23, 49, 68, 0.72);
      box-shadow: 0 8px 24px rgba(48, 80, 105, 0.12), inset 0 1px 0 rgba(255, 255, 255, 0.9);
    }
    button:hover { color: #123e55; border-color: rgba(41, 143, 187, 0.45); background: rgba(255, 255, 255, 0.75); }
  }
`;

function mountSignOut() {
  if (document.getElementById("aegio-sign-out")) return;
  const host = document.createElement("div");
  host.id = "aegio-sign-out";
  const shadow = host.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  style.textContent = STYLE;
  const button = document.createElement("button");
  button.type = "button";
  button.title = "Sign out";
  button.setAttribute("aria-label", "Sign out");
  button.innerHTML = `
    <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path d="M10 5H6.8A2.8 2.8 0 0 0 4 7.8v8.4A2.8 2.8 0 0 0 6.8 19H10M14.5 8.5 18 12l-3.5 3.5M9 12h9" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>`;
  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      const response = await fetch("/aegio/logout", { method: "POST", credentials: "same-origin" });
      if (!response.ok) throw new Error("Sign out failed");
      window.location.assign("/aegio/login");
    } catch (_) {
      button.disabled = false;
      window.alert("Could not sign out. Please check your connection and try again.");
    }
  });
  shadow.append(style, button);
  document.body.append(host);
}

function watchForExpiredSession() {
  if (window.__aegioFetchInstalled) return;
  const nativeFetch = window.fetch.bind(window);
  window.__aegioFetchInstalled = true;
  window.fetch = async (...args) => {
    const response = await nativeFetch(...args);
    const rawUrl = typeof args[0] === "string" || args[0] instanceof URL ? args[0] : args[0]?.url;
    let url;
    try { url = new URL(rawUrl, window.location.href); } catch (_) { return response; }
    if (response.status === 401 && url.origin === window.location.origin &&
        !url.pathname.startsWith("/aegio/") && window.location.pathname !== "/aegio/login") {
      try {
        const check = await nativeFetch("/aegio/session", { credentials: "same-origin", cache: "no-store" });
        const session = check.ok ? await check.json() : null;
        if (session?.configured && !session.authenticated) window.location.assign("/aegio/login");
      } catch (_) { /* Do not redirect on a network failure. */ }
    }
    return response;
  };
}

app.registerExtension({
  name: "ComfyUI.Aegio",
  setup() {
    watchForExpiredSession();
    fetch("/aegio/session", { credentials: "same-origin", cache: "no-store" })
      .then((response) => response.ok ? response.json() : null)
      .then((session) => {
        if (!session?.configured || !session.authenticated) return;
        const tryMount = () => {
          if (document.body) mountSignOut();
          else requestAnimationFrame(tryMount);
        };
        tryMount();
      })
      .catch(() => {});
  },
});
