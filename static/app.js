"use strict";

const state = {
  authenticated: false,
  csrfToken: null,
  busy: false,
};

const els = {
  projectBadge: document.getElementById("project-badge"),
  modelBadge: document.getElementById("model-badge"),
  driveBadge: document.getElementById("drive-badge"),
  userBadge: document.getElementById("user-badge"),
  logoutBtn: document.getElementById("logout-btn"),
  authGate: document.getElementById("auth-gate"),
  authErrorBanner: document.getElementById("auth-error-banner"),
  googleLoginBtn: document.getElementById("google-login-btn"),
  devAdcBtn: document.getElementById("dev-adc-btn"),
  oauthHint: document.getElementById("oauth-hint"),
  chatSection: document.getElementById("chat-section"),
  messages: document.getElementById("messages"),
  chatForm: document.getElementById("chat-form"),
  chatInput: document.getElementById("chat-input"),
  sendBtn: document.getElementById("send-btn"),
};

function showAuthError(text) {
  els.authErrorBanner.textContent = text;
  els.authErrorBanner.classList.remove("hidden");
}

function clearAuthError() {
  els.authErrorBanner.textContent = "";
  els.authErrorBanner.classList.add("hidden");
}

function appendMessage(role, initialText) {
  const wrapper = document.createElement("div");
  wrapper.className = `msg msg-${role}`;

  const label = document.createElement("span");
  label.className = "msg-role";
  label.textContent =
    role === "user" ? "You" : role === "error" ? "Error" : "Headless AGY";

  const body = document.createElement("div");
  body.textContent = initialText;

  wrapper.appendChild(label);
  wrapper.appendChild(body);
  els.messages.appendChild(wrapper);
  els.messages.scrollTop = els.messages.scrollHeight;
  return body;
}

function applySessionState(data) {
  if (data.authenticated) {
    state.authenticated = true;
    state.csrfToken = data.csrf_token || null;

    els.projectBadge.textContent = `Project: ${data.project || "unknown"}`;
    els.projectBadge.classList.remove("hidden");
    els.modelBadge.textContent = `Model: ${data.model || "unknown"}`;
    els.modelBadge.classList.remove("hidden");

    const modeTag = data.auth_mode === "dev_adc" ? " (Local ADC)" : "";
    els.userBadge.textContent = `${data.user_label}${modeTag}`;
    els.userBadge.classList.remove("hidden");

    if (data.drive_connected) {
      els.driveBadge.textContent = data.drive_write_enabled
        ? "Drive: Read + Create"
        : "Drive: Read-only";
    } else {
      els.driveBadge.textContent = "Drive: Not granted";
    }
    els.driveBadge.classList.remove("hidden");

    els.logoutBtn.classList.remove("hidden");
    els.authGate.classList.add("hidden");
    els.chatSection.classList.remove("hidden");
  } else {
    state.authenticated = false;
    state.csrfToken = null;

    els.projectBadge.textContent = "";
    els.projectBadge.classList.add("hidden");
    els.modelBadge.textContent = "";
    els.modelBadge.classList.add("hidden");
    els.userBadge.textContent = "";
    els.userBadge.classList.add("hidden");
    els.driveBadge.textContent = "";
    els.driveBadge.classList.add("hidden");
    els.logoutBtn.classList.add("hidden");
    els.chatSection.classList.add("hidden");
    els.authGate.classList.remove("hidden");

    els.googleLoginBtn.disabled = !data.oauth_configured;
    els.oauthHint.classList.toggle("hidden", Boolean(data.oauth_configured));
    els.devAdcBtn.classList.toggle("hidden", !data.dev_adc_available);
  }
}

async function fetchSession() {
  const resp = await fetch("/api/me", { credentials: "same-origin" });
  if (!resp.ok) {
    showAuthError("Unable to reach the backend service.");
    return;
  }
  const data = await resp.json();
  applySessionState(data);
}

async function handleDevAdcLogin() {
  clearAuthError();
  els.devAdcBtn.disabled = true;
  try {
    const resp = await fetch("/auth/dev-adc", {
      method: "POST",
      credentials: "same-origin",
    });
    if (!resp.ok) {
      showAuthError("Local ADC sign-in failed. Verify gcloud ADC credentials.");
      return;
    }
    const data = await resp.json();
    applySessionState(data);
  } catch {
    showAuthError("Network error during local ADC sign-in.");
  } finally {
    els.devAdcBtn.disabled = false;
  }
}

async function handleLogout() {
  if (!state.csrfToken) {
    window.location.href = "/";
    return;
  }
  try {
    await fetch("/auth/logout", {
      method: "POST",
      credentials: "same-origin",
      headers: { "X-CSRF-Token": state.csrfToken },
    });
  } finally {
    state.authenticated = false;
    state.csrfToken = null;
    els.messages.replaceChildren();
    window.location.href = "/";
  }
}

async function sendPrompt(promptText) {
  const trimmed = promptText.trim();
  if (!trimmed || state.busy || !state.authenticated) {
    return;
  }

  state.busy = true;
  els.sendBtn.disabled = true;
  els.chatInput.value = "";

  appendMessage("user", trimmed);
  const agentBody = appendMessage("agent", "Thinking...");
  let receivedAnyToken = false;

  try {
    const resp = await fetch("/api/chat", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": state.csrfToken || "",
      },
      body: JSON.stringify({ message: trimmed }),
    });

    if (resp.status === 401) {
      window.location.href = "/";
      return;
    }
    if (!resp.ok || !resp.body) {
      agentBody.textContent = "Request failed. Please try again.";
      return;
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split("\n\n");
      buffer = lines.pop() || "";

      for (const block of lines) {
        const line = block.trim();
        if (!line.startsWith("data: ")) {
          continue;
        }
        const event = JSON.parse(line.slice(6));
        if (event.type === "token" && typeof event.text === "string") {
          if (!receivedAnyToken) {
            agentBody.textContent = "";
            receivedAnyToken = true;
          }
          agentBody.textContent += event.text;
          els.messages.scrollTop = els.messages.scrollHeight;
        } else if (event.type === "error") {
          agentBody.textContent = event.message || "Agent error.";
        }
      }
    }

    if (!receivedAnyToken && agentBody.textContent === "Thinking...") {
      agentBody.textContent = "(No response returned.)";
    }
  } catch {
    agentBody.textContent = "Connection interrupted while streaming response.";
  } finally {
    state.busy = false;
    els.sendBtn.disabled = false;
    els.chatInput.focus();
  }
}

function init() {
  const params = new URLSearchParams(window.location.search);
  const authError = params.get("auth_error");
  if (authError) {
    showAuthError("Google sign-in did not complete. Please try again.");
    window.history.replaceState({}, "", "/");
  }

  els.googleLoginBtn.addEventListener("click", () => {
    window.location.href = "/auth/login";
  });

  els.devAdcBtn.addEventListener("click", handleDevAdcLogin);
  els.logoutBtn.addEventListener("click", handleLogout);

  els.chatForm.addEventListener("submit", (event) => {
    event.preventDefault();
    sendPrompt(els.chatInput.value);
  });

  els.chatInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      sendPrompt(els.chatInput.value);
    }
  });

  document.querySelectorAll(".chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      const prompt = chip.getAttribute("data-prompt") || "";
      if (prompt) {
        sendPrompt(prompt);
      }
    });
  });

  fetchSession();
}

init();
