import { revealUpdate } from "./motion.js";

function copyBySelection(button) {
  const fallback = document.createElement("textarea");
  fallback.value = button.dataset.copy;
  fallback.setAttribute("readonly", "");
  fallback.style.position = "fixed";
  fallback.style.opacity = "0";
  try {
    document.body.appendChild(fallback);
    fallback.select();
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    fallback.remove();
    button.focus({ preventScroll: true });
  }
}

// A late clipboard failure must never copy an older command over the latest one.
let latestCopy = 0;
document.querySelectorAll("[data-copy]").forEach((button, index) => {
  const status = document.createElement("p");
  status.id = `copy-status-${index}`;
  status.className = "copy-feedback visually-hidden";
  status.setAttribute("role", "status");
  status.setAttribute("aria-atomic", "true");
  const container = button.closest(".docs-command, .recipe-grid article") || button.parentElement;
  container.appendChild(status);
  button.setAttribute("aria-describedby", status.id);

  const original = button.textContent;
  let timeout;
  button.addEventListener("click", async () => {
    const request = ++latestCopy;
    status.textContent = "";
    let copied;
    try {
      await navigator.clipboard.writeText(button.dataset.copy);
      copied = true;
    } catch {
      copied = false;
    }
    if (request !== latestCopy) return;
    if (!copied) copied = copyBySelection(button);

    window.clearTimeout(timeout);
    button.textContent = copied ? "Copied" : original;
    button.dataset.copied = String(copied);
    revealUpdate(button);
    status.classList.toggle("visually-hidden", copied);
    status.textContent = copied ? "Command copied." : "Couldn't copy. Select the command and copy it manually.";
    if (copied) {
      timeout = window.setTimeout(() => {
        button.textContent = original;
        button.dataset.copied = "false";
      }, 1600);
    }
  });
});
