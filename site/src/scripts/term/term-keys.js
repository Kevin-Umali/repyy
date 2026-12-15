export function mountKeys(keymap) {
  const help = document.querySelector("[data-keyhelp]");
  help?.addEventListener("click", (e) => e.target === help && help.close());

  addEventListener("keydown", (e) => {
    if (e.metaKey || e.ctrlKey || e.altKey || e.defaultPrevented) return;
    if (e.target instanceof Element && e.target.closest("input, textarea, select, [contenteditable]")) return;
    if (e.key === "?") {
      if (help?.open) help.close();
      else help?.showModal();
      e.preventDefault();
      return;
    }
    if (help?.open) return;
    const action = keymap[e.key];
    if (!action) return;
    e.preventDefault();
    action(e);
  });
}

export const jumpTo = (el) => {
  if (!el) return;
  el.scrollIntoView({ behavior: "instant", block: "start" });
  if (el.id) history.replaceState(null, "", `#${el.id}`);
};
