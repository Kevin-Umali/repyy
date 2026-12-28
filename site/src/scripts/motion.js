const motionPreference = window.matchMedia("(prefers-reduced-motion: reduce)");
const styles = getComputedStyle(document.documentElement);
const motionToken = (name) => styles.getPropertyValue(name).trim();
const active = new Map();

export function revealUpdate(element) {
  active.get(element)?.cancel();
  if (motionPreference.matches || !element.animate) return;
  const animation = element.animate(
    [
      { opacity: 0.6, filter: `blur(${motionToken("--blur-small")})` },
      { opacity: 1, filter: "blur(0)" },
    ],
    { duration: Number.parseFloat(motionToken("--duration-quick")) || 0, easing: motionToken("--ease-smooth-out") },
  );
  active.set(element, animation);
  const forget = () => {
    if (active.get(element) === animation) active.delete(element);
  };
  animation.addEventListener("finish", forget, { once: true });
  animation.addEventListener("cancel", forget, { once: true });
}

const cancelAll = () => {
  active.forEach((animation) => animation.cancel());
  active.clear();
};
motionPreference.addEventListener("change", () => motionPreference.matches && cancelAll());
window.addEventListener("pagehide", cancelAll);
document.addEventListener("astro:before-swap", cancelAll);
