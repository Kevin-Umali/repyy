const STOPPED = Symbol("stopped");
const ARRIVE = "cubic-bezier(0.25, 0.8, 0.25, 1)";

const STEPS = {
  idle: "Pick a finding to read its evidence.",
  type: "2:14 AM. A take-home lands. Scan it first.",
  scan: "Every file is read. Nothing in it runs.",
  review: "Three findings, the most severe first.",
  move: "The arrow keys move through the queue.",
  open: "Enter shows the line that raised it.",
  export: "Choose HTML as the report format.",
  destination: "Confirm a new file path for the report.",
  saved: "Open the saved report offline.",
  manual: "Your turn. Click a finding, or use ↑ and ↓.",
};

export function mountScanStage(root) {
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const rows = [...root.querySelectorAll("[data-ss-row]")];
  const buttons = rows.map((row) => row.querySelector("button"));
  const typed = root.querySelector("[data-ss-typed]");
  const progress = root.querySelector("[data-ss-progress]");
  const count = root.querySelector("[data-ss-count]");
  const path = root.querySelector("[data-ss-path]");
  const next = root.querySelector("[data-ss-next]");
  const pos = root.querySelector("[data-ss-pos]");
  const key = root.querySelector("[data-ss-key]");
  const step = root.querySelector("[data-ss-step]");
  const toggle = root.querySelector("[data-scan-toggle]");
  const { command } = root.dataset;
  const files = Number(root.dataset.files);
  const paths = root.dataset.paths.split("|");
  const poster = { screen: "review", selected: Number(root.dataset.selected), open: true, notice: false, typed: command, read: files };

  let state = { ...poster };
  let cancel = () => {};
  let playing = false;
  let visible = false;
  let keyTimer = 0;

  const say = (name) => (step.textContent = STEPS[name]);

  const render = (patch) => {
    const before = state;
    state = { ...state, ...patch };
    root.dataset.screen = state.screen;
    root.dataset.selected = state.selected;
    root.toggleAttribute("data-open", state.open);
    root.toggleAttribute("data-notice", state.notice);
    typed.textContent = state.typed;
    count.textContent = state.read;
    path.textContent = paths[Math.min(paths.length - 1, Math.floor((state.read / files) * paths.length))];
    progress.style.transform = `scaleX(${state.read / files})`;
    pos.textContent = state.selected + 1;
    buttons.forEach((button, i) => button.setAttribute("aria-expanded", String(state.open && i === state.selected)));
    if (before.selected !== state.selected) {
      next.textContent = rows[state.selected].dataset.action;
      if (!reduced.matches)
        next.animate(
          [
            { opacity: 0, transform: "translateY(3px)" },
            { opacity: 1, transform: "none" },
          ],
          { duration: 250, easing: ARRIVE },
        );
    }
  };

  const wait = (ms) =>
    new Promise((resolve, reject) => {
      const id = setTimeout(resolve, ms);
      cancel = () => {
        clearTimeout(id);
        reject(STOPPED);
      };
    });

  const press = async (label) => {
    clearTimeout(keyTimer);
    key.textContent = label;
    key.removeAttribute("data-empty");
    key.setAttribute("data-down", "");
    await wait(140);
    key.removeAttribute("data-down");
    keyTimer = setTimeout(() => key.setAttribute("data-empty", ""), 900);
  };

  const arrive = () =>
    rows.forEach((row, i) =>
      row.animate(
        [
          { opacity: 0, transform: "translateY(6px)" },
          { opacity: 1, transform: "none" },
        ],
        { duration: 500, delay: 120 + i * 70, easing: ARRIVE, fill: "backwards" },
      ),
    );

  async function script() {
    for (;;) {
      say("type");
      render({ screen: "prompt", typed: "", read: 0, selected: 0, open: false, notice: false });
      await wait(700);
      for (let i = 1; i <= command.length; i++) {
        render({ typed: command.slice(0, i) });
        await wait(command[i - 1] === " " ? 110 : 48 + (i % 3) * 16);
      }
      await wait(350);
      await press("enter");
      await wait(160);

      say("scan");
      render({ screen: "scan" });
      await wait(350);
      for (let i = 1; i <= 24; i++) {
        render({ read: Math.round(files * (i / 24) ** 0.85) });
        await wait(75);
      }
      await wait(450);

      say("review");
      render({ screen: "review" });
      arrive();
      await wait(2400);

      say("move");
      await press("↓");
      render({ selected: 1 });
      await wait(1500);

      say("open");
      await press("enter");
      render({ open: true });
      await wait(3200);

      say("export");
      await press("e");
      await wait(1300);
      await press("enter");
      say("destination");
      await wait(1300);
      await press("enter");
      await wait(120);
      say("saved");
      render({ notice: true });
      await wait(1700);

      await press("q");
      await wait(220);
    }
  }

  const stop = () => {
    playing = false;
    cancel();
    cancel = () => {};
    clearTimeout(keyTimer);
    key.setAttribute("data-empty", "");
    key.removeAttribute("data-down");
  };

  const play = () => {
    stop();
    playing = true;
    root.dataset.mode = "auto";
    toggle.textContent = "Pause";
    script().catch((error) => {
      if (error !== STOPPED) throw error;
    });
  };

  const rest = () => {
    stop();
    root.dataset.mode = "auto";
    toggle.textContent = "Replay";
    render(poster);
    say("idle");
  };

  const takeOver = () => {
    if (root.dataset.mode === "manual") return;
    stop();
    root.dataset.mode = "manual";
    toggle.textContent = "Replay";
    say("manual");
    render(state.screen === "review" ? { notice: false } : { ...poster, open: false, selected: 0 });
  };

  const choose = (i) => {
    takeOver();
    render(i === state.selected ? { open: !state.open } : { selected: i, open: true });
  };

  buttons.forEach((button, i) => {
    button.addEventListener("click", () => choose(i));
    button.addEventListener("keydown", (event) => {
      const move = { ArrowDown: 1, ArrowUp: -1 }[event.key];
      if (!move) return;
      event.preventDefault();
      const target = Math.max(0, Math.min(rows.length - 1, i + move));
      takeOver();
      render({ selected: target });
      buttons[target].focus();
    });
  });

  toggle.addEventListener("click", () => (playing ? takeOver() : play()));

  new IntersectionObserver(
    ([entry]) => {
      const was = visible;
      visible = entry.isIntersecting;
      if (visible && !was && root.dataset.mode === "auto" && !reduced.matches) play();
      if (!visible && playing) rest();
    },
    { threshold: 0.35 },
  ).observe(root);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden && playing) rest();
    else if (!document.hidden && visible && root.dataset.mode === "auto" && !reduced.matches && !playing) play();
  });
  reduced.addEventListener("change", () => reduced.matches && playing && rest());
}
