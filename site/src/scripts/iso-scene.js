import {
  BoxGeometry,
  BufferGeometry,
  DoubleSide,
  EdgesGeometry,
  Group,
  Line,
  LineBasicMaterial,
  LineSegments,
  Mesh,
  MeshBasicMaterial,
  OrthographicCamera,
  PlaneGeometry,
  Scene,
  Shape,
  Vector3,
  WebGLRenderer,
} from "three";

const COLOR = {
  bg: 0x08080a,
  side: 0x0f0f11,
  top: 0x18181b,
  grid: 0x1a1a1d,
  rule: 0x3a3a3f,
  read: 0xb9b7b0,
  peach: 0xf1b199,
  peachDeep: 0x6b3f30,
};

// The repository on the platform, one block per file Repyy reads before anything runs.
export const FILES = [
  { name: ".github/workflows", at: [-2.4, -2.2], size: [1.5, 0.45, 1] },
  { name: "README.md", at: [0, -2.3], size: [1, 0.3, 0.8] },
  { name: "Dockerfile", at: [2.3, -2.1], size: [1, 1.1, 1] },
  { name: ".vscode/tasks.json", at: [-2.4, 0], size: [1, 0.7, 1] },
  { name: "package.json", at: [0, 0], size: [1.3, 1.5, 1.3], finding: "PKG-002" },
  { name: ".git/hooks", at: [2.3, 0.1], size: [1, 0.85, 0.9] },
  { name: "src/", at: [-2.3, 2.2], size: [1, 2.1, 1] },
  { name: "src/setup.js", at: [0.1, 2.2], size: [1.1, 0.95, 1.1], finding: "OBFS-003" },
  { name: ".env.example", at: [2.4, 2.3], size: [0.9, 0.35, 0.8] },
];

const PLATFORM = { w: 7.6, d: 6.8, r: 0.9 };
const TOTAL_FILES = 214;
const PERIOD = 9;
const SWEEP = 0.55;
const RESET = 0.9;

const clamp01 = (t) => Math.min(1, Math.max(0, t));
const ease = (t) => {
  const x = clamp01(t);
  return x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2;
};

const roundedRect = (w, d, r) => {
  const s = new Shape();
  const x = -w / 2;
  const y = -d / 2;
  s.moveTo(x + r, y);
  s.lineTo(x + w - r, y);
  s.quadraticCurveTo(x + w, y, x + w, y + r);
  s.lineTo(x + w, y + d - r);
  s.quadraticCurveTo(x + w, y + d, x + w - r, y + d);
  s.lineTo(x + r, y + d);
  s.quadraticCurveTo(x, y + d, x, y + d - r);
  s.lineTo(x, y + r);
  s.quadraticCurveTo(x, y, x + r, y);
  const points = s.getPoints(12).map((p) => new Vector3(p.x, 0, p.y));
  return new BufferGeometry().setFromPoints(points);
};

const buildFloor = () => {
  const floor = new Group();
  const lines = [];
  for (let x = -3.5; x <= 3.5; x += 0.5) lines.push(new Vector3(x, 0, -3.1), new Vector3(x, 0, 3.1));
  for (let z = -3; z <= 3; z += 0.5) lines.push(new Vector3(-3.6, 0, z), new Vector3(3.6, 0, z));
  floor.add(new LineSegments(new BufferGeometry().setFromPoints(lines), new LineBasicMaterial({ color: COLOR.grid })));
  floor.add(new Line(roundedRect(PLATFORM.w, PLATFORM.d, PLATFORM.r), new LineBasicMaterial({ color: COLOR.rule })));
  floor.add(new Line(roundedRect(PLATFORM.w + 0.7, PLATFORM.d + 0.7, PLATFORM.r + 0.3), new LineBasicMaterial({ color: COLOR.grid })));
  return floor;
};

const buildBlock = (file) => {
  const [w, h, d] = file.size;
  const geometry = new BoxGeometry(w, h, d);
  const side = new MeshBasicMaterial({ color: COLOR.side, polygonOffset: true, polygonOffsetFactor: 1, polygonOffsetUnits: 1 });
  const top = new MeshBasicMaterial({ color: COLOR.top, polygonOffset: true, polygonOffsetFactor: 1, polygonOffsetUnits: 1 });
  const mesh = new Mesh(geometry, [side, side, top, side, side, side]);
  const edges = new LineSegments(new EdgesGeometry(geometry), new LineBasicMaterial({ color: COLOR.rule }));
  const block = new Group();
  block.add(mesh, edges);
  block.position.set(file.at[0], h / 2, file.at[1]);
  return { ...file, block, top, edges, read: 0 };
};

const buildBeam = () => {
  const beam = new Group();
  const h = 2.8;
  const d = PLATFORM.d + 0.4;
  const fill = new Mesh(
    new PlaneGeometry(d, h),
    new MeshBasicMaterial({ color: COLOR.peach, transparent: true, opacity: 0.07, side: DoubleSide, depthWrite: false }),
  );
  fill.rotation.y = Math.PI / 2;
  fill.position.y = h / 2;
  const outline = new LineSegments(new EdgesGeometry(new PlaneGeometry(d, h)), new LineBasicMaterial({ color: COLOR.peach, transparent: true, opacity: 0.55 }));
  outline.rotation.y = Math.PI / 2;
  outline.position.y = h / 2;
  beam.add(fill, outline);
  return beam;
};

/**
 * An isometric drawing of one scan: a beam crosses the repository, every file it passes is read,
 * and the two risky files turn peach and report their finding. Nothing on the platform ever runs.
 */
export function mountIsoScene(root) {
  const canvas = root.querySelector("[data-iso-canvas]");
  const leaders = root.querySelector("[data-iso-leaders]");
  const pause = root.querySelector("[data-iso-pause]");
  const count = root.querySelector("[data-iso-count]");
  const rows = new Map([...root.querySelectorAll("[data-iso-finding]")].map((el) => [el.dataset.isoFinding, el]));
  const tags = new Map([...root.querySelectorAll("[data-iso-tag]")].map((el) => [el.dataset.isoTag, el]));
  if (!canvas) return;

  let renderer;
  try {
    renderer = new WebGLRenderer({ canvas, alpha: true, antialias: true, powerPreference: "low-power" });
  } catch {
    root.dataset.iso = "off";
    return;
  }
  renderer.setClearColor(COLOR.bg, 0);
  renderer.setPixelRatio(Math.min(devicePixelRatio || 1, 2));

  const scene = new Scene();
  const world = new Group();
  scene.add(world);
  world.add(buildFloor());
  const blocks = FILES.map(buildBlock);
  blocks.forEach((b) => world.add(b.block));
  const beam = buildBeam();
  world.add(beam);

  const camera = new OrthographicCamera(-1, 1, 1, -1, 0.1, 100);
  camera.position.set(10, 8.6, 10);
  camera.lookAt(0, 0.4, 0);

  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const size = { w: 1, h: 1 };
  const tilt = { now: 0, target: 0 };
  const point = new Vector3();
  let clock = 0;
  let last = 0;
  let frame = 0;
  let visible = false;
  let paused = false;
  let shownCount = -1;

  try {
    paused = localStorage.getItem("repyy:motion") === "paused";
  } catch {}

  const resize = () => {
    const rect = canvas.getBoundingClientRect();
    size.w = Math.max(1, rect.width);
    size.h = Math.max(1, rect.height);
    renderer.setSize(size.w, size.h, false);
    const aspect = size.w / size.h;
    const half = Math.max(4.6, 5.4 / aspect);
    camera.left = -half * aspect;
    camera.right = half * aspect;
    camera.top = half;
    camera.bottom = -half;
    camera.updateProjectionMatrix();
  };

  const toScreen = (x, y, z) => {
    point.set(x, y, z).applyMatrix4(world.matrixWorld).project(camera);
    return [((point.x + 1) / 2) * size.w, ((1 - point.y) / 2) * size.h];
  };

  const place = (phase) => {
    const reset = clamp01((phase - RESET) / (1 - RESET));
    const sweep = ease(phase / SWEEP);
    const beamX = -PLATFORM.w / 2 - 0.3 + sweep * (PLATFORM.w + 0.6);
    beam.position.x = beamX;
    beam.visible = phase < SWEEP + 0.02;

    blocks.forEach((b) => {
      const passed = phase >= SWEEP || beamX > b.at[0] - b.size[0] / 2;
      b.read = passed ? 1 - reset : 0;
      const on = b.read > 0.5;
      b.edges.material.color.setHex(on ? (b.finding ? COLOR.peach : COLOR.read) : COLOR.rule);
      b.top.color.setHex(on && b.finding ? COLOR.peach : COLOR.top);
      tags.get(b.name)?.toggleAttribute("data-on", on);
      rows.get(b.finding)?.toggleAttribute("data-on", Boolean(b.finding) && on);
    });

    const files = Math.round(clamp01(phase / SWEEP) * TOTAL_FILES * (1 - reset));
    if (count && files !== shownCount) count.textContent = String((shownCount = files));
  };

  const label = () => {
    world.updateMatrixWorld();
    blocks.forEach((b) => {
      const tag = tags.get(b.name);
      if (!tag) return;
      const [x, y] = toScreen(b.at[0], b.size[1], b.at[1]);
      tag.style.transform = `translate(${Math.round(x)}px, ${Math.round(y)}px)`;
    });
    if (!leaders) return;
    const box = root.getBoundingClientRect();
    leaders.querySelectorAll("[data-leader]").forEach((path) => {
      const b = blocks.find((block) => block.finding === path.dataset.leader);
      const row = rows.get(path.dataset.leader);
      if (!b || !row) return;
      const [x, y] = toScreen(b.at[0], b.size[1], b.at[1]);
      const r = row.getBoundingClientRect();
      const ex = r.right - box.left + 8;
      const ey = r.top + r.height / 2 - box.top;
      const ox = canvas.offsetLeft;
      const oy = canvas.offsetTop;
      path.setAttribute("d", `M${ex} ${ey} H${(ex + x + ox) / 2} L${x + ox} ${y + oy}`);
      path.toggleAttribute("data-on", b.read > 0.5);
    });
  };

  const draw = (phase) => {
    tilt.now += (tilt.target - tilt.now) * 0.08;
    world.rotation.y = tilt.now;
    place(phase);
    label();
    renderer.render(scene, camera);
  };

  const still = () => reduced.matches || paused;

  const tick = (now) => {
    frame = 0;
    clock += Math.min(0.05, (now - (last || now)) / 1000);
    last = now;
    draw((clock % PERIOD) / PERIOD);
    if (visible && !still() && !document.hidden) frame = requestAnimationFrame(tick);
  };

  const render = () => {
    cancelAnimationFrame(frame);
    frame = 0;
    last = 0;
    if (still()) {
      tilt.now = tilt.target;
      draw(0.75);
    } else if (visible && !document.hidden) frame = requestAnimationFrame(tick);
  };

  const syncPause = () => {
    if (!pause) return;
    pause.hidden = reduced.matches;
    pause.setAttribute("aria-pressed", String(paused));
    pause.textContent = paused ? "Play" : "Pause";
  };

  pause?.addEventListener("click", () => {
    paused = !paused;
    try {
      localStorage.setItem("repyy:motion", paused ? "paused" : "playing");
    } catch {}
    syncPause();
    render();
  });

  root.addEventListener("pointermove", (event) => {
    if (event.pointerType !== "mouse" || reduced.matches) return;
    const rect = root.getBoundingClientRect();
    tilt.target = (((event.clientX - rect.left) / rect.width) * 2 - 1) * 0.1;
    if (paused) render();
  });
  root.addEventListener("pointerleave", () => {
    tilt.target = 0;
    if (paused) render();
  });

  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    render();
  }).observe(root);
  new ResizeObserver(() => {
    resize();
    render();
  }).observe(root);
  document.addEventListener("visibilitychange", render);
  reduced.addEventListener("change", () => {
    syncPause();
    render();
  });

  syncPause();
  resize();
  root.dataset.iso = "on";
}
