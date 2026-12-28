const palette = document.querySelector("[data-palette]");
const menu = document.querySelector("[data-menu]");

function matchSections(entries, query) {
  const words = query.split(/\s+/);
  const matches = [];
  for (const item of entries) {
    const title = item.title.toLowerCase();
    const pageTitle = item.pageTitle.toLowerCase();
    const keywords = (item.keywords ?? "").toLowerCase();
    const text = `${title} ${pageTitle} ${keywords} ${item.text.toLowerCase()}`;
    if (!words.every((word) => text.includes(word))) continue;

    let relevance = 0;
    if (title.startsWith(query)) relevance += item.id === "overview" ? 3 : 2;
    for (const word of words) {
      if (title.includes(word)) relevance += 4;
      if (pageTitle.includes(word)) relevance += 2;
      if (keywords.includes(word)) relevance += 1;
    }
    matches.push({ item, relevance });
  }
  return matches.sort((a, b) => b.relevance - a.relevance).map(({ item }) => item);
}

const excerpt = (text, words) => {
  const lower = text.toLowerCase();
  const at = Math.max(0, Math.min(...words.map((word) => lower.indexOf(word)).filter((i) => i >= 0), lower.length) - 30);
  return `${at > 0 ? "…" : ""}${text.slice(at, at + 140)}`;
};

if (palette) {
  const input = palette.querySelector("[data-palette-input]");
  const list = palette.querySelector("[data-palette-list]");
  const status = palette.querySelector("[data-palette-status]");
  const count = palette.querySelector("[data-palette-count]");
  const guides = JSON.parse(palette.querySelector("[data-palette-guides]").textContent);
  let index;
  let indexPromise;
  let revision = 0;
  let active = -1;

  const loadIndex = () => {
    indexPromise ??= fetch("/search-index.json")
      .then((response) => {
        if (!response.ok) throw new Error(`Search index returned ${response.status}`);
        return response.json();
      })
      .then((entries) => (index = entries))
      .catch((error) => {
        indexPromise = undefined;
        throw error;
      });
    return indexPromise;
  };

  const options = () => [...list.querySelectorAll('[role="option"]')];

  const setActive = (next, scroll = true) => {
    const items = options();
    active = items.length ? Math.max(0, Math.min(next, items.length - 1)) : -1;
    items.forEach((item, i) => item.setAttribute("aria-selected", String(i === active)));
    if (active < 0) input.removeAttribute("aria-activedescendant");
    else {
      input.setAttribute("aria-activedescendant", items[active].id);
      if (scroll) items[active].scrollIntoView({ block: "nearest" });
    }
  };

  const option = ({ href, title, where, text }, i) => {
    const item = document.createElement("li");
    item.id = `palette-option-${i}`;
    item.setAttribute("role", "option");
    const link = document.createElement("a");
    link.href = href;
    link.tabIndex = -1;
    const name = document.createElement("span");
    name.textContent = title;
    link.append(name);
    if (where) {
      const page = document.createElement("small");
      page.textContent = where;
      link.append(page);
    }
    if (text) {
      const detail = document.createElement("p");
      detail.textContent = text;
      link.append(detail);
    }
    item.append(link);
    return item;
  };

  const message = (text) => {
    const item = document.createElement("li");
    item.className = "palette-empty";
    item.setAttribute("role", "presentation");
    item.textContent = text;
    list.replaceChildren(item);
    status.textContent = text;
    count.textContent = "";
    setActive(-1);
  };

  const showGuides = () => {
    const nodes = [];
    let group;
    guides.forEach((guide, i) => {
      if (guide.group !== group) {
        group = guide.group;
        const heading = document.createElement("li");
        heading.className = "palette-group";
        heading.setAttribute("role", "presentation");
        heading.textContent = group;
        nodes.push(heading);
      }
      nodes.push(option(guide, i));
    });
    list.replaceChildren(...nodes);
    list.scrollTop = 0;
    status.textContent = "";
    count.textContent = `${guides.length} guides`;
    setActive(0, false);
  };

  const render = async () => {
    const query = input.value.trim().toLowerCase();
    const current = ++revision;
    if (!query) return showGuides();
    if (!index) message("Searching…");
    try {
      const entries = index ?? (await loadIndex());
      if (current !== revision) return;
      const matches = matchSections(entries, query);
      if (!matches.length) return message("No match. Try a command, a flag such as --format, or a rule ID such as PKG-001.");
      const words = query.split(/\s+/);
      list.replaceChildren(
        ...matches.slice(0, 30).map((item, i) =>
          option(
            {
              href: `${item.route}#${item.id}`,
              title: item.title,
              where: item.pageTitle.replace(/^repyy /i, "").replace(/ · repyy documentation$/i, ""),
              text: excerpt(item.text.startsWith(item.title) ? item.text.slice(item.title.length).trim() : item.text, words),
            },
            i,
          ),
        ),
      );
      list.scrollTop = 0;
      const label = matches.length > 30 ? `30 of ${matches.length} matches` : `${matches.length} ${matches.length === 1 ? "match" : "matches"}`;
      count.textContent = label;
      status.textContent = label;
      setActive(0, false);
    } catch {
      if (current === revision) message("Search is unavailable right now. Clear the box to browse the guides.");
    }
  };

  const open = () => {
    if (palette.open) return;
    menu?.close();
    input.value = "";
    render();
    palette.showModal();
    input.focus();
    loadIndex().catch(() => {});
  };

  input.addEventListener("input", render);
  input.addEventListener("keydown", (event) => {
    const step = { ArrowDown: 1, ArrowUp: -1, PageDown: 6, PageUp: -6 }[event.key];
    if (step) {
      event.preventDefault();
      setActive(active + step);
    } else if (event.key === "Home" || event.key === "End") {
      if (!input.value) {
        event.preventDefault();
        setActive(event.key === "Home" ? 0 : Infinity);
      }
    } else if (event.key === "Enter") {
      event.preventDefault();
      options()[active]?.querySelector("a")?.click();
    }
  });
  list.addEventListener("pointermove", (event) => {
    const item = event.target instanceof Element ? event.target.closest('[role="option"]') : null;
    if (item) setActive(options().indexOf(item), false);
  });
  list.addEventListener("click", (event) => {
    if (event.target instanceof Element && event.target.closest("a")) palette.close();
  });
  palette.addEventListener("click", (event) => event.target === palette && palette.close());
  document.querySelectorAll("[data-palette-open]").forEach((button) => button.addEventListener("click", open));

  addEventListener("keydown", (event) => {
    const modK = (event.metaKey || event.ctrlKey) && !event.altKey && event.key.toLowerCase() === "k";
    const editing = event.target instanceof Element && event.target.closest("input, textarea, select, [contenteditable]");
    const slash = event.key === "/" && !event.metaKey && !event.ctrlKey && !event.altKey && !editing;
    if (!modK && !slash) return;
    if (document.querySelector("dialog[open]:not([data-palette]):not([data-menu])")) return;
    event.preventDefault();
    if (palette.open && modK) palette.close();
    else open();
  });
}

if (menu) {
  document.querySelectorAll("[data-menu-open]").forEach((button) => button.addEventListener("click", () => menu.showModal()));
  menu.querySelector("[data-menu-close]")?.addEventListener("click", () => menu.close());
  menu.addEventListener("click", (event) => {
    if (event.target === menu || (event.target instanceof Element && event.target.closest("a"))) menu.close();
  });
}
