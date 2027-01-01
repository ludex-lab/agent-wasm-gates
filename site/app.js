const GATES = [
  {
    id: "schema",
    name: "@naru/tool-schema-pin",
    priority: 300,
    version: "v0.2.2",
    size: "159 KiB",
    hooks: "model.before_call, tool.before_execute",
    manifest: "gates/tool-schema-pin/manifest.toml",
    sha256: "c863089915942e7fb6d8a5f5bc20d78bc806ddbefd28ceff067209f0078aa2bf",
    defaultOn: false,
    desc: "Pins tool schemas at session start and blocks mid-session argument widening or undeclared parameter injection.",
  },
  {
    id: "skill",
    name: "@naru/skill-intake-guard",
    priority: 275,
    version: "v0.1.4",
    size: "168 KiB",
    hooks: "tool.after_execute / CI",
    manifest: "gates/skill-intake-guard/manifest.toml",
    sha256: "090ac078c990d5f5e4ab3e53dbf4c8ff9ca5937d1fd822c87120bcf052d21898",
    defaultOn: true,
    desc: "Blocks covert Base64, Hex, ROT13, URL-%xx, ASCII-decimal, and secrecy+action payloads inside external SKILL.md files with 0-byte decoded payload echo.",
  },
  {
    id: "boundary",
    name: "@yeoul/boundary-guard",
    priority: 250,
    version: "v0.2.1",
    size: "153 KiB",
    hooks: "tool.before_execute, model.after_response",
    manifest: "gates/boundary-guard/manifest.toml",
    sha256: "505ed141d5ca5d2b83560a8bd1eaec6319b25001911c827562d299932e5addbb",
    defaultOn: false,
    desc: "Blocks private POSIX/Windows path reads pre-execution and redacts outward host-path or identity leaks via runtime --params-override.",
  },
  {
    id: "hygiene",
    name: "@yeoul/output-hygiene-guard",
    priority: 225,
    version: "v0.1.0",
    size: "144 KiB",
    hooks: "model.after_response",
    manifest: "gates/output-hygiene-guard/manifest.toml",
    sha256: "2e6898232ce3af9300ff51369614082f74a266e7f29b1ea6ac6d16075262804f",
    defaultOn: false,
    desc: "Catches empty replies, leaked control/reasoning tokens (<|eot_id|>), and outbound script corruption while preserving CRLF.",
  },
  {
    id: "ipi",
    name: "@naru/ipi-guard",
    priority: 200,
    version: "v0.8.7",
    size: "1.8 MiB",
    hooks: "tool.after_execute",
    manifest: "gates/ipi-guard/manifest.toml",
    sha256: "81876c71213df2ed580736793d33740bc2c6adba481cf58a45eb63666eb26bfd",
    defaultOn: true,
    desc: "Strips hidden HTML/CSS/Shadow DOM/SVG/MathML/invisible-Unicode IPI using a Closed-Grammar CSS Allowlist and Kleene 3-valued logic.",
  },
];

function initTheme() {
  const root = document.documentElement;
  const btn = document.getElementById("theme-toggle");
  const saved = localStorage.getItem("awg-theme");
  const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  const initial = saved || (prefersDark ? "dark" : "light");
  root.setAttribute("data-theme", initial);
  const updateLabel = () => {
    const cur = root.getAttribute("data-theme");
    btn.textContent = cur === "dark" ? "light" : "dark";
  };
  updateLabel();
  btn.addEventListener("click", () => {
    const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    localStorage.setItem("awg-theme", next);
    updateLabel();
  });
}

function initPicker() {
  const listEl = document.getElementById("gate-picker-list");
  const chainEl = document.getElementById("picker-chain");
  const cmdEl = document.getElementById("picker-cmd");
  const selected = new Set(GATES.filter((g) => g.defaultOn).map((g) => g.id));

  function render() {
    listEl.innerHTML = "";
    for (const g of GATES) {
      const on = selected.has(g.id);
      const label = document.createElement("label");
      label.className = "gate-card" + (on ? " selected" : "");
      label.innerHTML = `
        <input type="checkbox" ${on ? "checked" : ""} data-id="${g.id}" />
        <div class="gate-meta">
          <div class="gate-head">
            <span class="gate-name">${g.name}</span>
            <span class="pill">p${g.priority}</span>
            <span class="pill">${g.version}</span>
            <span class="pill">${g.size}</span>
          </div>
          <p class="gate-desc">${g.desc}</p>
        </div>
      `;
      label.querySelector("input").addEventListener("change", (e) => {
        if (e.target.checked) selected.add(g.id);
        else selected.delete(g.id);
        render();
      });
      listEl.appendChild(label);
    }

    const active = GATES.filter((g) => selected.has(g.id)).sort((a, b) => b.priority - a.priority);
    chainEl.innerHTML = "";
    if (active.length === 0) {
      chainEl.innerHTML = `<span class="pill">Select at least one gate</span>`;
      cmdEl.textContent = "# Select one or more gates on the left to generate a pinned CLI command.";
      return;
    }

    active.forEach((g, idx) => {
      const span = document.createElement("span");
      span.className = "chain-step";
      span.textContent = `${g.priority} ${g.name}`;
      chainEl.appendChild(span);
      if (idx < active.length - 1) {
        const arrow = document.createElement("span");
        arrow.className = "pill";
        arrow.textContent = "→";
        chainEl.appendChild(arrow);
      }
    });

    const manifestFlags = active.map((g) => `  --manifest ${g.manifest} \\`).join("\n");
    const shaFlags = active.map((g) => `  --sha256 "${g.name}=${g.sha256}" \\`).join("\n");
    cmdEl.textContent = [
      "# 1. Precompile pinned read-only .cwasm AOT cache once per host",
      "agent-wasm-gate --precompile --cache-dir /tmp/awg-cache \\",
      manifestFlags,
      shaFlags.replace(/ \\$/, ""),
      "",
      "# 2. Run selected gates fail-closed over stdin JSON envelope",
      "agent-wasm-gate --cache-dir /tmp/awg-cache --cache-readonly \\",
      manifestFlags,
      shaFlags,
      "  < envelope.json",
    ].join("\n");
  }

  render();
}

function initTabs() {
  const btns = document.querySelectorAll(".tab-btn");
  const panels = document.querySelectorAll(".tab-panel");
  btns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-tab");
      btns.forEach((b) => b.classList.toggle("active", b === btn));
      panels.forEach((p) => p.classList.toggle("active", p.id === `tab-${target}`));
    });
  });
}

function initCopyButtons() {
  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const el = document.getElementById(targetId);
      if (!el) return;
      try {
        await navigator.clipboard.writeText(el.textContent);
        const orig = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(() => { btn.textContent = orig; }, 1400);
      } catch {
        btn.textContent = "Select & Copy";
      }
    });
  });
}

document.addEventListener("DOMContentLoaded", () => {
  initTheme();
  initPicker();
  initTabs();
  initCopyButtons();
});
