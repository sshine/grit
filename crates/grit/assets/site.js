(function () {
  const STORAGE_THEME = "grit-theme";
  const STORAGE_MODE = "grit-theme-mode";
  const COPY_ICON =
    '<svg aria-hidden="true" viewBox="0 0 16 16" width="14" height="14" fill="currentColor"><path d="M0 6.75C0 5.784.784 5 1.75 5h1.5a.75.75 0 0 1 0 1.5h-1.5a.25.25 0 0 0-.25.25v7.5c0 .138.112.25.25.25h7.5a.25.25 0 0 0 .25-.25v-1.5a.75.75 0 0 1 1.5 0v1.5A1.75 1.75 0 0 1 9.25 16h-7.5A1.75 1.75 0 0 1 0 14.25v-7.5Z"/><path d="M5 1.75C5 .784 5.784 0 6.75 0h7.5C15.216 0 16 .784 16 1.75v7.5A1.75 1.75 0 0 1 14.25 11h-7.5A1.75 1.75 0 0 1 5 9.25v-7.5Zm1.75-.25a.25.25 0 0 0-.25.25v7.5c0 .138.112.25.25.25h7.5a.25.25 0 0 0 .25-.25v-7.5a.25.25 0 0 0-.25-.25h-7.5Z"/></svg>';
  const CHECK_ICON =
    '<svg aria-hidden="true" viewBox="0 0 16 16" width="14" height="14" fill="currentColor"><path d="M13.78 4.22a.75.75 0 0 1 0 1.06l-7.25 7.25a.75.75 0 0 1-1.06 0L2.22 9.28a.75.75 0 0 1 1.06-1.06L6 10.94l6.72-6.72a.75.75 0 0 1 1.06 0Z"/></svg>';

  function storedTheme() {
    try {
      return localStorage.getItem(STORAGE_THEME) || "light";
    } catch (_) {
      return "light";
    }
  }

  function storedMode() {
    try {
      return localStorage.getItem(STORAGE_MODE) || "single";
    } catch (_) {
      return "single";
    }
  }

  function saveTheme(theme) {
    try {
      localStorage.setItem(STORAGE_THEME, theme);
    } catch (_) {}
  }

  function saveMode(mode) {
    try {
      localStorage.setItem(STORAGE_MODE, mode);
    } catch (_) {}
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    document.documentElement.style.colorScheme =
      theme.startsWith("dark") ? "dark" : "light";
  }

  function systemTheme() {
    return window.matchMedia &&
      window.matchMedia("(prefers-color-scheme: dark)").matches
      ? "dark"
      : "light";
  }

  function applyCurrentPreference() {
    const mode = storedMode();
    if (mode === "system") {
      applyTheme(systemTheme());
    } else {
      applyTheme(storedTheme());
    }
  }

  function selectThemeCards(theme) {
    document.querySelectorAll(".theme-card").forEach(function (card) {
      const input = card.querySelector('input[name="grit-theme"]');
      const selected = input && input.value === theme;
      card.classList.toggle("selected", Boolean(selected));
      if (input) {
        input.checked = Boolean(selected);
      }
    });
  }

  function initSettings() {
    const modeSelect = document.getElementById("theme-mode");
    const cards = document.querySelectorAll(".theme-card");
    if (!cards.length && !modeSelect) {
      return;
    }
    const mode = storedMode();
    const theme = storedTheme();
    if (modeSelect) {
      modeSelect.value = mode;
      modeSelect.addEventListener("change", function () {
        saveMode(modeSelect.value);
        applyCurrentPreference();
        if (modeSelect.value === "single") {
          selectThemeCards(storedTheme());
        }
      });
    }
    selectThemeCards(theme);
    cards.forEach(function (card) {
      const input = card.querySelector('input[name="grit-theme"]');
      if (!input) {
        return;
      }
      input.addEventListener("change", function () {
        if (!input.checked) {
          return;
        }
        saveTheme(input.value);
        saveMode("single");
        if (modeSelect) {
          modeSelect.value = "single";
        }
        selectThemeCards(input.value);
        applyTheme(input.value);
      });
    });
  }

  function initUploadlessCopyButtons() {
    const markdownBody = document.querySelectorAll(".markdown-body pre");
    markdownBody.forEach(function (pre) {
      if (pre.querySelector(".copy-button")) {
        return;
      }
      const button = document.createElement("button");
      button.type = "button";
      button.className = "copy-button copy-icon-button";
      button.innerHTML = COPY_ICON;
      button.setAttribute("data-tooltip", "Copy code to clipboard");
      button.setAttribute("aria-label", "Copy code to clipboard");
      button.addEventListener("click", function () {
        const code = pre.querySelector("code");
        const text = (code || pre).innerText || "";
        copyText(text, button);
      });
      pre.appendChild(button);
    });

    document.querySelectorAll("[data-copy]").forEach(function (button) {
      button.addEventListener("click", function () {
        const selector = button.getAttribute("data-copy");
        let text = selector || "";
        if (
          selector &&
          (selector.startsWith("#") ||
            selector.startsWith(".") ||
            selector.startsWith("["))
        ) {
          const target = document.querySelector(selector);
          if (target) {
            text = target.value || target.textContent || "";
          }
        }
        copyText(text, button);
      });
    });
  }

  let mermaidLoader = null;

  function loadMermaid() {
    if (window.mermaid) {
      return Promise.resolve(window.mermaid);
    }
    if (!mermaidLoader) {
      mermaidLoader = new Promise(function (resolve, reject) {
        const script = document.createElement("script");
        script.src = "/ui/mermaid.min.js";
        script.async = true;
        script.addEventListener("load", function () {
          if (window.mermaid) {
            resolve(window.mermaid);
          } else {
            reject(new Error("Mermaid failed to initialize"));
          }
        });
        script.addEventListener("error", function () {
          reject(new Error("Mermaid failed to load"));
        });
        document.head.appendChild(script);
      });
    }
    return mermaidLoader;
  }

  function initMermaidDiagrams() {
    const blocks = Array.from(document.querySelectorAll(".markdown-body pre > code"))
      .filter(function (code) {
        return Array.from(code.classList).some(function (name) {
          return name.toLowerCase() === "language-mermaid";
        });
      });
    if (!blocks.length) {
      return;
    }
    loadMermaid().then(function (mermaid) {
      const theme = document.documentElement.getAttribute("data-theme") || "light";
      mermaid.initialize({
        startOnLoad: false,
        securityLevel: "strict",
        theme: theme.indexOf("dark") === 0 ? "dark" : "default",
        suppressErrorRendering: true,
      });
      let diagramIndex = 0;
      return blocks.reduce(function (chain, code) {
        return chain.then(function () {
          const pre = code.parentElement;
          const source = code.textContent || "";
          const id = "grit-mermaid-" + ++diagramIndex;
          return mermaid.render(id, source).then(function (result) {
            const diagram = document.createElement("div");
            diagram.className = "mermaid-diagram";
            diagram.innerHTML = result.svg;
            if (result.bindFunctions) {
              result.bindFunctions(diagram);
            }
            pre.replaceWith(diagram);
          }).catch(function (error) {
            pre.classList.add("mermaid-error");
            const note = document.createElement("div");
            note.className = "mermaid-error-message";
            note.textContent =
              "Mermaid diagram could not be rendered: " +
              (error && error.message ? error.message : String(error));
            pre.after(note);
          });
        });
      }, Promise.resolve());
    }).catch(function () {});
  }

  function setCopyLabel(button, text) {
    let label = button.querySelector(".copy-label");
    if (!label) {
      label = document.createElement("span");
      label.className = "copy-label";
      Array.from(button.childNodes).forEach(function (node) {
        if (node.nodeType === Node.TEXT_NODE) {
          const trimmed = node.textContent.trim();
          if (trimmed) {
            label.textContent = trimmed;
          }
          button.removeChild(node);
        }
      });
      if (!label.textContent) {
        label.textContent = text;
      }
      button.appendChild(label);
    }
    label.textContent = text;
  }

  function setCopyIconState(button, copied) {
    if (!button.classList.contains("copy-icon-button")) {
      return false;
    }
    button.innerHTML = copied ? CHECK_ICON : COPY_ICON;
    const tooltip = copied ? "Copied!" : "Copy code to clipboard";
    button.setAttribute("data-tooltip", tooltip);
    button.setAttribute("aria-label", tooltip);
    button.classList.toggle("is-copied", copied);
    return true;
  }

  function markCopied(button) {
    window.clearTimeout(button._copyResetTimer);
    if (setCopyIconState(button, true)) {
      button._copyResetTimer = window.setTimeout(function () {
        setCopyIconState(button, false);
      }, 1400);
      return;
    }
    const original = button.getAttribute("data-label") || button.textContent.trim();
    button.setAttribute("data-label", original);
    setCopyLabel(button, "Copied");
    button._copyResetTimer = window.setTimeout(function () {
      setCopyLabel(button, original);
    }, 1400);
  }

  function copyText(text, button) {
    const done = function () {
      markCopied(button);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(function () {
        fallbackCopy(text, button);
      });
    } else {
      fallbackCopy(text, button);
    }
  }

  function fallbackCopy(text, button) {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.style.position = "fixed";
    textarea.style.opacity = "0";
    document.body.appendChild(textarea);
    textarea.select();
    try {
      document.execCommand("copy");
      markCopied(button);
    } catch (_) {}
    document.body.removeChild(textarea);
  }

  function initFileFilter() {
    const input = document.querySelector("[data-file-filter]");
    if (!input) {
      return;
    }
    const container = input.closest(".repo-main") || document;
    const rows = Array.from(container.querySelectorAll("[data-file-row]"));
    const empty = container.querySelector(".file-filter-empty");
    input.addEventListener("input", function () {
      const needle = input.value.trim().toLowerCase();
      let visible = 0;
      rows.forEach(function (row) {
        const name = (row.getAttribute("data-name") || "").toLowerCase();
        const match = !needle || name.indexOf(needle) !== -1;
        row.hidden = !match;
        if (match) {
          visible += 1;
        }
      });
      if (empty) {
        empty.style.display = visible === 0 ? "block" : "none";
      }
    });
  }

  function initRepoFilter() {
    const input = document.querySelector("[data-repo-filter]");
    if (!input) {
      return;
    }
    const rows = Array.from(document.querySelectorAll("[data-repo-row]"));
    const empty = document.querySelector("[data-repo-empty]");
    input.addEventListener("input", function () {
      const needle = input.value.trim().toLowerCase();
      let visible = 0;
      rows.forEach(function (row) {
        const haystack = (
          (row.getAttribute("data-name") || "") +
          " " +
          (row.getAttribute("data-desc") || "")
        ).toLowerCase();
        const match = !needle || haystack.indexOf(needle) !== -1;
        row.hidden = !match;
        if (match) {
          visible += 1;
        }
      });
      if (empty) {
        empty.style.display = visible === 0 ? "block" : "none";
      }
    });
  }

  function initOrgFilter() {
    const input = document.querySelector("[data-org-filter]");
    if (!input) {
      return;
    }
    const cards = Array.from(document.querySelectorAll("[data-org-card]"));
    const empty = document.querySelector("[data-org-empty]");
    input.addEventListener("input", function () {
      const needle = input.value.trim().toLowerCase();
      let visible = 0;
      cards.forEach(function (card) {
        const haystack = (
          (card.getAttribute("data-name") || "") +
          " " +
          (card.getAttribute("data-desc") || "")
        ).toLowerCase();
        const match = !needle || haystack.indexOf(needle) !== -1;
        card.hidden = !match;
        if (match) {
          visible += 1;
        }
      });
      if (empty) {
        empty.style.display = visible === 0 ? "block" : "none";
      }
    });
  }

  function initReleaseFilter() {
    const input = document.querySelector("[data-release-filter]");
    if (!input) {
      return;
    }
    const sections = Array.from(document.querySelectorAll("[data-release-section]"));
    const items = Array.from(document.querySelectorAll("[data-release-toc]"));
    const mainEmpty = document.querySelector(".releases-list .release-filter-empty");
    const tocEmpty = document.querySelector(".release-toc-card .release-filter-empty");
    input.addEventListener("input", function () {
      const needle = input.value.trim().toLowerCase();
      let visibleSections = 0;
      sections.forEach(function (section) {
        const name = (section.getAttribute("data-name") || "").toLowerCase();
        const match = !needle || name.indexOf(needle) !== -1;
        section.hidden = !match;
        if (match) {
          visibleSections += 1;
        }
      });
      let visibleItems = 0;
      items.forEach(function (item) {
        const name = (item.getAttribute("data-name") || "").toLowerCase();
        const match = !needle || name.indexOf(needle) !== -1;
        item.hidden = !match;
        if (match) {
          visibleItems += 1;
        }
      });
      if (mainEmpty) {
        mainEmpty.style.display = needle && visibleSections === 0 ? "block" : "none";
      }
      if (tocEmpty) {
        tocEmpty.style.display = needle && visibleItems === 0 ? "block" : "none";
      }
    });
  }

  function initDocTabs() {
    const tabs = Array.from(document.querySelectorAll("[data-doc-tab]"));
    if (!tabs.length) {
      return;
    }
    const raw = document.getElementById("doc-raw");
    tabs.forEach(function (tab) {
      tab.addEventListener("click", function () {
        const target = tab.getAttribute("data-doc-target");
        tabs.forEach(function (other) {
          const active = other === tab;
          other.classList.toggle("active", active);
          other.setAttribute("aria-selected", active ? "true" : "false");
        });
        document.querySelectorAll(".readme-box [role='tabpanel']").forEach(function (panel) {
          panel.hidden = panel.id !== target;
        });
        if (raw) {
          const href = tab.getAttribute("data-doc-raw");
          if (href) {
            raw.setAttribute("href", href);
          }
        }
      });
    });
  }

  function initBlobViews() {
    const buttons = Array.from(document.querySelectorAll("[data-blob-view]"));
    if (!buttons.length) {
      return;
    }
    const box = buttons[0].closest(".blob-box");
    if (!box) {
      return;
    }
    const panels = Array.from(box.querySelectorAll("[data-blob-panel]"));
    buttons.forEach(function (button) {
      button.addEventListener("click", function () {
        const view = button.getAttribute("data-blob-view");
        buttons.forEach(function (other) {
          const active = other === button;
          other.classList.toggle("active", active);
          other.setAttribute("aria-pressed", active ? "true" : "false");
        });
        panels.forEach(function (panel) {
          panel.hidden = panel.getAttribute("data-blob-panel") !== view;
        });
      });
    });
  }

  function initActivityTabs() {
    document.querySelectorAll(".activity-tabs").forEach(function (tablist) {
      if (tablist.getAttribute("data-activity-tabs-ready") === "true") {
        return;
      }
      tablist.setAttribute("data-activity-tabs-ready", "true");
      const panel = tablist.closest(".activity-panel");
      if (!panel) {
        return;
      }
      const tabs = Array.from(tablist.querySelectorAll("[data-activity-tab]"));
      if (!tabs.length) {
        return;
      }
      function select(view) {
        tabs.forEach(function (tab) {
          const active = tab.getAttribute("data-activity-tab") === view;
          tab.classList.toggle("active", active);
          tab.setAttribute("aria-selected", active ? "true" : "false");
          tab.tabIndex = active ? 0 : -1;
        });
        panel.querySelectorAll("[data-activity-panel]").forEach(function (target) {
          target.hidden = target.getAttribute("data-activity-panel") !== view;
        });
        panel.querySelectorAll("[data-activity-total]").forEach(function (total) {
          total.hidden = total.getAttribute("data-activity-total") !== view;
        });
      }
      tabs.forEach(function (tab, index) {
        tab.addEventListener("click", function () {
          select(tab.getAttribute("data-activity-tab"));
        });
        tab.addEventListener("keydown", function (event) {
          if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") {
            return;
          }
          event.preventDefault();
          const step = event.key === "ArrowRight" ? 1 : -1;
          const next = tabs[(index + step + tabs.length) % tabs.length];
          next.focus();
          select(next.getAttribute("data-activity-tab"));
        });
      });
      const initial =
        tabs.find(function (tab) {
          return tab.classList.contains("active");
        }) || tabs[0];
      select(initial.getAttribute("data-activity-tab"));
    });
  }

  function initActivityCharts() {
    document.querySelectorAll("svg[data-activity-points]").forEach(function (svg) {
      if (svg.getAttribute("data-activity-ready") === "true") {
        return;
      }
      svg.setAttribute("data-activity-ready", "true");
      const chart = svg.closest(".activity-chart");
      if (!chart) {
        return;
      }
      let points;
      try {
        points = JSON.parse(svg.getAttribute("data-activity-points") || "[]");
      } catch (_) {
        return;
      }
      if (!Array.isArray(points) || !points.length) {
        return;
      }
      const viewBox = svg.viewBox && svg.viewBox.baseVal;
      const width = (viewBox && viewBox.width) || 520;
      const height = (viewBox && viewBox.height) || 96;
      const maxCount = Math.max.apply(
        null,
        points
          .map(function (point) {
            return Number(point.count) || 0;
          })
          .concat([1])
      );
      const ns = "http://www.w3.org/2000/svg";
      const line = document.createElementNS(ns, "line");
      line.setAttribute("class", "activity-hover-line");
      line.setAttribute("y1", "0");
      line.setAttribute("y2", String(height));
      line.setAttribute("visibility", "hidden");
      const dot = document.createElementNS(ns, "circle");
      dot.setAttribute("class", "activity-hover-dot");
      dot.setAttribute("r", "3.5");
      dot.setAttribute("visibility", "hidden");
      svg.appendChild(line);
      svg.appendChild(dot);
      const tooltip = document.createElement("div");
      tooltip.className = "activity-tooltip";
      tooltip.hidden = true;
      chart.appendChild(tooltip);
      function hide() {
        line.setAttribute("visibility", "hidden");
        dot.setAttribute("visibility", "hidden");
        tooltip.hidden = true;
      }
      function show(event) {
        const rect = svg.getBoundingClientRect();
        if (!rect.width || !rect.height) {
          return;
        }
        const ratio = Math.min(1, Math.max(0, (event.clientX - rect.left) / rect.width));
        const index = points.length <= 1 ? 0 : Math.round(ratio * (points.length - 1));
        const point = points[index] || {};
        const count = Number(point.count) || 0;
        const x = points.length <= 1 ? width / 2 : (index / (points.length - 1)) * width;
        const y = height - 2 - (count / maxCount) * (height - 4);
        line.setAttribute("x1", x.toFixed(2));
        line.setAttribute("x2", x.toFixed(2));
        line.setAttribute("visibility", "visible");
        dot.setAttribute("cx", x.toFixed(2));
        dot.setAttribute("cy", y.toFixed(2));
        dot.setAttribute("visibility", "visible");
        tooltip.textContent =
          (point.label || "") + " · " + count + (count === 1 ? " commit" : " commits");
        tooltip.hidden = false;
        const chartRect = chart.getBoundingClientRect();
        const pointerX = event.clientX - chartRect.left;
        const tooltipWidth = tooltip.offsetWidth;
        const maxLeft = Math.max(0, chartRect.width - tooltipWidth);
        const left = Math.min(Math.max(0, pointerX - tooltipWidth / 2), maxLeft);
        tooltip.style.left = left + "px";
        tooltip.style.top = "4px";
      }
      chart.addEventListener("pointermove", show);
      chart.addEventListener("pointerleave", hide);
    });
  }

  function initActivityHeatmap() {
    document.querySelectorAll(".activity-heatmap").forEach(function (map) {
      if (map.getAttribute("data-activity-heatmap-ready") === "true") {
        return;
      }
      map.setAttribute("data-activity-heatmap-ready", "true");
      const grid = map.querySelector(".activity-heatmap-grid");
      if (!grid) {
        return;
      }
      const tooltip = document.createElement("div");
      tooltip.className = "activity-tooltip activity-heatmap-tooltip";
      tooltip.hidden = true;
      map.appendChild(tooltip);
      let activeCell = null;
      function hide() {
        activeCell = null;
        tooltip.hidden = true;
      }
      function position(cell) {
        const mapRect = map.getBoundingClientRect();
        const cellRect = cell.getBoundingClientRect();
        const tooltipRect = tooltip.getBoundingClientRect();
        let left =
          cellRect.left - mapRect.left + cellRect.width / 2 - tooltipRect.width / 2;
        left = Math.max(0, Math.min(left, Math.max(0, mapRect.width - tooltipRect.width)));
        let top = cellRect.top - mapRect.top - tooltipRect.height - 8;
        if (top < 0) {
          top = cellRect.bottom - mapRect.top + 8;
        }
        tooltip.style.left = left + "px";
        tooltip.style.top = top + "px";
      }
      function show(cell) {
        if (cell === activeCell) {
          return;
        }
        activeCell = cell;
        const date = cell.getAttribute("data-activity-date") || "";
        const total = Number(cell.getAttribute("data-count")) || 0;
        let repos = [];
        try {
          repos = JSON.parse(cell.getAttribute("data-activity-repos") || "[]");
        } catch (_) {
          repos = [];
        }
        tooltip.textContent = "";
        const dateLine = document.createElement("div");
        dateLine.className = "activity-heatmap-tooltip-date";
        dateLine.textContent = date;
        tooltip.appendChild(dateLine);
        const totalLine = document.createElement("div");
        totalLine.className = "activity-heatmap-tooltip-total";
        totalLine.textContent = total + (total === 1 ? " commit total" : " commits total");
        tooltip.appendChild(totalLine);
        if (Array.isArray(repos) && repos.length) {
          const list = document.createElement("ul");
          list.className = "activity-heatmap-tooltip-repos";
          repos.forEach(function (repo) {
            const name = repo && repo.name ? String(repo.name) : "";
            if (!name) {
              return;
            }
            const count = Number(repo.count) || 0;
            const item = document.createElement("li");
            const nameEl = document.createElement("span");
            nameEl.className = "activity-heatmap-tooltip-repo";
            nameEl.textContent = name;
            const countEl = document.createElement("span");
            countEl.className = "activity-heatmap-tooltip-count";
            countEl.textContent = count + (count === 1 ? " commit" : " commits");
            item.appendChild(nameEl);
            item.appendChild(countEl);
            list.appendChild(item);
          });
          if (list.childNodes.length) {
            tooltip.appendChild(list);
          }
        }
        tooltip.hidden = false;
        position(cell);
      }
      grid.addEventListener("pointermove", function (event) {
        const target =
          event.target && event.target.closest
            ? event.target.closest("[data-activity-day]")
            : null;
        if (!target || !grid.contains(target)) {
          hide();
          return;
        }
        show(target);
      });
      grid.addEventListener("pointerleave", hide);
    });
  }

  function initCharCounters() {
    document.querySelectorAll("[data-char-input]").forEach(function (input) {
      const key = input.getAttribute("data-char-input");
      const counter = document.querySelector(
        '[data-char-counter="' + key + '"]'
      );
      if (!counter) {
        return;
      }
      const max =
        Number(input.getAttribute("maxlength")) ||
        Number(input.getAttribute("data-char-max")) ||
        350;
      const update = function () {
        const count = Array.from(input.value || "").length;
        counter.textContent =
          count + " / " + max + (max === 1 ? " character" : " characters");
      };
      input.addEventListener("input", update);
      update();
    });
  }

  function syncBindingGroup(group) {
    const select = group.querySelector("[data-add-action]");
    if (!select) {
      return;
    }
    const present = {};
    Array.from(group.querySelectorAll("[data-binding-pill]")).forEach(function (pill) {
      const action = pill.getAttribute("data-action");
      if (action) {
        present[action] = true;
      }
    });
    Array.from(select.options).forEach(function (option) {
      if (!option.value) {
        return;
      }
      option.disabled = Boolean(present[option.value]);
    });
  }

  function initBindingGroups() {
    const sections = Array.from(document.querySelectorAll("[data-binding-section]"));
    if (!sections.length) {
      return;
    }

    function addPill(group, select) {
      const action = select.value;
      if (!action) {
        return;
      }
      const option = Array.from(select.options).find(function (candidate) {
        return candidate.value === action;
      });
      if (!option) {
        select.value = "";
        return;
      }
      const pills = group.querySelector("[data-binding-pills]");
      if (!pills) {
        return;
      }
      const index = group.getAttribute("data-binding-index") || "0";
      const humanLabel = option.getAttribute("data-human-label") || action;
      const ariaLabel =
        humanLabel && humanLabel !== action
          ? action + " — " + humanLabel
          : action;
      const refScoped = option.getAttribute("data-ref-scoped") === "true";

      const pill = document.createElement("div");
      pill.className = "binding-pill";
      pill.setAttribute("data-binding-pill", "");
      pill.setAttribute("data-action", action);
      pill.setAttribute("data-ref-scoped", refScoped ? "true" : "false");

      const hidden = document.createElement("input");
      hidden.type = "hidden";
      hidden.name = "binding_group." + index + ".action." + action;
      hidden.value = "1";
      pill.appendChild(hidden);

      const label = document.createElement("span");
      label.className = "binding-pill-label";
      label.setAttribute("tabindex", "0");
      label.setAttribute("data-tooltip", humanLabel);
      label.setAttribute("aria-label", ariaLabel);
      const technical = document.createElement("span");
      technical.className = "action-technical";
      technical.textContent = action;
      label.appendChild(technical);
      pill.appendChild(label);

      if (refScoped) {
        const refInput = document.createElement("input");
        refInput.type = "text";
        refInput.className = "form-control binding-ref-input";
        refInput.name = "binding_group." + index + ".ref." + action;
        refInput.placeholder = "any ref (optional)";
        refInput.setAttribute("aria-label", "Ref pattern for " + action);
        pill.appendChild(refInput);
      }

      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "binding-pill-remove";
      remove.setAttribute("data-remove-pill", "");
      remove.setAttribute("aria-label", "Remove " + action);
      remove.textContent = "×";
      pill.appendChild(remove);

      pills.appendChild(pill);
      select.value = "";
      syncBindingGroup(group);
    }

    function addSubjectGroup(section) {
      const container = section.querySelector("[data-binding-groups]");
      const template = section.querySelector(
        "template[data-new-subject-template]"
      );
      if (!container || !template) {
        return;
      }
      let nextIndex = 0;
      Array.from(container.querySelectorAll("[data-binding-group]")).forEach(function (group) {
        const index = Number(group.getAttribute("data-binding-index"));
        if (Number.isFinite(index) && index >= nextIndex) {
          nextIndex = index + 1;
        }
      });
      const fragment = template.content.cloneNode(true);
      Array.from(fragment.querySelectorAll("*")).forEach(function (element) {
        Array.from(element.attributes).forEach(function (attribute) {
          if (attribute.value.indexOf("__INDEX__") !== -1) {
            element.setAttribute(
              attribute.name,
              attribute.value.split("__INDEX__").join(String(nextIndex))
            );
          }
        });
      });
      container.appendChild(fragment);
      const groups = container.querySelectorAll("[data-binding-group]");
      const newGroup = groups[groups.length - 1];
      if (!newGroup) {
        return;
      }
      syncBindingGroup(newGroup);
      const subjectInput =
        newGroup.querySelector(".binding-subject-input") ||
        newGroup.querySelector('input[type="text"]');
      if (subjectInput && !subjectInput.disabled) {
        subjectInput.focus();
      }
    }

    sections.forEach(function (section) {
      section.addEventListener("change", function (event) {
        const target = event.target;
        if (!target || !target.matches) {
          return;
        }
        if (target.matches("[data-add-action]")) {
          if (target.disabled) {
            return;
          }
          const group = target.closest("[data-binding-group]");
          if (group) {
            addPill(group, target);
          }
        }
      });

      section.addEventListener("click", function (event) {
        const target = event.target;
        if (!target || !target.closest) {
          return;
        }
        const pillRemove = target.closest("[data-remove-pill]");
        if (pillRemove) {
          if (pillRemove.disabled) {
            return;
          }
          const pill = pillRemove.closest("[data-binding-pill]");
          const group = pill ? pill.closest("[data-binding-group]") : null;
          if (pill && group) {
            pill.remove();
            syncBindingGroup(group);
          }
          return;
        }
        const groupRemove = target.closest("[data-remove-group]");
        if (groupRemove) {
          if (groupRemove.disabled) {
            return;
          }
          const group = groupRemove.closest("[data-binding-group]");
          if (group) {
            group.remove();
          }
          return;
        }
        const addGroup = target.closest("[data-add-group]");
        if (addGroup) {
          if (addGroup.disabled) {
            return;
          }
          addSubjectGroup(section);
        }
      });

      Array.from(section.querySelectorAll("[data-binding-group]")).forEach(
        syncBindingGroup
      );
    });
  }

  function formatTimezoneOffset(minutes) {
    const sign = minutes >= 0 ? "+" : "-";
    const absolute = Math.abs(minutes);
    const hours = Math.floor(absolute / 60);
    const remainder = absolute % 60;
    return (
      "UTC" +
      sign +
      hours +
      (remainder ? ":" + String(remainder).padStart(2, "0") : "")
    );
  }

  function formatLocalTimestamp(timestamp) {
    const date = new Date(timestamp * 1000);
    if (Number.isNaN(date.getTime())) {
      return "";
    }
    const pad = function (value, length) {
      return String(value).padStart(length || 2, "0");
    };
    return (
      pad(date.getFullYear(), 4) +
      "-" +
      pad(date.getMonth() + 1) +
      "-" +
      pad(date.getDate()) +
      " " +
      pad(date.getHours()) +
      ":" +
      pad(date.getMinutes()) +
      ":" +
      pad(date.getSeconds()) +
      " " +
      formatTimezoneOffset(-date.getTimezoneOffset())
    );
  }

  function initRelativeTimes() {
    document.querySelectorAll("[data-relative-time]").forEach(function (element) {
      const raw = element.getAttribute("data-timestamp");
      if (!raw) {
        return;
      }
      const timestamp = Number(raw);
      if (!Number.isFinite(timestamp)) {
        return;
      }
      const formatted = formatLocalTimestamp(timestamp);
      if (formatted) {
        element.setAttribute("title", formatted);
      }
    });
  }

  function initDropdowns() {
    document.addEventListener("click", function (event) {
      document.querySelectorAll("details.dropdown[open]").forEach(function (details) {
        if (!details.contains(event.target)) {
          details.removeAttribute("open");
        }
      });
    });
  }

  function initSelectAllFields() {
    document.querySelectorAll("[data-select-all]").forEach(function (field) {
      if (field.getAttribute("data-select-all-ready") === "true") {
        return;
      }
      field.setAttribute("data-select-all-ready", "true");
      let pointerDown = null;
      field.addEventListener("pointerdown", function (event) {
        pointerDown = { x: event.clientX, y: event.clientY };
      });
      field.addEventListener("click", function (event) {
        const dragged =
          pointerDown &&
          (Math.abs(event.clientX - pointerDown.x) > 4 ||
            Math.abs(event.clientY - pointerDown.y) > 4);
        pointerDown = null;
        if (dragged) {
          return;
        }
        field.select();
      });
      field.addEventListener("focus", function () {
        field.select();
      });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    applyCurrentPreference();
    initSettings();
    initUploadlessCopyButtons();
    initMermaidDiagrams();
    initFileFilter();
    initRepoFilter();
    initOrgFilter();
    initReleaseFilter();
    initDocTabs();
    initBlobViews();
    initActivityTabs();
    initActivityCharts();
    initActivityHeatmap();
    initCharCounters();
    initBindingGroups();
    initRelativeTimes();
    initDropdowns();
    initSelectAllFields();
  });
})();

(function () {
  function initSettingsOrderedLists() {
    document.querySelectorAll("[data-ordered-list]").forEach(function (list) {
      if (list.getAttribute("data-ordered-ready") === "true") {
        return;
      }
      list.setAttribute("data-ordered-ready", "true");
      list.addEventListener("click", function (event) {
        const button = event.target.closest
          ? event.target.closest("[data-move-up], [data-move-down]")
          : null;
        if (!button || button.disabled) {
          return;
        }
        const row = button.closest("[data-ordered-row]");
        if (!row || row.parentElement !== list) {
          return;
        }
        if (button.hasAttribute("data-move-up")) {
          const previous = row.previousElementSibling;
          if (previous && previous.hasAttribute("data-ordered-row")) {
            list.insertBefore(row, previous);
          }
        } else {
          const next = row.nextElementSibling;
          if (next && next.hasAttribute("data-ordered-row")) {
            list.insertBefore(next, row);
          }
        }
        updateSettingsOrderedList(list);
      });
      updateSettingsOrderedList(list);
    });
  }

  function updateSettingsOrderedList(list) {
    const rows = Array.from(list.querySelectorAll("[data-ordered-row]"));
    rows.forEach(function (row, index) {
      const up = row.querySelector('[data-move-up]');
      const down = row.querySelector('[data-move-down]');
      if (up) {
        up.disabled = index === 0;
      }
      if (down) {
        down.disabled = index === rows.length - 1;
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initSettingsOrderedLists);
  } else {
    initSettingsOrderedLists();
  }

  window.__gritInitSettingsOrderedLists = initSettingsOrderedLists;
})();

(function () {
  function initSettingsStringLists() {
    document.querySelectorAll(".string-list-field").forEach(function (field) {
      if (field.getAttribute("data-string-list-ready") === "true") {
        return;
      }
      field.setAttribute("data-string-list-ready", "true");
      const list = field.querySelector("[data-string-list]");
      const template = field.querySelector("[data-string-list-template]");
      const addButton = field.querySelector("[data-add-string-row]");
      if (!list || !template || !addButton) {
        return;
      }
      let nextIndex = list.querySelectorAll("[data-string-list-row]").length;
      addButton.addEventListener("click", function () {
        if (addButton.disabled) {
          return;
        }
        const fragment = template.content.cloneNode(true);
        const row = fragment.querySelector("[data-string-list-row]");
        if (!row) {
          return;
        }
        row.querySelectorAll("[id]").forEach(function (element) {
          element.id = element.id.replace("__INDEX__", String(nextIndex));
        });
        nextIndex += 1;
        list.appendChild(fragment);
        const input = row.querySelector('input[type="text"]');
        if (input && !input.disabled) {
          input.focus();
        }
      });
      list.addEventListener("click", function (event) {
        const button = event.target.closest
          ? event.target.closest("[data-remove-string-row]")
          : null;
        if (!button || button.disabled) {
          return;
        }
        const row = button.closest("[data-string-list-row]");
        if (row) {
          row.remove();
        }
      });
    });

    document.querySelectorAll(".fast-forward-field").forEach(function (field) {
      if (field.getAttribute("data-fast-forward-ready") === "true") {
        return;
      }
      field.setAttribute("data-fast-forward-ready", "true");
      const list = field.querySelector("[data-fast-forward-list]");
      const template = field.querySelector("[data-fast-forward-template]");
      const addButton = field.querySelector("[data-add-fast-forward-row]");
      if (!list || !template || !addButton) {
        return;
      }
      addButton.addEventListener("click", function () {
        if (addButton.disabled) {
          return;
        }
        const fragment = template.content.cloneNode(true);
        list.appendChild(fragment);
        const row = list.querySelector("[data-fast-forward-row]:last-child");
        const input = row ? row.querySelector('input[type="text"]') : null;
        if (input && !input.disabled) {
          input.focus();
        }
      });
      list.addEventListener("click", function (event) {
        const button = event.target.closest
          ? event.target.closest("[data-remove-fast-forward-row]")
          : null;
        if (!button || button.disabled) {
          return;
        }
        const row = button.closest("[data-fast-forward-row]");
        if (row) {
          row.remove();
        }
      });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initSettingsStringLists);
  } else {
    initSettingsStringLists();
  }

  window.__gritInitSettingsStringLists = initSettingsStringLists;
})();
