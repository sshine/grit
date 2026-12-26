(function () {
  const STORAGE_THEME = "grit-theme";
  const STORAGE_MODE = "grit-theme-mode";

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
      button.className = "copy-button";
      button.textContent = "Copy";
      button.addEventListener("click", function () {
        const text = pre.innerText || "";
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

  function copyText(text, button) {
    const original = button.getAttribute("data-label") || button.textContent;
    button.setAttribute("data-label", original);
    const done = function () {
      button.textContent = "Copied";
      window.setTimeout(function () {
        button.textContent = original;
      }, 1400);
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
      const original = button.textContent;
      button.textContent = "Copied";
      window.setTimeout(function () {
        button.textContent = original;
      }, 1400);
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

  function initBindingRows() {
    document.querySelectorAll("[data-binding-rows]").forEach(function (container) {
      const form = container.closest("form") || document;
      const addButton = form.querySelector("[data-add-binding]");
      const template = form.querySelector("template[data-binding-row-template]");
      if (addButton && template) {
        addButton.addEventListener("click", function () {
          if (addButton.disabled) {
            return;
          }
          container.appendChild(template.content.cloneNode(true));
        });
      }
      container.addEventListener("click", function (event) {
        const button = event.target.closest
          ? event.target.closest("[data-remove-binding]")
          : null;
        if (!button || button.disabled) {
          return;
        }
        const row = button.closest("[data-binding-row]");
        if (row) {
          row.remove();
        }
      });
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

  document.addEventListener("DOMContentLoaded", function () {
    applyCurrentPreference();
    initSettings();
    initUploadlessCopyButtons();
    initMermaidDiagrams();
    initFileFilter();
    initRepoFilter();
    initReleaseFilter();
    initDocTabs();
    initCharCounters();
    initBindingRows();
    initRelativeTimes();
    initDropdowns();
  });
})();
