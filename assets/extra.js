(function () {
  "use strict";

  var body = document.body;
  var paletteInputs = Array.prototype.slice.call(
    document.querySelectorAll('.md-header__option input[name="__palette"]')
  );
  var paletteLabels = Array.prototype.slice.call(
    document.querySelectorAll('.md-header__option label[for^="__palette"]')
  );

  function applyPalette(input) {
    if (!input) {
      return;
    }
    ["scheme", "primary", "accent"].forEach(function (key) {
      var value = input.getAttribute("data-md-color-" + key);
      if (value) {
        body.setAttribute("data-md-color-" + key, value);
      }
    });
    var scheme = input.getAttribute("data-md-color-scheme");
    var simple = scheme === "slate" ? "dark" : "light";
    var index = paletteInputs.indexOf(input);
    try {
      var scope = new URL(".", location);
      var value = {
        index: index < 0 ? 0 : index,
        color: {
          media: input.getAttribute("data-md-color-media") || "",
          scheme: scheme,
          primary: input.getAttribute("data-md-color-primary"),
          accent: input.getAttribute("data-md-color-accent")
        }
      };
      localStorage.setItem(scope.pathname + ".__palette", JSON.stringify(value));
      localStorage.setItem("multisig-theme", simple);
    } catch (error) {
      /* Ignore storage failures. */
    }
    try {
      window.name = "multisig-theme:" + simple;
    } catch (error) {
      /* Ignore window name failures. */
    }
  }

  function syncPaletteLabels() {
    paletteLabels.forEach(function (label) {
      var target = document.getElementById(label.getAttribute("for"));
      if (target) {
        label.hidden = target.checked;
      }
    });
  }

  paletteInputs.forEach(function (input) {
    input.addEventListener("change", function () {
      if (input.checked) {
        applyPalette(input);
        syncPaletteLabels();
      }
    });
  });

  if (paletteInputs.length) {
    var checked = paletteInputs.filter(function (input) {
      return input.checked;
    });
    if (!checked.length) {
      var scheme = body.getAttribute("data-md-color-scheme") || "default";
      var matching = paletteInputs.filter(function (input) {
        return input.getAttribute("data-md-color-scheme") === scheme;
      });
      if (matching.length) {
        matching[0].checked = true;
      }
    }
    syncPaletteLabels();
  }

  if (location.protocol !== "file:") {
    return;
  }

  var script = document.createElement("script");
  script.src = "assets/search-fallback.js";
  script.onload = setupFileSearch;
  document.head.appendChild(script);

  function setupFileSearch() {
    var input = document.querySelector(".md-search__input");
    var results = document.querySelector(".md-search-result__list");
    var meta = document.querySelector(".md-search-result__meta");
    var toggle = document.getElementById("__search");
    var index = window.MULTISIG_SEARCH_INDEX;
    if (!input || !results || !meta || !index || !Array.isArray(index.docs)) {
      return;
    }

    function openSearch() {
      if (toggle) {
        toggle.checked = true;
      }
    }

    function escapeHtml(value) {
      return String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }

    function highlight(text, query) {
      var lower = text.toLowerCase();
      var index = lower.indexOf(query);
      if (index < 0) {
        return escapeHtml(text);
      }
      return (
        escapeHtml(text.slice(0, index)) +
        "<mark>" +
        escapeHtml(text.slice(index, index + query.length)) +
        "</mark>" +
        escapeHtml(text.slice(index + query.length))
      );
    }

    function snippet(text, query) {
      var clean = String(text || "").replace(/\s+/g, " ").trim();
      var lower = clean.toLowerCase();
      var index = lower.indexOf(query);
      if (index < 0) {
        return escapeHtml(clean.slice(0, 180)) + (clean.length > 180 ? "..." : "");
      }
      var start = Math.max(0, index - 55);
      var end = Math.min(clean.length, index + query.length + 125);
      return (
        (start > 0 ? "..." : "") +
        highlight(clean.slice(start, end), query) +
        (end < clean.length ? "..." : "")
      );
    }

    function render(query) {
      var clean = String(query || "").trim().toLowerCase();
      if (clean.length < 2) {
        results.innerHTML = "";
        meta.textContent = "Type to start searching";
        return;
      }

      var matches = index.docs
        .map(function (doc) {
          var title = String(doc.title || "").toLowerCase();
          var text = String(doc.text || "").toLowerCase();
          var score = 0;
          if (title.indexOf(clean) >= 0) {
            score += 80;
          }
          if (text.indexOf(clean) >= 0) {
            score += 15;
          }
          var count = text.split(clean).length - 1;
          score += Math.min(count, 8);
          return { doc: doc, score: score };
        })
        .filter(function (item) {
          return item.score > 0;
        })
        .sort(function (left, right) {
          return right.score - left.score;
        })
        .slice(0, 10)
        .map(function (item) {
          return item.doc;
        });

      if (!matches.length) {
        results.innerHTML = "";
        meta.textContent = "No matching documents";
        return;
      }

      meta.textContent = matches.length + " matching documents";
      results.innerHTML = matches
        .map(function (doc) {
          return (
            '<li class="md-search-result__item">' +
            '<a href="' +
            escapeHtml(doc.location) +
            '" class="md-search-result__link" tabindex="-1">' +
            '<article class="md-search-result__article md-typeset">' +
            '<div class="md-search-result__icon md-icon"></div>' +
            "<h1>" +
            escapeHtml(doc.title) +
            "</h1>" +
            "<p>" +
            snippet(doc.text, clean) +
            "</p>" +
            "</article>" +
            "</a>" +
            "</li>"
          );
        })
        .join("");
    }

    input.addEventListener("focus", openSearch);
    input.addEventListener("click", openSearch);
    input.addEventListener("input", function () {
      openSearch();
      render(input.value);
    });
    input.addEventListener("keydown", function (event) {
      openSearch();
      if (event.key === "Enter") {
        event.preventDefault();
      }
    });
  }
})();
