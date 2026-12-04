(function () {
  function copyText(text, btn, copyLabel, copiedLabel) {
    function markCopied() {
      btn.textContent = copiedLabel;
      setTimeout(function () {
        btn.textContent = copyLabel;
      }, 1600);
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(markCopied, function () {
        fallbackCopy(text, markCopied);
      });
    } else {
      fallbackCopy(text, markCopied);
    }
  }

  function fallbackCopy(text, onDone) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      onDone();
    } catch (e) {
      // ignore if clipboard blocked
    }
    document.body.removeChild(ta);
  }

  function bindTablist(tabs, onSelect) {
    var list = Array.prototype.slice.call(tabs);
    if (!list.length) return;

    function activate(tab, moveFocus) {
      list.forEach(function (t) {
        t.setAttribute("aria-selected", t === tab ? "true" : "false");
        t.setAttribute("tabindex", t === tab ? "0" : "-1");
      });
      if (moveFocus) {
        tab.focus();
      }
      onSelect(tab);
    }

    list.forEach(function (tab, idx) {
      tab.setAttribute("tabindex", tab.getAttribute("aria-selected") === "true" ? "0" : "-1");
      tab.addEventListener("click", function () {
        activate(tab, false);
      });
      tab.addEventListener("keydown", function (e) {
        var nextIdx = -1;
        if (e.key === "ArrowRight") {
          nextIdx = (idx + 1) % list.length;
        } else if (e.key === "ArrowLeft") {
          nextIdx = (idx - 1 + list.length) % list.length;
        } else if (e.key === "Home") {
          nextIdx = 0;
        } else if (e.key === "End") {
          nextIdx = list.length - 1;
        }
        if (nextIdx >= 0) {
          e.preventDefault();
          activate(list[nextIdx], true);
        }
      });
    });
  }

  window.initSeaOtterPage = function (config) {
    var modeData = config.modeData;
    var installMap = config.installMap;
    var copyLabel = config.copyLabel || "复制";
    var copiedLabel = config.copiedLabel || "已复制";

    var termTitle = document.getElementById("term-title");
    var termCmd = document.getElementById("term-cmd");
    var termOutput = document.getElementById("term-output");
    var copyTermBtn = document.getElementById("copy-term-btn");
    var activeCmd = modeData.scan.cmd;

    function renderMode(key) {
      var item = modeData[key] || modeData.scan;
      activeCmd = item.cmd;
      termTitle.textContent = item.title;
      termCmd.textContent = "$ " + item.cmd;
      termOutput.innerHTML = item.lines
        .map(function (line) {
          return '<div class="term-line">' + line + "</div>";
        })
        .join("");
    }

    bindTablist(document.querySelectorAll(".mode-pill"), function (tab) {
      renderMode(tab.getAttribute("data-mode"));
    });

    if (copyTermBtn) {
      copyTermBtn.addEventListener("click", function () {
        copyText(activeCmd, copyTermBtn, config.termCopyLabel || copyLabel, copiedLabel);
      });
    }

    renderMode("scan");

    var installCode = document.getElementById("install-code").querySelector("code");
    var installNote = document.getElementById("install-note");
    bindTablist(document.querySelectorAll(".seg-btn"), function (tab) {
      var cfg = installMap[tab.getAttribute("data-install")];
      if (!cfg) return;
      installCode.textContent = cfg.code;
      installNote.innerHTML = cfg.note;
    });

    // 为所有代码块挂载一键复制按钮
    var blocks = document.querySelectorAll(".code-block-wrap");
    blocks.forEach(function (wrap) {
      var pre = wrap.querySelector("pre");
      var btn = wrap.querySelector(".code-copy-btn");
      if (!pre || !btn) return;
      btn.addEventListener("click", function () {
        var codeEl = pre.querySelector("code");
        var text = (codeEl ? codeEl.textContent : pre.textContent) || "";
        copyText(text.trim(), btn, copyLabel, copiedLabel);
      });
    });
  };
})();
