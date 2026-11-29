// App form: show only the fields of each method slot's chosen Source.
// Without this script every field is shown and the form still works.
(function () {
  "use strict";
  function sync(slot) {
    var select = slot.querySelector("select[data-kind-select]");
    if (!select) return;
    var kind = select.value;
    slot.querySelectorAll("[data-kinds]").forEach(function (el) {
      var kinds = el.getAttribute("data-kinds").split(" ");
      el.hidden = kind === "" || kinds.indexOf(kind) < 0;
    });
    var label = slot.querySelector(".slot-kind");
    var summary = slot.querySelector("summary");
    if (summary) {
      if (!label) {
        label = document.createElement("span");
        label.className = "slot-kind";
        summary.appendChild(document.createTextNode(" "));
        summary.appendChild(label);
      }
      label.textContent = kind ? select.options[select.selectedIndex].text : "";
    }
  }
  function init(root) {
    root.querySelectorAll("[data-slot]").forEach(function (slot) {
      var select = slot.querySelector("select[data-kind-select]");
      if (select) select.addEventListener("change", function () { sync(slot); });
      sync(slot);
    });
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () { init(document); });
  } else {
    init(document);
  }
})();
