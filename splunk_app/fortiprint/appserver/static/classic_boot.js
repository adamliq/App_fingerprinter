// Loads the FortiPrint page bundle into the classic dashboard's HTML panel.
(function () {
  "use strict";
  window.FORTIPRINT_MANUAL = true;
  var C = window.$C || {};
  var seg = location.pathname.split("/").filter(Boolean);
  var locale = C.LOCALE || seg[0] || "en-US";
  var root = C.MRSPARKLE_ROOT_PATH || "";
  var script = document.createElement("script");
  script.src = root + "/" + locale + "/static/app/fortiprint/pages/fortiprint.js";
  script.onload = function () {
    var tries = 0;
    (function wait() {
      var el = document.getElementById("fortiprint-classic-root");
      if (el && window.FortiPrint) { window.FortiPrint.mount(el); return; }
      if (tries++ < 100) setTimeout(wait, 100);
    })();
  };
  document.head.appendChild(script);
})();
