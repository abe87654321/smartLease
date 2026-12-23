(function () {
  "use strict";

  // B5-14: refresh the dynamic rows every 30 s without a page reload.
  // Everything on the page still works without JavaScript; refresh is the
  // only enhancement. Errors keep the last rendered rows in place.
  var rows = document.getElementById("market-rows");
  if (!rows) {
    return;
  }
  var url = rows.dataset.refreshUrl || "";
  if (!url) {
    return;
  }
  function refresh() {
    fetch(url, {
      method: "GET",
      credentials: "same-origin",
      headers: { "Accept": "text/html" }
    }).then(function (res) {
      if (!res.ok) {
        throw new Error("refresh failed");
      }
      return res.text();
    }).then(function (html) {
      rows.innerHTML = html;
    }).catch(function () {
      // Keep the last rendered rows; the next tick retries.
    });
  }
  window.setInterval(refresh, 30000);
})();
