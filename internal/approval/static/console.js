(function () {
  "use strict";

  // B3-09 admin console step-up: every audited admin action (deny/suspend/
  // dispute/shorten) goes through a passkey assertion. The form fields are
  // server-validated at /begin and bound to the ceremony; /finish runs the
  // exact bound action for this admin. The page never carries agent
  // credentials (hard rule 3).

  var csrf = document.body.dataset.csrf || "";

  function b64ToBuf(value) {
    var s = value.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) {
      s += "=";
    }
    var binary = atob(s);
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  function bufToB64(value) {
    var bytes = new Uint8Array(value);
    var binary = "";
    for (var i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function post(url, body, contentType) {
    var headers = { "X-CSRF-Token": csrf };
    if (contentType) {
      headers["Content-Type"] = contentType;
    }
    return fetch(url, {
      method: "POST",
      headers: headers,
      body: body
    }).then(handleResponse);
  }

  function handleResponse(res) {
    if (!res.ok) {
      return res.text().then(function (text) {
        var message = "Request failed";
        try {
          var parsed = JSON.parse(text);
          if (parsed && parsed.error) {
            message = parsed.error;
          }
        } catch (e) {
          // ignore non-JSON error body
        }
        throw new Error(message);
      });
    }
    return res.json();
  }

  function setStatus(text) {
    var el = document.getElementById("status");
    if (el) {
      el.textContent = text;
    }
  }

  function credentialToJSON(cred) {
    var response = {
      clientDataJSON: bufToB64(cred.response.clientDataJSON)
    };
    if (cred.response.authenticatorData) {
      response.authenticatorData = bufToB64(cred.response.authenticatorData);
      response.signature = bufToB64(cred.response.signature);
      if (cred.response.userHandle) {
        response.userHandle = bufToB64(cred.response.userHandle);
      }
    }
    return {
      id: bufToB64(cred.rawId),
      rawId: bufToB64(cred.rawId),
      type: cred.type,
      response: response,
      clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {}
    };
  }

  function prepareAssertion(options) {
    var pk = options.publicKey;
    pk.challenge = b64ToBuf(pk.challenge);
    if (pk.allowCredentials) {
      pk.allowCredentials = pk.allowCredentials.map(function (c) {
        return Object.assign({}, c, { id: b64ToBuf(c.id) });
      });
    }
    return navigator.credentials.get({ publicKey: pk });
  }

  // Dispute fields are entered outside the (hidden) form: copy them into
  // the form before the step-up so the server-validated target is complete.
  function syncDisputeForm(form) {
    if (!form || !form.hasAttribute("data-dispute")) {
      return;
    }
    var fields = document.querySelectorAll("[data-dispute-field]");
    for (var i = 0; i < fields.length; i++) {
      var hidden = form.querySelector('input[name="' + fields[i].dataset.disputeField + '"]');
      if (hidden) {
        hidden.value = fields[i].value;
      }
    }
  }

  var buttons = document.querySelectorAll("button[data-console-action]");
  for (var i = 0; i < buttons.length; i++) {
    (function (btn) {
      btn.addEventListener("click", function () {
        var action = btn.dataset.consoleAction;
        var form = document.getElementById(btn.dataset.form);
        var base = "/admin/" + encodeURIComponent(action);
        var body = "";
        if (form) {
          syncDisputeForm(form);
          body = new URLSearchParams(new FormData(form)).toString();
        }
        if (action === "dispute" && (!form || !body)) {
          setStatus("Dispute form is incomplete: owner id and reference are required.");
          return;
        }
        btn.disabled = true;
        setStatus("Preparing " + action + "…");
        post(base + "/begin", body, "application/x-www-form-urlencoded")
          .then(function (options) {
            setStatus("Confirm with your passkey…");
            return prepareAssertion(options);
          })
          .then(function (cred) {
            return post(base + "/finish", JSON.stringify(credentialToJSON(cred)), "application/json");
          })
          .then(function () {
            setStatus(action + " completed.");
            window.location.reload();
          })
          .catch(function (err) {
            setStatus(action + " failed: " + err.message);
            btn.disabled = false;
          });
      });
    })(buttons[i]);
  }
})();
