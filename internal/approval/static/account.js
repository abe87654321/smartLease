(function () {
  "use strict";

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

  var printBtn = document.getElementById("print-btn");
  if (printBtn) {
    printBtn.addEventListener("click", function () {
      window.print();
    });
  }

  var signInBtn = document.getElementById("sign-in-btn");
  if (signInBtn) {
    signInBtn.addEventListener("click", function () {
      signInBtn.disabled = true;
      setStatus("Waiting for your passkey…");
      post("/account/sign-in/begin", null, "")
        .then(function (options) {
          return prepareAssertion(options);
        })
        .then(function (cred) {
          return post("/account/sign-in/finish", JSON.stringify(credentialToJSON(cred)), "application/json");
        })
        .then(function (result) {
          window.location.href = result.next || "/account/models";
        })
        .catch(function (err) {
          setStatus("Passkey sign-in failed: " + err.message);
          signInBtn.disabled = false;
        });
    });
  }
})();
