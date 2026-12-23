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

  function postForm(url, body) {
    return fetch(url, {
      method: "POST",
      headers: { "X-CSRF-Token": csrf },
      body: body
    }).then(handleResponse);
  }

  function postJSON(url, body) {
    return fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrf
      },
      body: JSON.stringify(body)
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
    if (cred.response.attestationObject) {
      response.attestationObject = bufToB64(cred.response.attestationObject);
    }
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

  var registerBtn = document.getElementById("register-btn");
  if (registerBtn) {
    registerBtn.addEventListener("click", function () {
      setStatus("Preparing passkey…");
      postForm("/link/passkey/register/begin")
        .then(function (options) {
          var pk = options.publicKey;
          pk.challenge = b64ToBuf(pk.challenge);
          pk.user.id = b64ToBuf(pk.user.id);
          if (pk.excludeCredentials) {
            pk.excludeCredentials = pk.excludeCredentials.map(function (c) {
              return Object.assign({}, c, { id: b64ToBuf(c.id) });
            });
          }
          return navigator.credentials.create({ publicKey: pk });
        })
        .then(function (cred) {
          return postJSON("/link/passkey/register/finish", credentialToJSON(cred));
        })
        .then(function (result) {
          var codes = result.recovery_codes || [];
          var next = result.next || "/link/approve";
          if (codes.length > 0) {
            var panel = document.getElementById("recovery-panel");
            var pre = document.getElementById("recovery-codes");
            var cont = document.getElementById("recovery-continue");
            if (panel && pre && cont) {
              pre.textContent = codes.join("\n");
              panel.hidden = false;
              setStatus("Save your recovery codes before continuing.");
              cont.addEventListener("click", function () {
                window.location.href = next;
              });
              return;
            }
            window.alert("Save these recovery codes now:\n\n" + codes.join("\n"));
          }
          window.location.href = next;
        })
        .catch(function (err) {
          setStatus("Passkey registration failed: " + err.message);
        });
    });
  }

  var loginBtn = document.getElementById("login-btn");
  if (loginBtn) {
    loginBtn.addEventListener("click", function () {
      setStatus("Waiting for your passkey…");
      postForm("/link/passkey/login/begin")
        .then(function (options) {
          var pk = options.publicKey;
          pk.challenge = b64ToBuf(pk.challenge);
          if (pk.allowCredentials) {
            pk.allowCredentials = pk.allowCredentials.map(function (c) {
              return Object.assign({}, c, { id: b64ToBuf(c.id) });
            });
          }
          return navigator.credentials.get({ publicKey: pk });
        })
        .then(function (cred) {
          return postJSON("/link/passkey/login/finish", credentialToJSON(cred));
        })
        .then(function (result) {
          window.location.href = result.next || "/link/approve";
        })
        .catch(function (err) {
          setStatus("Passkey sign-in failed: " + err.message);
        });
    });
  }

  var recoverBtn = document.getElementById("recover-btn");
  if (recoverBtn) {
    recoverBtn.addEventListener("click", function () {
      var input = document.getElementById("recovery-code");
      var code = input ? input.value : "";
      setStatus("Checking your recovery code…");
      postJSON("/link/passkey/recover/begin", { code: code })
        .then(function (options) {
          var pk = options.publicKey;
          pk.challenge = b64ToBuf(pk.challenge);
          pk.user.id = b64ToBuf(pk.user.id);
          if (pk.excludeCredentials) {
            pk.excludeCredentials = pk.excludeCredentials.map(function (c) {
              return Object.assign({}, c, { id: b64ToBuf(c.id) });
            });
          }
          return navigator.credentials.create({ publicKey: pk });
        })
        .then(function (cred) {
          return postJSON("/link/passkey/recover/finish", credentialToJSON(cred));
        })
        .then(function (result) {
          window.location.href = result.next || "/link";
        })
        .catch(function (err) {
          setStatus("Recovery failed: " + err.message);
        });
    });
  }

  var regenBtn = document.getElementById("regen-codes-btn");
  if (regenBtn) {
    regenBtn.addEventListener("click", function () {
      regenBtn.disabled = true;
      setStatus("Confirm with your passkey…");
      postJSON("/link/recovery/codes/begin", {})
        .then(function (options) {
          var pk = options.publicKey;
          pk.challenge = b64ToBuf(pk.challenge);
          if (pk.allowCredentials) {
            pk.allowCredentials = pk.allowCredentials.map(function (c) {
              return Object.assign({}, c, { id: b64ToBuf(c.id) });
            });
          }
          return navigator.credentials.get({ publicKey: pk });
        })
        .then(function (cred) {
          return postJSON("/link/recovery/codes", credentialToJSON(cred));
        })
        .then(function (result) {
          var pre = document.getElementById("regen-codes");
          if (pre) {
            pre.textContent = (result.recovery_codes || []).join("\n");
            pre.hidden = false;
          }
          setStatus("Save these recovery codes now; they will not be shown again.");
          regenBtn.disabled = false;
        })
        .catch(function (err) {
          setStatus("Could not generate recovery codes: " + err.message);
          regenBtn.disabled = false;
        });
    });
  }

  var approveForm = document.getElementById("approve-form");
  if (approveForm) {
    approveForm.addEventListener("submit", function (event) {
      event.preventDefault();
      var approveBtn = document.getElementById("approve-btn");
      if (approveBtn) {
        approveBtn.disabled = true;
      }
      setStatus("Preparing approval…");
      var formData = new URLSearchParams(new FormData(approveForm));
      postForm("/link/approve/begin", formData)
        .then(function (options) {
          setStatus("Confirm with your passkey…");
          var pk = options.publicKey;
          pk.challenge = b64ToBuf(pk.challenge);
          if (pk.allowCredentials) {
            pk.allowCredentials = pk.allowCredentials.map(function (c) {
              return Object.assign({}, c, { id: b64ToBuf(c.id) });
            });
          }
          return navigator.credentials.get({ publicKey: pk });
        })
        .then(function (cred) {
          return postJSON("/link/approve/finish", credentialToJSON(cred));
        })
        .then(function (result) {
          window.location.href = result.next || "/link/done";
        })
        .catch(function (err) {
          setStatus("Approval failed: " + err.message);
          if (approveBtn) {
            approveBtn.disabled = false;
          }
        });
    });
  }
})();
