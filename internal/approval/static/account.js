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
    if (cred.response.getTransports) {
      response.transports = cred.response.getTransports();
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

  function prepareCreation(creation) {
    var pk = creation.publicKey;
    pk.challenge = b64ToBuf(pk.challenge);
    if (pk.user && pk.user.id) {
      pk.user.id = b64ToBuf(pk.user.id);
    }
    if (pk.excludeCredentials) {
      pk.excludeCredentials = pk.excludeCredentials.map(function (c) {
        return Object.assign({}, c, { id: b64ToBuf(c.id) });
      });
    }
    return navigator.credentials.create({ publicKey: pk });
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

  function clearElement(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function textEl(tag, text, className) {
    var el = document.createElement(tag);
    el.textContent = text;
    if (className) {
      el.className = className;
    }
    return el;
  }

  function showAccountPreview(preview, options, base, actionButton) {
    var box = document.getElementById("account-action-preview");
    if (!box) {
      return;
    }
    clearElement(box);
    box.hidden = false;
    box.appendChild(textEl("h2", preview.title || "Confirm change"));
    if (preview.agentName) {
      var agentLine = preview.agentName + (preview.agentNameUntrusted ? " (Name chosen by the agent)" : "");
      box.appendChild(textEl("p", "Agent: " + agentLine));
    }
    var bullets = preview.bullets || [];
    if (bullets.length > 0) {
      var ul = document.createElement("ul");
      for (var bi = 0; bi < bullets.length; bi++) {
        ul.appendChild(textEl("li", bullets[bi]));
      }
      box.appendChild(ul);
    }
    var rows = preview.rows || [];
    if (rows.length > 0) {
      var wrap = document.createElement("div");
      wrap.className = "table-wrap";
      var table = document.createElement("table");
      var thead = document.createElement("thead");
      var hrow = document.createElement("tr");
      hrow.appendChild(textEl("th", "Setting"));
      hrow.appendChild(textEl("th", "Now"));
      hrow.appendChild(textEl("th", "New"));
      thead.appendChild(hrow);
      table.appendChild(thead);
      var tbody = document.createElement("tbody");
      for (var i = 0; i < rows.length; i++) {
        var tr = document.createElement("tr");
        tr.appendChild(textEl("td", rows[i].label));
        tr.appendChild(textEl("td", rows[i].old));
        tr.appendChild(textEl("td", rows[i].new));
        tbody.appendChild(tr);
      }
      table.appendChild(tbody);
      wrap.appendChild(table);
      box.appendChild(wrap);
    }
    if (preview.note) {
      box.appendChild(textEl("p", preview.note, "muted"));
    }
    var actions = document.createElement("div");
    actions.className = "preview-actions";
    var confirmBtn = textEl("button", "Confirm with passkey");
    confirmBtn.type = "button";
    var cancelBtn = textEl("button", "Cancel", "secondary");
    cancelBtn.type = "button";
    actions.appendChild(confirmBtn);
    actions.appendChild(cancelBtn);
    box.appendChild(actions);
    cancelBtn.addEventListener("click", function () {
      box.hidden = true;
      clearElement(box);
      setStatus("");
      if (actionButton) {
        actionButton.disabled = false;
      }
    });
    confirmBtn.addEventListener("click", function () {
      confirmBtn.disabled = true;
      cancelBtn.disabled = true;
      setStatus("Confirm with your passkey…");
      prepareAssertion(options)
        .then(function (cred) {
          return post(base + "/finish", JSON.stringify(credentialToJSON(cred)), "application/json");
        })
        .then(function (result) {
          if (result && result.status === "passkey_registration" && result.creation) {
            setStatus("Registering your new passkey…");
            return prepareCreation(result.creation).then(function (regCred) {
              return post(base + "/finish", JSON.stringify(credentialToJSON(regCred)), "application/json");
            }).then(function () {
              window.location.reload();
            });
          }
          if (result && result.recovery_codes && result.recovery_codes.length > 0) {
            clearElement(box);
            box.hidden = false;
            box.appendChild(textEl("h2", "New recovery codes"));
            box.appendChild(textEl("p", "Save these recovery codes now. They will not be shown again.", "notice"));
            box.appendChild(textEl("pre", result.recovery_codes.join("\n"), "recovery-codes-pre"));
            setStatus("New recovery codes shown once. Save them now.");
            if (actionButton) {
              actionButton.disabled = false;
            }
            return;
          }
          window.location.reload();
        })
        .catch(function (err) {
          setStatus("Change failed: " + err.message);
          confirmBtn.disabled = false;
          cancelBtn.disabled = false;
          if (actionButton) {
            actionButton.disabled = false;
          }
        });
    });
  }

  // Keyboard-scrollable wide tables/charts. The focusable wrapper is the
  // event target; nested buttons and links keep their normal arrow behaviour.
  var scrollRegions = document.querySelectorAll(".table-wrap[tabindex]");
  for (var si = 0; si < scrollRegions.length; si++) {
    (function (region) {
      region.addEventListener("keydown", function (ev) {
        if (ev.defaultPrevented || ev.altKey || ev.ctrlKey || ev.metaKey) {
          return;
        }
        if (ev.target !== region) {
          return;
        }
        var step = Math.max(80, Math.round(region.clientWidth * 0.7));
        if (ev.key === "ArrowRight") {
          region.scrollLeft += step;
          ev.preventDefault();
        } else if (ev.key === "ArrowLeft") {
          region.scrollLeft -= step;
          ev.preventDefault();
        } else if (ev.key === "Home") {
          region.scrollLeft = 0;
          ev.preventDefault();
        } else if (ev.key === "End") {
          region.scrollLeft = region.scrollWidth;
          ev.preventDefault();
        }
      });
    })(scrollRegions[si]);
  }

  var actionButtons = document.querySelectorAll("button[data-account-action]");
  for (var ai = 0; ai < actionButtons.length; ai++) {
    (function (btn) {
      btn.addEventListener("click", function () {
        var action = btn.dataset.accountAction;
        var form = document.getElementById(btn.dataset.form);
        var base = "/account/action/" + encodeURIComponent(action);
        var body = form ? new URLSearchParams(new FormData(form)).toString() : "";
        btn.disabled = true;
        setStatus("Preparing change…");
        post(base + "/begin", body, "application/x-www-form-urlencoded")
          .then(function (options) {
            if (!options.preview) {
              setStatus("Nothing to preview.");
              btn.disabled = false;
              return;
            }
            setStatus("Check the old and new values, then confirm with your passkey.");
            showAccountPreview(options.preview, options, base, btn);
          })
          .catch(function (err) {
            setStatus("Change failed: " + err.message);
            btn.disabled = false;
          });
      });
    })(actionButtons[ai]);
  }
})();
