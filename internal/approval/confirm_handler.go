package approval

import (
	"errors"
	"net/http"
	"strings"
)

func (h *Handler) confirmID(r *http.Request) string {
	return strings.TrimSpace(r.PathValue("id"))
}

func (h *Handler) handleConfirmPage(w http.ResponseWriter, r *http.Request) {
	id := h.confirmID(r)
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if id == "" {
		h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not found", Message: "This confirmation does not exist."})
		return
	}
	view := ConfirmationView{ConfirmationID: id, CSRF: s.CSRF}
	if s.UserID != "" {
		conf, err := h.svc.Confirmation(r.Context(), id)
		if err != nil {
			if errors.Is(err, ErrConfirmationNotFound) {
				h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not found", Message: "This confirmation does not exist."})
				return
			}
			h.serverError(w)
			return
		}
		if conf.WalletUserID != s.UserID {
			h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not found", Message: "This confirmation is not available for this account."})
			return
		}
		view = ConfirmationViewFor(conf, h.svc.Now())
		view.LoggedIn = true
		view.CSRF = s.CSRF
	}
	h.render(w, http.StatusOK, "confirm.html", view)
}

func (h *Handler) handleConfirmLoginBegin(w http.ResponseWriter, r *http.Request) {
	id := h.confirmID(r)
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if !requireHeaderCSRF(w, r, s) {
		return
	}
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid confirmation")
		return
	}
	assertion, sd, err := h.svc.StartDiscoverableLogin()
	if err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	s.Ceremony = &Ceremony{Kind: CeremonyConfirmLogin, WebAuthn: sd, ConfirmID: id}
	if err := h.saveSession(w, s); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, assertion)
}

func (h *Handler) handleConfirmLoginFinish(w http.ResponseWriter, r *http.Request) {
	id := h.confirmID(r)
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if !requireHeaderCSRF(w, r, s) {
		return
	}
	if s.Ceremony == nil || s.Ceremony.Kind != CeremonyConfirmLogin || s.Ceremony.WebAuthn == nil || s.Ceremony.ConfirmID != id {
		writeJSONError(w, http.StatusBadRequest, "no login in progress")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	userID, err := h.svc.FinishLogin(r.Context(), *s.Ceremony.WebAuthn, r)
	if err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	s.UserID = userID
	s.Ceremony = nil
	if err := h.saveSession(w, s); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"next": "/confirm/" + id})
}

func (h *Handler) confirmForUser(r *http.Request, userID, id string) (Confirmation, error) {
	conf, err := h.svc.Confirmation(r.Context(), id)
	if err != nil {
		return Confirmation{}, err
	}
	if conf.WalletUserID != userID {
		return Confirmation{}, ErrConfirmationForbidden
	}
	return conf, nil
}

func (h *Handler) handleConfirmApproveBegin(w http.ResponseWriter, r *http.Request) {
	id := h.confirmID(r)
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if !requireHeaderCSRF(w, r, s) {
		return
	}
	if s.UserID == "" {
		writeJSONError(w, http.StatusBadRequest, "not signed in")
		return
	}
	conf, err := h.confirmForUser(r, s.UserID, id)
	if err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	if conf.Status == ConfirmationExpired || !h.svc.Now().Before(conf.Deadline) {
		status := approvalErrorStatus(ErrConfirmationExpired)
		writeJSONError(w, status, publicErrorMessage(status, ErrConfirmationExpired))
		return
	}
	if conf.Status != ConfirmationPending {
		status := approvalErrorStatus(ErrConfirmationNotPending)
		writeJSONError(w, status, publicErrorMessage(status, ErrConfirmationNotPending))
		return
	}
	assertion, sd, err := h.svc.StartAssertion(r.Context(), s.UserID)
	if err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	s.Ceremony = &Ceremony{Kind: CeremonyConfirmApprove, UserID: s.UserID, WebAuthn: sd, ConfirmID: id}
	if err := h.saveSession(w, s); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, assertion)
}

func (h *Handler) handleConfirmApproveFinish(w http.ResponseWriter, r *http.Request) {
	id := h.confirmID(r)
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if !requireHeaderCSRF(w, r, s) {
		return
	}
	if s.UserID == "" || s.Ceremony == nil || s.Ceremony.Kind != CeremonyConfirmApprove ||
		s.Ceremony.WebAuthn == nil || s.Ceremony.UserID != s.UserID || s.Ceremony.ConfirmID != id {
		writeJSONError(w, http.StatusBadRequest, "no approval in progress")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := h.svc.FinishAssertion(r.Context(), s.UserID, *s.Ceremony.WebAuthn, r); err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	conf, token, err := h.svc.ApproveConfirmation(r.Context(), s.UserID, id)
	if err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	s.Ceremony = nil
	if err := h.saveSession(w, s); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":          "approved",
		"confirmation_id": conf.ID,
		"human_token":     token,
	})
}
