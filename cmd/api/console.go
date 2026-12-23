package main

// B3-09: composition-root adapter from the approval console to the lessor
// domain. The approval web layer must not import internal/lessor (web stays
// decoupled from the domain), so the console depends on its narrow
// ConsoleData interface and this file implements it over the lessor
// service, mapping the domain sentinels onto the console errors.

import (
	"context"
	"errors"
	"time"

	"github.com/ql/compute-lease/internal/approval"
	"github.com/ql/compute-lease/internal/lessor"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/sla"
)

// maintenanceScheduler is the SLA service seam for scheduling region
// maintenance windows from the audited admin console.
type maintenanceScheduler interface {
	ScheduleMaintenance(ctx context.Context, in sla.MaintenanceInput) (sla.MaintenanceWindowResult, error)
}

// consoleData implements approval.ConsoleData over the lessor service.
type consoleData struct {
	svc lessorService
	sla maintenanceScheduler
}

// --- Owner console --------------------------------------------------------

func (c consoleData) ConsoleProfile(ctx context.Context, userID string) (approval.ConsoleProfile, error) {
	p, err := c.svc.ConsoleProfile(ctx, userID)
	if err != nil {
		return approval.ConsoleProfile{}, mapConsoleError(err)
	}
	return approval.ConsoleProfile{
		LessorID:        p.LessorID,
		DisplayName:     p.DisplayName,
		HardwareSummary: p.HardwareSummary,
		Region:          p.Region,
		Status:          p.Status,
		ReputationScore: p.ReputationScore,
		UptimePct:       p.UptimePct,
		ReputationTier:  p.ReputationTier,
	}, nil
}

func (c consoleData) ConsoleNodes(ctx context.Context, userID string) ([]approval.ConsoleNode, error) {
	nodes, err := c.svc.ConsoleNodes(ctx, userID)
	if err != nil {
		return nil, mapConsoleError(err)
	}
	out := make([]approval.ConsoleNode, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, approval.ConsoleNode{
			ID:            n.ID,
			NodeClass:     n.NodeClass,
			LocationClass: n.LocationClass,
			Trust:         n.Trust,
			Status:        n.Status,
			Retiring:      n.Retiring,
		})
	}
	return out, nil
}

func (c consoleData) ConsoleCalendar(ctx context.Context, userID string) ([]approval.ConsoleWindow, error) {
	windows, err := c.svc.ConsoleCalendar(ctx, userID)
	if err != nil {
		return nil, mapConsoleError(err)
	}
	out := make([]approval.ConsoleWindow, 0, len(windows))
	for _, w := range windows {
		out = append(out, consoleWindow(w))
	}
	return out, nil
}

func (c consoleData) ConsoleRevenue(ctx context.Context, userID string) (approval.ConsoleRevenue, error) {
	rev, err := c.svc.ConsoleRevenue(ctx, userID)
	if err != nil {
		return approval.ConsoleRevenue{}, mapConsoleError(err)
	}
	accounts := make([]approval.ConsoleAccount, 0, len(rev.Accounts))
	for _, a := range rev.Accounts {
		accounts = append(accounts, approval.ConsoleAccount{
			RegionID:  a.RegionID,
			Currency:  a.Currency,
			Balance:   a.Balance,
			UpdatedAt: a.UpdatedAt,
		})
	}
	months := make([]approval.ConsoleRevenueMonth, 0, len(rev.Months))
	for _, m := range rev.Months {
		months = append(months, approval.ConsoleRevenueMonth{
			RegionID: m.RegionID, Currency: m.Currency, Month: m.Month,
			Accrued: m.Accrued, Reversed: m.Reversed,
		})
	}
	return approval.ConsoleRevenue{LessorID: rev.LessorID, Accounts: accounts, Months: months}, nil
}

func (c consoleData) ConsoleDeclareWindow(ctx context.Context, userID string, in approval.ConsoleDeclareInput) (approval.ConsoleWindow, error) {
	w, err := c.svc.ConsoleDeclareWindow(ctx, userID, lessor.DeclareParams{
		NodeID: in.NodeID, Kind: in.Kind, Weekday: in.Weekday,
		StartLocal: in.StartLocal, EndLocal: in.EndLocal,
		StartsAt: in.StartsAt, EndsAt: in.EndsAt,
	})
	if err != nil {
		return approval.ConsoleWindow{}, mapConsoleError(err)
	}
	return consoleWindow(w), nil
}

func (c consoleData) ConsoleCancelWindow(ctx context.Context, userID, windowID string) (approval.ConsoleWindow, error) {
	w, err := c.svc.ConsoleCancelWindow(ctx, userID, windowID)
	if err != nil {
		return approval.ConsoleWindow{}, mapConsoleError(err)
	}
	return consoleWindow(w), nil
}

func (c consoleData) ConsoleRetireNode(ctx context.Context, userID, nodeID string) (approval.ConsoleRetirement, error) {
	ret, err := c.svc.ConsoleRetireNode(ctx, userID, nodeID)
	if err != nil {
		return approval.ConsoleRetirement{}, mapConsoleError(err)
	}
	return consoleRetirement(ret), nil
}

// ConsoleRequestPayout parses the exact-decimal amount (never a float —
// hard rule 1) and records the stub request. The CURRENCY is the profile
// region's currency (hard rule 10, B3-09 fix round 1): the form value is
// display convenience — an absent value is derived from the profile region,
// a disagreeing one is rejected by the service (422 REGION_MISMATCH, no
// row, no rail call). The IdempotencyKey comes from the rendered form
// (server-issued per render); a re-posted form replays the recorded payout.
func (c consoleData) ConsoleRequestPayout(ctx context.Context, userID string, in approval.ConsolePayoutInput) (approval.ConsolePayout, error) {
	currency := in.Currency
	if currency == "" {
		// Absent form currency: derive it from the profile region (the
		// template always sends it; a hand-built form gets the region's
		// own currency). An unresolvable region fails closed (422).
		profile, err := c.svc.ConsoleProfile(ctx, userID)
		if err != nil {
			return approval.ConsolePayout{}, mapConsoleError(err)
		}
		currency, err = c.svc.RegionCurrency(ctx, profile.Region)
		if err != nil {
			return approval.ConsolePayout{}, mapConsoleError(err)
		}
	}
	amount, err := money.Parse(in.Amount, currency)
	if err != nil {
		return approval.ConsolePayout{}, approval.ErrConsoleInvalid
	}
	rec, err := c.svc.ConsoleRequestPayout(ctx, userID, lessor.PayoutRequest{
		Currency:       currency,
		Amount:         amount,
		IdempotencyKey: in.IdempotencyKey,
	})
	if err != nil {
		return approval.ConsolePayout{}, mapConsoleError(err)
	}
	return approval.ConsolePayout{
		ID:        rec.ID,
		RegionID:  rec.RegionID,
		Currency:  rec.Currency,
		Amount:    rec.Amount.ValueString(),
		Status:    rec.Status,
		CreatedAt: rec.CreatedAt,
	}, nil
}

// --- Admin console --------------------------------------------------------

func (c consoleData) AdminHasRole(ctx context.Context, adminID string) (bool, error) {
	return c.svc.AdminHasRole(ctx, adminID)
}

func (c consoleData) AdminListOnboardings(ctx context.Context, adminID string) ([]approval.ConsoleOnboarding, error) {
	rows, err := c.svc.AdminListOnboardings(ctx, adminID)
	if err != nil {
		return nil, mapConsoleError(err)
	}
	out := make([]approval.ConsoleOnboarding, 0, len(rows))
	for _, r := range rows {
		out = append(out, approval.ConsoleOnboarding{
			ConfirmationID:   r.ConfirmationID,
			AgentID:          r.AgentID,
			AgentDisplayName: r.AgentDisplayName,
			AgentKeyFP:       r.AgentKeyFP,
			UserID:           r.UserID,
			RegionID:         r.RegionID,
			CreatedAt:        r.CreatedAt,
			Deadline:         r.Deadline,
		})
	}
	return out, nil
}

func (c consoleData) AdminListLessors(ctx context.Context, adminID string) ([]approval.ConsoleLessor, error) {
	rows, err := c.svc.AdminListLessors(ctx, adminID)
	if err != nil {
		return nil, mapConsoleError(err)
	}
	out := make([]approval.ConsoleLessor, 0, len(rows))
	for _, r := range rows {
		out = append(out, approval.ConsoleLessor{
			UserID:          r.UserID,
			DisplayName:     r.DisplayName,
			RegionID:        r.RegionID,
			Status:          r.Status,
			ReputationScore: r.ReputationScore,
			UptimePct:       r.UptimePct,
		})
	}
	return out, nil
}

func (c consoleData) AdminListRetirements(ctx context.Context, adminID string) ([]approval.ConsoleRetirement, error) {
	rows, err := c.svc.AdminListRetirements(ctx, adminID)
	if err != nil {
		return nil, mapConsoleError(err)
	}
	out := make([]approval.ConsoleRetirement, 0, len(rows))
	for _, r := range rows {
		out = append(out, approval.ConsoleRetirement{
			NodeID:      r.NodeID,
			OwnerID:     r.OwnerID,
			RegionID:    r.RegionID,
			NodeClass:   r.NodeClass,
			NodeStatus:  r.NodeStatus,
			Status:      r.Status,
			AnnouncedAt: r.AnnouncedAt,
			EffectiveAt: r.EffectiveAt,
		})
	}
	return out, nil
}

func (c consoleData) AdminDenyOnboarding(ctx context.Context, adminID, confirmationID string) error {
	return mapConsoleError(c.svc.AdminDenyOnboarding(ctx, adminID, confirmationID))
}

func (c consoleData) AdminSuspendLessor(ctx context.Context, adminID, lessorUserID string) error {
	return mapConsoleError(c.svc.AdminSuspendLessor(ctx, adminID, lessorUserID))
}

func (c consoleData) AdminShortenRetirement(ctx context.Context, adminID, nodeID string, days int) (approval.ConsoleRetirement, error) {
	ret, err := c.svc.AdminShortenRetirement(ctx, adminID, nodeID, days)
	if err != nil {
		return approval.ConsoleRetirement{}, mapConsoleError(err)
	}
	return consoleRetirement(ret), nil
}

func (c consoleData) AdminRecordDispute(ctx context.Context, adminID string, in approval.ConsoleDisputeInput) error {
	_, err := c.svc.AdminRecordDispute(ctx, adminID, lessor.DisputeParams{
		OwnerID: in.OwnerID,
		NodeID:  in.NodeID,
		RefID:   in.RefID,
		Note:    in.Note,
	})
	return mapConsoleError(err)
}

// AdminScheduleMaintenance schedules a region maintenance window through the
// SLA service after re-checking the acting admin role (defense in depth; the
// handler already gates the admin console). The SLA service records AdminID
// as the audit principal. Domain constraint/input refusals map to
// ErrConsoleInvalid (400) so the admin sees why the window was refused.
func (c consoleData) AdminScheduleMaintenance(ctx context.Context, adminID, regionID string, startsAt, endsAt time.Time) error {
	if c.sla == nil {
		return errors.New("console: maintenance scheduler is not configured")
	}
	isAdmin, err := c.svc.AdminHasRole(ctx, adminID)
	if err != nil {
		return mapConsoleError(err)
	}
	if !isAdmin {
		return approval.ErrConsoleNotAdmin
	}
	_, err = c.sla.ScheduleMaintenance(ctx, sla.MaintenanceInput{
		RegionID: regionID, StartsAt: startsAt, EndsAt: endsAt, AdminID: adminID,
	})
	if err != nil {
		switch {
		case errors.Is(err, sla.ErrInvalidInput),
			errors.Is(err, sla.ErrMaintenanceConstraint),
			errors.Is(err, sla.ErrMaintenanceNoticeTooShort):
			return approval.ErrConsoleInvalid
		}
		return err
	}
	return nil
}

// --- Mappers --------------------------------------------------------------

func consoleWindow(w lessor.CalendarWindow) approval.ConsoleWindow {
	out := approval.ConsoleWindow{
		ID: w.ID, NodeID: w.NodeID, Kind: w.Kind,
		StartsAt: w.StartsAt, EndsAt: w.EndsAt, Status: w.Status,
	}
	if w.Weekday != nil {
		d := *w.Weekday
		out.Weekday = &d
	}
	if w.StartLocal != nil {
		out.StartLocal = *w.StartLocal
	}
	if w.EndLocal != nil {
		out.EndLocal = *w.EndLocal
	}
	return out
}

func consoleRetirement(r lessor.Retirement) approval.ConsoleRetirement {
	return approval.ConsoleRetirement{
		NodeID:      r.NodeID,
		OwnerID:     r.OwnerID,
		RegionID:    r.RegionID,
		NodeClass:   r.NodeClass,
		NodeStatus:  r.NodeStatus,
		Status:      r.Status,
		AnnouncedAt: r.AnnouncedAt,
		EffectiveAt: r.EffectiveAt,
	}
}

// mapConsoleError maps the lessor sentinels onto the approval console
// errors (the web layer never names a domain sentinel).
func mapConsoleError(err error) error {
	switch {
	case errors.Is(err, lessor.ErrProfileNotFound),
		errors.Is(err, lessor.ErrNodeNotFound),
		errors.Is(err, lessor.ErrRetirementNotFound),
		errors.Is(err, lessor.ErrCalendarWindowNotFound),
		errors.Is(err, lessor.ErrOnboardingNotFound),
		errors.Is(err, lessor.ErrAgentNotFound):
		return approval.ErrConsoleNotFound
	case errors.Is(err, lessor.ErrAlreadyLessor),
		errors.Is(err, lessor.ErrOnboardingNotPending),
		errors.Is(err, lessor.ErrOnboardingExpired),
		errors.Is(err, lessor.ErrAlreadyRetiring),
		errors.Is(err, lessor.ErrLessorNotSuspendable),
		errors.Is(err, lessor.ErrRetirementNotShortenable),
		errors.Is(err, lessor.ErrCalendarOverlap),
		errors.Is(err, lessor.ErrCalendarLead),
		errors.Is(err, lessor.ErrCalendarLocked):
		return approval.ErrConsoleConflict
	case errors.Is(err, lessor.ErrInvalidProfile),
		errors.Is(err, lessor.ErrCalendarInvalid),
		errors.Is(err, lessor.ErrInvalidDispute),
		errors.Is(err, lessor.ErrPayoutInvalid):
		return approval.ErrConsoleInvalid
	case errors.Is(err, lessor.ErrNotAdmin):
		return approval.ErrConsoleNotAdmin
	case errors.Is(err, lessor.ErrPayoutRegionMismatch):
		return approval.ErrConsoleMismatch
	default:
		return err
	}
}
