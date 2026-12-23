package main

// Shared composition-root wiring helpers for the node control service.

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/pricing"
)

// settleProvisioningFail wires nodes.Config.SettleProvisioningFail to the
// provisioning-failure hold release (full hold released, no charge) shared by
// both composition roots (the node control listener and the API handler):
// ErrNoOpenHold is a no-op, and a lease that stopped being provisioning maps
// to the nodes invalid-state sentinel (guarded transition/rollback).
func settleProvisioningFail(catalog *pricing.Catalog) func(ctx context.Context, tx pgx.Tx, leaseID string, now time.Time) error {
	return func(ctx context.Context, tx pgx.Tx, leaseID string, now time.Time) error {
		_, err := billing.SettleProvisioningFailInTx(ctx, tx, catalog, leaseID, now, 0)
		if errors.Is(err, billing.ErrNoOpenHold) {
			return nil
		}
		if errors.Is(err, billing.ErrLeaseNotActive) || errors.Is(err, billing.ErrLeaseNotFound) {
			return nodes.ErrInvalidStateTransition
		}
		return err
	}
}
