package billing

import (
	"errors"
	"fmt"
	"testing"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/region"
)

func TestUsageDeadLetterReasonClassification(t *testing.T) {
	permanent := []struct {
		err  error
		want string
	}{
		{fmt.Errorf("wrap: %w", ErrInvalidInput), "INVALID_BATCH"},
		{fmt.Errorf("wrap: %w", ErrContractNotFound), "CONTRACT_NOT_FOUND"},
		{fmt.Errorf("wrap: %w", ErrContractInvalid), "CONTRACT_INVALID"},
		{fmt.Errorf("wrap: %w", ErrLeaseNotFound), "LEASE_NOT_FOUND"},
		{fmt.Errorf("wrap: %w", ErrWalletNotFound), "WALLET_NOT_FOUND"},
		{fmt.Errorf("wrap: %w", ErrAgentNotFound), "AGENT_NOT_FOUND"},
		{fmt.Errorf("wrap: %w", ErrHoldState), "HOLD_STATE"},
		{fmt.Errorf("wrap: %w", ErrInsufficientBalance), "INSUFFICIENT_BALANCE"},
		{&region.RegionMismatchError{Expected: "cn-gd", Got: "us-east"}, "REGION_MISMATCH"},
		{fmt.Errorf("wrap: %w", money.ErrCurrencyMismatch), "CURRENCY_MISMATCH"},
		{fmt.Errorf("wrap: %w", money.ErrInvalidCurrency), "CURRENCY_MISMATCH"},
	}
	for _, tc := range permanent {
		got, ok := usageDeadLetterReason(tc.err)
		if !ok || got != tc.want {
			t.Errorf("usageDeadLetterReason(%v) = %q,%v, want %q,true", tc.err, got, ok, tc.want)
		}
	}
	for _, transient := range []error{
		errors.New("connection reset"),
		fmt.Errorf("db: %w", contextDeadlineExceededForTest{}),
		ErrUsageBatchAlreadyIngested,
	} {
		if got, ok := usageDeadLetterReason(transient); ok || got != "" {
			t.Errorf("usageDeadLetterReason(%v) = %q,%v, want transient", transient, got, ok)
		}
	}
}

type contextDeadlineExceededForTest struct{}

func (contextDeadlineExceededForTest) Error() string { return "context deadline exceeded" }
