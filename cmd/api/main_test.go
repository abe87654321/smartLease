package main

import (
	"testing"
)

func TestConfigFromEnvDevFakePayments(t *testing.T) {
	t.Setenv("APP_BASE_URL", "https://app.ql.example")
	t.Setenv("SESSION_SECRET", "0123456789abcdef0123456789abcdef")

	tests := []struct {
		name    string
		value   string
		set     bool
		want    bool
		wantErr bool
	}{
		{name: "unset", set: false, want: false},
		{name: "empty", set: true, value: "", want: false},
		{name: "false", set: true, value: "false", want: false},
		{name: "zero", set: true, value: "0", want: false},
		{name: "true", set: true, value: "true", want: true},
		{name: "one", set: true, value: "1", want: true},
		{name: "garbage fails closed", set: true, value: "maybe", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.set {
				t.Setenv("DEV_FAKE_PAYMENTS", tt.value)
			} else {
				// t.Setenv cannot unset; use an empty value which config treats as unset.
				t.Setenv("DEV_FAKE_PAYMENTS", "")
			}
			cfg, err := configFromEnv()
			if tt.wantErr {
				if err == nil {
					t.Fatalf("configFromEnv succeeded with DEV_FAKE_PAYMENTS=%q", tt.value)
				}
				return
			}
			if err != nil {
				t.Fatalf("configFromEnv: %v", err)
			}
			if cfg.DevFakePayments != tt.want {
				t.Errorf("DevFakePayments = %v, want %v", cfg.DevFakePayments, tt.want)
			}
		})
	}
}
