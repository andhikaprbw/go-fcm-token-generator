package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func generateTestServiceAccountJSON(t *testing.T) []byte {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	der := x509.MarshalPKCS1PrivateKey(key)
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: der,
	})

	payload := map[string]string{
		"type":                        "service_account",
		"project_id":                  "test-project",
		"private_key_id":              "test-key-id",
		"private_key":                 string(pemBytes),
		"client_email":                "firebase-adminsdk@test-project.iam.gserviceaccount.com",
		"client_id":                   "1234567890",
		"auth_uri":                    "https://accounts.google.com/o/oauth2/auth",
		"token_uri":                   "https://oauth2.googleapis.com/token",
		"auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
	}

	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal test service account: %v", err)
	}

	return data
}

func TestDecodeServiceAccountB64(t *testing.T) {
	rawJSON := `{"type":"service_account"}`
	encoded := base64.StdEncoding.EncodeToString([]byte(rawJSON))

	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{
			name:  "valid base64",
			input: encoded,
			want:  rawJSON,
		},
		{
			name:  "valid base64 with surrounding whitespace",
			input: "  " + encoded + "\n",
			want:  rawJSON,
		},
		{
			name:    "empty string",
			input:   "   ",
			wantErr: true,
		},
		{
			name:    "invalid base64",
			input:   "!!!not-base64!!!",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeServiceAccountB64(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("got %q, want %q", string(got), tc.want)
			}
		})
	}
}

func TestValidateServiceAccountJSON(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{
			name:  "valid service account metadata",
			input: `{"type":"service_account","client_email":"sa@example.com","private_key":"key"}`,
		},
		{
			name:    "invalid json",
			input:   `{`,
			wantErr: true,
		},
		{
			name:    "wrong credential type",
			input:   `{"type":"authorized_user","client_email":"sa@example.com","private_key":"key"}`,
			wantErr: true,
		},
		{
			name:    "missing client_email",
			input:   `{"type":"service_account","private_key":"key"}`,
			wantErr: true,
		},
		{
			name:    "missing private_key",
			input:   `{"type":"service_account","client_email":"sa@example.com"}`,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateServiceAccountJSON([]byte(tc.input))
			if tc.wantErr && err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestLoadDotEnv(t *testing.T) {
	t.Run("missing file is ignored", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "does-not-exist.env")
		if err := loadDotEnv(missing); err != nil {
			t.Fatalf("expected nil error for missing .env, got %v", err)
		}
	})

	t.Run("empty path is ignored", func(t *testing.T) {
		if err := loadDotEnv(""); err != nil {
			t.Fatalf("expected nil error for empty path, got %v", err)
		}
	})

	t.Run("existing env file is loaded", func(t *testing.T) {
		dir := t.TempDir()
		envPath := filepath.Join(dir, ".env")
		if err := os.WriteFile(envPath, []byte("TEST_FCM_ENV_VAR=loaded_value\n"), 0o600); err != nil {
			t.Fatalf("write temp env file: %v", err)
		}
		t.Cleanup(func() {
			_ = os.Unsetenv("TEST_FCM_ENV_VAR")
		})

		if err := loadDotEnv(envPath); err != nil {
			t.Fatalf("loadDotEnv failed: %v", err)
		}
		if got := os.Getenv("TEST_FCM_ENV_VAR"); got != "loaded_value" {
			t.Fatalf("got %q, want %q", got, "loaded_value")
		}
	})
}

func TestLoadConfigFromEnv(t *testing.T) {
	validJSON := `{"type":"service_account","client_email":"sa@example.com","private_key":"key"}`
	validB64 := base64.StdEncoding.EncodeToString([]byte(validJSON))

	t.Run("valid configuration", func(t *testing.T) {
		t.Setenv(envServiceAccountB64, validB64)
		t.Setenv(envFirebaseProjectID, "my-firebase-project")

		cfg, err := loadConfigFromEnv(cliOptions{
			SkipVerify: true,
			JSONOutput: true,
			Timeout:    10 * time.Second,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.ProjectID != "my-firebase-project" {
			t.Fatalf("ProjectID = %q, want %q", cfg.ProjectID, "my-firebase-project")
		}
		if string(cfg.ServiceAccountJSON) != validJSON {
			t.Fatalf("ServiceAccountJSON mismatch")
		}
		if !cfg.SkipVerify || !cfg.JSONOutput {
			t.Fatalf("expected SkipVerify and JSONOutput to be true")
		}
	})

	t.Run("missing project id", func(t *testing.T) {
		t.Setenv(envServiceAccountB64, validB64)
		t.Setenv(envFirebaseProjectID, "")

		if _, err := loadConfigFromEnv(cliOptions{Timeout: 5 * time.Second}); err == nil {
			t.Fatal("expected error for missing FIREBASE_PROJECT_ID")
		}
	})

	t.Run("non-positive timeout", func(t *testing.T) {
		t.Setenv(envServiceAccountB64, validB64)
		t.Setenv(envFirebaseProjectID, "my-firebase-project")

		if _, err := loadConfigFromEnv(cliOptions{Timeout: 0}); err == nil {
			t.Fatal("expected error for zero timeout")
		}
	})
}

func TestDefaultTokenSource(t *testing.T) {
	saJSON := generateTestServiceAccountJSON(t)
	ts, err := defaultTokenSource(context.Background(), saJSON, scopeFirebaseMessaging)
	if err != nil {
		t.Fatalf("defaultTokenSource failed: %v", err)
	}
	if ts == nil {
		t.Fatal("expected non-nil TokenSource")
	}
}

func TestCheckProjectAccess(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				t.Fatalf("method = %s, want GET", r.Method)
			}
			if r.URL.Path != "/v1/projects/my-project" {
				t.Fatalf("path = %s, want /v1/projects/my-project", r.URL.Path)
			}
			if got := r.Header.Get("Authorization"); got != "Bearer verify-token" {
				t.Fatalf("Authorization = %q, want %q", got, "Bearer verify-token")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"projectId":"my-project"}`))
		}))
		defer srv.Close()

		ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "verify-token"})
		err := checkProjectAccess(context.Background(), srv.Client(), srv.URL, "my-project", ts)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("http error status", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"permission denied"}`))
		}))
		defer srv.Close()

		ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "verify-token"})
		err := checkProjectAccess(context.Background(), srv.Client(), srv.URL, "my-project", ts)
		if err == nil {
			t.Fatal("expected error for 403 response")
		}
		if !strings.Contains(err.Error(), "unexpected status 403") {
			t.Fatalf("unexpected error message: %v", err)
		}
	})
}

func TestRun(t *testing.T) {
	expiry := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

	mockProvider := func(_ context.Context, _ []byte, scope string) (oauth2.TokenSource, error) {
		if scope == scopeCloudPlatform {
			return oauth2.StaticTokenSource(&oauth2.Token{
				AccessToken: "cloud-verify-token",
				TokenType:   "Bearer",
				Expiry:      expiry,
			}), nil
		}
		if scope == scopeFirebaseMessaging {
			return oauth2.StaticTokenSource(&oauth2.Token{
				AccessToken: "fcm-access-token",
				TokenType:   "Bearer",
				Expiry:      expiry,
			}), nil
		}
		return nil, errors.New("unexpected scope")
	}

	t.Run("text output with project verification", func(t *testing.T) {
		verified := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			verified = true
			if r.Header.Get("Authorization") != "Bearer cloud-verify-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		var stdout, stderr bytes.Buffer
		cfg := config{
			ServiceAccountJSON: []byte(`{}`),
			ProjectID:          "my-project",
			Timeout:            5 * time.Second,
			ResourceManagerURL: srv.URL,
		}

		if err := run(context.Background(), cfg, &stdout, &stderr, srv.Client(), mockProvider); err != nil {
			t.Fatalf("run failed: %v", err)
		}
		if !verified {
			t.Fatal("expected project verification request to be sent")
		}
		if !strings.Contains(stderr.String(), "Project my-project access verified.") {
			t.Fatalf("expected verification log in stderr, got %q", stderr.String())
		}
		if !strings.Contains(stdout.String(), "fcm-access-token") {
			t.Fatalf("expected token in stdout, got %q", stdout.String())
		}
	})

	t.Run("json output with skip verify", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			t.Fatal("verification server should not be called when SkipVerify is true")
		}))
		defer srv.Close()

		var stdout, stderr bytes.Buffer
		cfg := config{
			ServiceAccountJSON: []byte(`{}`),
			ProjectID:          "my-project",
			SkipVerify:         true,
			JSONOutput:         true,
			Timeout:            5 * time.Second,
			ResourceManagerURL: srv.URL,
		}

		if err := run(context.Background(), cfg, &stdout, &stderr, srv.Client(), mockProvider); err != nil {
			t.Fatalf("run failed: %v", err)
		}

		var out tokenOutput
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal stdout JSON: %v", err)
		}
		if out.ProjectID != "my-project" || out.AccessToken != "fcm-access-token" || out.TokenType != "Bearer" {
			t.Fatalf("unexpected tokenOutput: %+v", out)
		}
		if out.ExpiresAt != "2026-12-23T10:00:00Z" {
			t.Fatalf("ExpiresAt = %q, want 2026-12-23T10:00:00Z", out.ExpiresAt)
		}
	})
}
