package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/joho/godotenv"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const (
	scopeFirebaseMessaging = "https://www.googleapis.com/auth/firebase.messaging"
	scopeCloudPlatform     = "https://www.googleapis.com/auth/cloud-platform"

	defaultResourceManagerURL = "https://cloudresourcemanager.googleapis.com"
	defaultEnvFile            = ".env"
	defaultHTTPTimeout        = 15 * time.Second
	maxErrorBodyBytes         = 1 << 20 // 1 MiB

	envServiceAccountB64 = "SERVICE_ACCOUNT_B64"
	envFirebaseProjectID = "FIREBASE_PROJECT_ID"

	expectedCredentialType = "service_account"
)

type cliOptions struct {
	EnvFile    string
	SkipVerify bool
	JSONOutput bool
	Timeout    time.Duration
}

type config struct {
	ServiceAccountJSON []byte
	ProjectID          string
	SkipVerify         bool
	JSONOutput         bool
	Timeout            time.Duration
	ResourceManagerURL string
}

type tokenOutput struct {
	ProjectID   string `json:"project_id"`
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresAt   string `json:"expires_at"`
}

type serviceAccountMetadata struct {
	Type        string `json:"type"`
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
}

type tokenSourceFn func(ctx context.Context, serviceAccountJSON []byte, scope string) (oauth2.TokenSource, error)

func main() {
	opts := parseFlags(os.Args[1:])
	if err := runCLI(context.Background(), opts, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func parseFlags(args []string) cliOptions {
	fs := flag.NewFlagSet("go-fcm-token-generator", flag.ExitOnError)
	envFile := fs.String("env", defaultEnvFile, "Path to optional .env file")
	skipVerify := fs.Bool("skip-verify", false, "Skip Cloud Resource Manager project access verification")
	jsonOutput := fs.Bool("json", false, "Output token details in JSON format")
	timeout := fs.Duration("timeout", defaultHTTPTimeout, "HTTP timeout for verification and token requests")

	_ = fs.Parse(args)

	return cliOptions{
		EnvFile:    *envFile,
		SkipVerify: *skipVerify,
		JSONOutput: *jsonOutput,
		Timeout:    *timeout,
	}
}

func runCLI(ctx context.Context, opts cliOptions, stdout, stderr io.Writer) error {
	if err := loadDotEnv(opts.EnvFile); err != nil {
		return err
	}

	cfg, err := loadConfigFromEnv(opts)
	if err != nil {
		return err
	}

	client := &http.Client{Timeout: cfg.Timeout}
	return run(ctx, cfg, stdout, stderr, client, defaultTokenSource)
}

func loadDotEnv(path string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}

	err := godotenv.Load(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("load env file %q: %w", path, err)
	}

	return nil
}

func loadConfigFromEnv(opts cliOptions) (config, error) {
	if opts.Timeout <= 0 {
		return config{}, fmt.Errorf("timeout must be positive, got %s", opts.Timeout)
	}

	serviceAccountJSON, err := decodeServiceAccountB64(os.Getenv(envServiceAccountB64))
	if err != nil {
		return config{}, err
	}

	if err := validateServiceAccountJSON(serviceAccountJSON); err != nil {
		return config{}, err
	}

	projectID := strings.TrimSpace(os.Getenv(envFirebaseProjectID))
	if projectID == "" {
		return config{}, fmt.Errorf("environment variable %s is not set", envFirebaseProjectID)
	}

	return config{
		ServiceAccountJSON: serviceAccountJSON,
		ProjectID:          projectID,
		SkipVerify:         opts.SkipVerify,
		JSONOutput:         opts.JSONOutput,
		Timeout:            opts.Timeout,
		ResourceManagerURL: defaultResourceManagerURL,
	}, nil
}

func decodeServiceAccountB64(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("environment variable %s is not set", envServiceAccountB64)
	}

	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("decode %s: %w", envServiceAccountB64, err)
	}

	return decoded, nil
}

func validateServiceAccountJSON(data []byte) error {
	var meta serviceAccountMetadata
	if err := json.Unmarshal(data, &meta); err != nil {
		return fmt.Errorf("parse service account JSON: %w", err)
	}

	if meta.Type != expectedCredentialType {
		return fmt.Errorf("invalid credential type %q: expected %q", meta.Type, expectedCredentialType)
	}
	if strings.TrimSpace(meta.ClientEmail) == "" {
		return errors.New("service account JSON is missing client_email")
	}
	if strings.TrimSpace(meta.PrivateKey) == "" {
		return errors.New("service account JSON is missing private_key")
	}

	return nil
}

func defaultTokenSource(ctx context.Context, serviceAccountJSON []byte, scope string) (oauth2.TokenSource, error) {
	creds, err := google.CredentialsFromJSON(ctx, serviceAccountJSON, scope)
	if err != nil {
		return nil, fmt.Errorf("parse credentials: %w", err)
	}

	return creds.TokenSource, nil
}

func run(
	ctx context.Context,
	cfg config,
	stdout io.Writer,
	stderr io.Writer,
	client *http.Client,
	getTokenSource tokenSourceFn,
) error {
	logger := log.New(stderr, "", log.LstdFlags)

	if !cfg.SkipVerify {
		verifyCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
		defer cancel()

		cloudTokenSource, err := getTokenSource(verifyCtx, cfg.ServiceAccountJSON, scopeCloudPlatform)
		if err != nil {
			return fmt.Errorf("create verification credentials: %w", err)
		}

		if err := checkProjectAccess(verifyCtx, client, cfg.ResourceManagerURL, cfg.ProjectID, cloudTokenSource); err != nil {
			return fmt.Errorf("project access check failed: %w", err)
		}

		logger.Printf("Project %s access verified.", cfg.ProjectID)
	}

	tokenCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	fcmTokenSource, err := getTokenSource(tokenCtx, cfg.ServiceAccountJSON, scopeFirebaseMessaging)
	if err != nil {
		return fmt.Errorf("create FCM credentials: %w", err)
	}

	token, err := fcmTokenSource.Token()
	if err != nil {
		return fmt.Errorf("obtain FCM access token: %w", err)
	}

	return writeTokenOutput(stdout, cfg.ProjectID, token, cfg.JSONOutput)
}

func checkProjectAccess(
	ctx context.Context,
	client *http.Client,
	baseURL string,
	projectID string,
	tokenSource oauth2.TokenSource,
) error {
	token, err := tokenSource.Token()
	if err != nil {
		return fmt.Errorf("get access token: %w", err)
	}

	endpoint := strings.TrimRight(baseURL, "/") + "/v1/projects/" + url.PathEscape(projectID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token.AccessToken)

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("execute request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	if err != nil {
		return fmt.Errorf("read response body: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	return nil
}

func writeTokenOutput(w io.Writer, projectID string, token *oauth2.Token, asJSON bool) error {
	tokenType := token.TokenType
	if tokenType == "" {
		tokenType = "Bearer"
	}

	if asJSON {
		payload := tokenOutput{
			ProjectID:   projectID,
			AccessToken: token.AccessToken,
			TokenType:   tokenType,
			ExpiresAt:   token.Expiry.UTC().Format(time.RFC3339),
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}

	_, err := fmt.Fprintf(
		w,
		"Firebase Access Token:\n%s\nExpires At: %s\n",
		token.AccessToken,
		token.Expiry.UTC().Format(time.RFC3339),
	)
	return err
}
