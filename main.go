package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"

	"github.com/joho/godotenv"
	"golang.org/x/oauth2/google"
)

const (
	scopeFirebaseMessaging = "https://www.googleapis.com/auth/firebase.messaging"
	scopeCloudPlatform     = "https://www.googleapis.com/auth/cloud-platform"
)

func main() {
	ctx := context.Background()
	err := godotenv.Load()
	if err != nil {
		log.Fatal("Error loading .env file")
	}

	// Load service account credentials (base64-encoded JSON) from environment
	base64Creds := os.Getenv("SERVICE_ACCOUNT_B64")
	if base64Creds == "" {
		log.Fatal("Environment variable SERVICE_ACCOUNT_B64 is not set")
	}

	projectID := os.Getenv("FIREBASE_PROJECT_ID")
	if projectID == "" {
		log.Fatal("Environment variable FIREBASE_PROJECT_ID is not set")
	}

	// Verify the service account works by checking project access
	if err := checkProjectAccess(ctx, base64Creds, projectID); err != nil {
		log.Fatalf("Project access check failed: %v", err)
	}

	// Decode base64 service account JSON
	jsonBytes, err := base64.StdEncoding.DecodeString(base64Creds)
	if err != nil {
		log.Fatalf("Failed to decode service account JSON: %v", err)
	}

	// Create Firebase credentials with messaging scope
	creds, err := google.CredentialsFromJSON(ctx, jsonBytes, scopeFirebaseMessaging)
	if err != nil {
		log.Fatalf("Failed to parse credentials: %v", err)
	}

	// Get a fresh access token
	token, err := creds.TokenSource.Token()
	if err != nil {
		log.Fatalf("Failed to obtain token: %v", err)
	}

	fmt.Println("Firebase Access Token:")
	fmt.Println(token.AccessToken)
	fmt.Printf("Expires At: %s\n", token.Expiry.String())
}

// checkProjectAccess ensures the provided service account can access the given project
func checkProjectAccess(ctx context.Context, serviceAccountB64, projectID string) error {
	// Decode base64 credentials
	serviceAccountJSON, err := base64.StdEncoding.DecodeString(serviceAccountB64)
	if err != nil {
		return fmt.Errorf("decode base64: %w", err)
	}

	// Create JWT config with cloud-platform scope
	conf, err := google.JWTConfigFromJSON(serviceAccountJSON, scopeCloudPlatform)
	if err != nil {
		return fmt.Errorf("parse JWT config: %w", err)
	}

	// Get access token
	token, err := conf.TokenSource(ctx).Token()
	if err != nil {
		return fmt.Errorf("get token: %w", err)
	}

	// Call Cloud Resource Manager API to check project
	url := fmt.Sprintf("https://cloudresourcemanager.googleapis.com/v1/projects/%s", projectID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token.AccessToken)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("execute request: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d: %s", resp.StatusCode, string(body))
	}

	log.Printf("Project %s access verified successfully.", projectID)
	return nil
}
