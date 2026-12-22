# go-fcm-token-generator

![Go Version](https://img.shields.io/badge/Go-1.23%2B-00ADD8?logo=go&logoColor=white)

A lightweight Go CLI tool to generate short-lived **OAuth 2.0 Bearer access tokens** from a Firebase service account for testing and debugging **Firebase Cloud Messaging (FCM) HTTP v1** API requests.

---

## Features

- Reads a base64-encoded Google service account JSON from `SERVICE_ACCOUNT_B64` (via `.env` or exported shell environment variables).
- Validates the decoded service account JSON structure before requesting credentials.
- Optionally verifies service account access against the target project via the **Cloud Resource Manager API** (can be skipped with `-skip-verify`).
- Generates an OAuth 2.0 access token scoped to `https://www.googleapis.com/auth/firebase.messaging`.
- Supports human-readable output or structured `-json` output for scripting with `jq` and `curl`.

---

## Prerequisites

- **Go 1.23+**
- A **Firebase Service Account JSON** key downloaded from **Firebase Console -> Project Settings -> Service Accounts -> Generate new private key**.
- IAM permissions on the service account:
  - **Firebase Cloud Messaging Admin** (or `cloudmessaging.messages.create`) to send FCM messages.
  - **Viewer / Browser** (`resourcemanager.projects.get`) if running project access verification (or pass `-skip-verify` when using a minimal FCM-only service account).

---

## Installation

Install directly with Go:

```bash
go install github.com/andhikaprbw/go-fcm-token-generator@latest
```

Or clone and build locally:

```bash
git clone https://github.com/andhikaprbw/go-fcm-token-generator.git
cd go-fcm-token-generator
go build -o go-fcm-token-generator .
```

---

## Configuration

1. Base64-encode your service account JSON without line wraps:

   **Linux / macOS:**

   ```bash
   # Linux
   base64 -w 0 service-account.json

   # macOS
   base64 -i service-account.json | tr -d '\n'
   ```

   **Windows PowerShell:**

   ```powershell
   [Convert]::ToBase64String([IO.File]::ReadAllBytes("service-account.json"))
   ```

2. Copy `.env.example` to `.env` and fill in your values (or export the variables directly in your shell):

   ```bash
   cp .env.example .env
   ```

   ```env
   SERVICE_ACCOUNT_B64=eyJ0eXBlIjoic2VydmljZV9hY2NvdW50Ii...
   FIREBASE_PROJECT_ID=your-firebase-project-id
   ```

> **Security Note:** Never commit `.env`, raw service account JSON files, or `.b64` files to version control. They are ignored by `.gitignore`.

---

## Usage

Run with `go run` or the compiled binary:

```bash
go run .
```

### CLI Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-env` | `.env` | Path to an optional `.env` file |
| `-json` | `false` | Print token details in JSON format |
| `-skip-verify` | `false` | Skip Cloud Resource Manager project access check |
| `-timeout` | `15s` | HTTP timeout for verification and token requests |

### Example Output

**Default text output:**

```text
2026/12/23 02:30:00 Project your-firebase-project-id access verified.
Firebase Access Token:
ya29.a0AfH6SM...
Expires At: 2026-12-23T03:30:00Z
```

**JSON output (`-json -skip-verify`):**

```bash
go run . -json -skip-verify
```

```json
{
  "project_id": "your-firebase-project-id",
  "access_token": "ya29.a0AfH6SM...",
  "token_type": "Bearer",
  "expires_at": "2026-12-23T03:30:00Z"
}
```

### Testing with FCM HTTP v1 API

You can pipe the generated token directly into a `curl` request:

```bash
TOKEN=$(go run . -json -skip-verify | jq -r '.access_token')

curl -X POST \
  "https://fcm.googleapis.com/v1/projects/${FIREBASE_PROJECT_ID}/messages:send" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "message": {
      "token": "TARGET_DEVICE_FCM_TOKEN",
      "notification": {
        "title": "Hello from Go",
        "body": "FCM HTTP v1 test message"
      }
    }
  }'
```

---

## Development

Run static checks and unit tests:

```bash
go vet ./...
go test -race -v ./...
```
