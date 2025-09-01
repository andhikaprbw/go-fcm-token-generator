# Firebase Access Token Generator (Go)

This Go program generates a **Firebase Bearer Token** from a service account.  
It is useful for testing Firebase Cloud Messaging (FCM) HTTP v1 API calls or verifying that a service account has access to a Firebase project.

---

## ✨ Features

- Reads a **base64-encoded service account JSON** from an environment variable.
- Verifies that the service account has access to the given project using the **Cloud Resource Manager API**.
- Generates a short-lived **OAuth2 access token** scoped for Firebase Cloud Messaging.
- Prints the token and its expiration timestamp.

---

## 📦 Prerequisites

- Go 1.23+ installed  
- A Firebase Service Account JSON file (downloaded from the [Firebase Console → Project Settings → Service Accounts](https://console.firebase.google.com/))  
- The following environment variables set:
  - `SERVICE_ACCOUNT_B64` → base64-encoded contents of the service account JSON
  - `FIREBASE_PROJECT_ID` → your Firebase project ID

---

## 🔧 Setup

1. Encode your service account JSON to base64:

   ```bash
   base64 -w 0 service-account.json > service_account.b64
