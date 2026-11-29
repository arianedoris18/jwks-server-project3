package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/argon2"
)

// Test AES encryption and decryption.
func TestEncryptionRoundTrip(t *testing.T) {
	t.Setenv("NOT_MY_KEY", "test-encryption-secret")

	original := []byte("Test RSA private key")

	encrypted, err := encryptPrivateKey(original)
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Equal(original, encrypted) {
		t.Fatal("Data was not encrypted")
	}

	decrypted, err := decryptPrivateKey(encrypted)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(original, decrypted) {
		t.Fatal("Decrypted data does not match original")
	}
}

// Test encryption without an environment variable.
func TestMissingEncryptionKey(t *testing.T) {
	t.Setenv("NOT_MY_KEY", "")

	if _, err := getEncryptionKey(); err == nil {
		t.Fatal("Expected missing key error")
	}

	if _, err := encryptPrivateKey([]byte("test")); err == nil {
		t.Fatal("Expected encryption error")
	}

	if _, err := decryptPrivateKey([]byte("test")); err == nil {
		t.Fatal("Expected decryption error")
	}
}

// Test invalid encrypted data.
func TestInvalidEncryptedData(t *testing.T) {
	t.Setenv("NOT_MY_KEY", "test-secret")

	_, err := decryptPrivateKey([]byte("invalid"))

	if err == nil {
		t.Fatal("Expected invalid data error")
	}
}

// Test decryption using the wrong encryption key.
func TestWrongEncryptionKey(t *testing.T) {
	t.Setenv("NOT_MY_KEY", "first-key")

	encrypted, err := encryptPrivateKey([]byte("secret"))
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("NOT_MY_KEY", "wrong-key")

	if _, err := decryptPrivateKey(encrypted); err == nil {
		t.Fatal("Expected decryption failure")
	}
}

// Verify private keys are encrypted in SQLite.
func TestEncryptedDatabaseStorage(t *testing.T) {
	s := createTestServer(t)

	var storedKey []byte

	err := s.db.QueryRow(
		"SELECT key FROM keys LIMIT 1",
	).Scan(&storedKey)

	if err != nil {
		t.Fatal(err)
	}

	if bytes.Contains(storedKey, []byte("RSA PRIVATE KEY")) {
		t.Fatal("Private key stored in plaintext")
	}

	decrypted, err := decryptPrivateKey(storedKey)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Contains(decrypted, []byte("RSA PRIVATE KEY")) {
		t.Fatal("Decrypted private key is invalid")
	}
}

// Test successful registration and password storage.
func TestRegistrationSuccess(t *testing.T) {
	s := createTestServer(t)

	body := `{"username":"alice","email":"alice@example.com"}`

	req := httptest.NewRequest(
		http.MethodPost,
		"/register",
		strings.NewReader(body),
	)

	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated &&
		rec.Code != http.StatusOK {
		t.Fatalf("Unexpected status: %d", rec.Code)
	}

	var response RegisterResponse

	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}

	id, err := uuid.Parse(response.Password)
	if err != nil {
		t.Fatal("Password is not a valid UUID")
	}

	if id.Version() != 4 {
		t.Fatal("Password is not UUIDv4")
	}

	var storedHash string

	err = s.db.QueryRow(
		"SELECT password_hash FROM users WHERE username = ?",
		"alice",
	).Scan(&storedHash)

	if err != nil {
		t.Fatal(err)
	}

	if storedHash == response.Password {
		t.Fatal("Password stored in plaintext")
	}

	if !strings.HasPrefix(storedHash, "$argon2id$") {
		t.Fatal("Password is not hashed with Argon2id")
	}

	parts := strings.Split(storedHash, "$")
	if len(parts) != 6 {
		t.Fatal("Invalid Argon2 hash format")
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		t.Fatal(err)
	}

	expectedHash := argon2.IDKey(
		[]byte(response.Password),
		salt,
		3,
		64*1024,
		2,
		32,
	)

	actualHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(expectedHash, actualHash) {
		t.Fatal("Stored password hash is incorrect")
	}
}

// Test invalid registration requests.
func TestRegistrationInvalidRequests(t *testing.T) {
	s := createTestServer(t)

	cases := []struct {
		method string
		body   string
		status int
	}{
		{"GET", "", 405},
		{"POST", "invalid-json", 400},
		{"POST", `{"username":"","email":"a@test.com"}`, 400},
		{"POST", `{"username":"alice","email":""}`, 400},
	}

	for _, tc := range cases {
		req := httptest.NewRequest(
			tc.method,
			"/register",
			strings.NewReader(tc.body),
		)

		rec := httptest.NewRecorder()
		s.routes().ServeHTTP(rec, req)

		if rec.Code != tc.status {
			t.Errorf(
				"Expected %d, got %d",
				tc.status,
				rec.Code,
			)
		}
	}
}

// Test duplicate user registration.
func TestDuplicateRegistration(t *testing.T) {
	s := createTestServer(t)

	body := `{"username":"bob","email":"bob@example.com"}`

	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(
			http.MethodPost,
			"/register",
			strings.NewReader(body),
		)

		rec := httptest.NewRecorder()
		s.routes().ServeHTTP(rec, req)

		if i == 0 && rec.Code != 201 && rec.Code != 200 {
			t.Fatalf("Initial registration failed: %d", rec.Code)
		}

		if i == 1 && rec.Code != 409 {
			t.Fatalf("Expected 409, got %d", rec.Code)
		}
	}
}

// Test authentication logging.
func TestAuthenticationLogging(t *testing.T) {
	s := createTestServer(t)

	result, err := s.db.Exec(
		"INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)",
		"alice",
		"test-hash",
		"alice@example.com",
	)

	if err != nil {
		t.Fatal(err)
	}

	expectedID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(
		http.MethodPost,
		"/auth",
		strings.NewReader(`{"username":"alice"}`),
	)

	req.RemoteAddr = "127.0.0.1:12345"

	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200, got %d", rec.Code)
	}

	var userID int64
	var ip string
	var timestamp string

	err = s.db.QueryRow(
		"SELECT user_id, request_ip, request_timestamp FROM auth_logs LIMIT 1",
	).Scan(&userID, &ip, &timestamp)

	if err != nil {
		t.Fatal(err)
	}

	if userID != expectedID {
		t.Fatal("Incorrect user ID")
	}

	if ip != "127.0.0.1" {
		t.Fatal("Incorrect IP address")
	}

	if timestamp == "" {
		t.Fatal("Missing timestamp")
	}
}

// Test invalid authentication JSON.
func TestInvalidAuthJSON(t *testing.T) {
	s := createTestServer(t)

	req := httptest.NewRequest(
		http.MethodPost,
		"/auth",
		strings.NewReader("invalid-json"),
	)

	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400, got %d", rec.Code)
	}
}

// Test the rate limiter independently.
func TestRateLimiterLimit(t *testing.T) {
	var limiter RateLimiter

	for i := 0; i < 10; i++ {
		if !limiter.Allow() {
			t.Fatalf("Request %d rejected", i+1)
		}
	}

	if limiter.Allow() {
		t.Fatal("Eleventh request should be rejected")
	}
}

// Test the rate limiter after its window expires.
func TestRateLimiterReset(t *testing.T) {
	var limiter RateLimiter

	for i := 0; i < 10; i++ {
		limiter.Allow()
	}

	time.Sleep(1100 * time.Millisecond)

	if !limiter.Allow() {
		t.Fatal("Rate limiter did not reset")
	}
}

// Test HTTP 429 and ensure rejected requests are not logged.
func TestAuthRateLimitHTTP(t *testing.T) {
	s := createTestServer(t)

	for i := 0; i < 15; i++ {
		req := httptest.NewRequest(
			http.MethodPost,
			"/auth",
			nil,
		)

		rec := httptest.NewRecorder()
		s.routes().ServeHTTP(rec, req)

		expected := http.StatusOK

		if i >= 10 {
			expected = http.StatusTooManyRequests
		}

		if rec.Code != expected {
			t.Fatalf(
				"Request %d: expected %d, got %d",
				i+1,
				expected,
				rec.Code,
			)
		}
	}

	var count int

	err := s.db.QueryRow(
		"SELECT COUNT(*) FROM auth_logs",
	).Scan(&count)

	if err != nil {
		t.Fatal(err)
	}

	if count != 10 {
		t.Fatalf("Expected 10 logs, got %d", count)
	}
}
