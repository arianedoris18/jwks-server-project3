package main

import (
	"crypto/rsa"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Key represents an RSA key stored in SQLite.
type Key struct {
	PrivateKey *rsa.PrivateKey
	Kid        string
	ExpiresAt  time.Time
}

// Server contains the database connection and rate limiter.
type Server struct {
	db      *sql.DB
	limiter RateLimiter
}

// JWK represents a public RSA key.
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// JWKS represents a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// AuthRequest represents an authentication request.
type AuthRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// NewServer initializes the database and RSA keys.
func NewServer() (*Server, error) {
	// Verify that the encryption secret is available.
	if _, err := getEncryptionKey(); err != nil {
		return nil, err
	}

	db, err := initDB()
	if err != nil {
		return nil, err
	}

	// Check for a valid RSA key.
	var validCount int

	err = db.QueryRow(
		"SELECT COUNT(*) FROM keys WHERE exp >= ?",
		time.Now().Add(time.Hour).Unix(),
	).Scan(&validCount)

	if err != nil {
		db.Close()
		return nil, err
	}

	// Generate a valid encrypted key if necessary.
	if validCount == 0 {
		if err := saveNewKey(
			db,
			time.Now().Add(2*time.Hour),
		); err != nil {
			db.Close()
			return nil, err
		}
	}

	// Check for an expired RSA key.
	var expiredCount int

	err = db.QueryRow(
		"SELECT COUNT(*) FROM keys WHERE exp <= ?",
		time.Now().Unix(),
	).Scan(&expiredCount)

	if err != nil {
		db.Close()
		return nil, err
	}

	// Generate an expired encrypted key if necessary.
	if expiredCount == 0 {
		if err := saveNewKey(
			db,
			time.Now().Add(-time.Hour),
		); err != nil {
			db.Close()
			return nil, err
		}
	}

	// Verify that existing keys can be decrypted.
	if _, err := getKey(db, false); err != nil {
		db.Close()
		return nil, err
	}

	if _, err := getKey(db, true); err != nil {
		db.Close()
		return nil, err
	}

	return &Server{db: db}, nil
}

// base64URLEncode converts bytes to Base64URL encoding.
func base64URLEncode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

// publicKeyToJWK converts an RSA public key to JWK format.
func publicKeyToJWK(key Key) JWK {
	publicKey := &key.PrivateKey.PublicKey

	n := base64URLEncode(publicKey.N.Bytes())
	eBytes := big.NewInt(int64(publicKey.E)).Bytes()
	e := base64URLEncode(eBytes)

	return JWK{
		Kty: "RSA",
		Use: "sig",
		Kid: key.Kid,
		Alg: "RS256",
		N:   n,
		E:   e,
	}
}

// jwksHandler returns all unexpired public keys.
func (s *Server) jwksHandler(
	w http.ResponseWriter,
	r *http.Request,
) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(
			w,
			"Method not allowed",
			http.StatusMethodNotAllowed,
		)
		return
	}

	keys, err := getValidKeys(s.db)
	if err != nil {
		http.Error(
			w,
			"Database error",
			http.StatusInternalServerError,
		)
		return
	}

	jwks := JWKS{Keys: []JWK{}}

	for _, key := range keys {
		jwks.Keys = append(
			jwks.Keys,
			publicKeyToJWK(key),
		)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(jwks)
}

// getRequestIP extracts the client IP address.
func getRequestIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)

	if err != nil {
		return r.RemoteAddr
	}

	return host
}

// logAuthRequest records a successful authentication request.
func (s *Server) logAuthRequest(
	r *http.Request,
	username string,
) error {
	var userID sql.NullInt64

	username = strings.TrimSpace(username)

	// Find the registered user's ID.
	if username != "" {
		err := s.db.QueryRow(
			"SELECT id FROM users WHERE username = ?",
			username,
		).Scan(&userID)

		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}

	// Insert the request into auth_logs.
	// SQLite automatically generates the timestamp.
	_, err := s.db.Exec(
		`INSERT INTO auth_logs
		(request_ip, user_id)
		VALUES (?, ?)`,
		getRequestIP(r),
		userID,
	)

	return err
}

// authHandler generates signed JWTs and logs successful requests.
func (s *Server) authHandler(
	w http.ResponseWriter,
	r *http.Request,
) {
	// Only POST requests are permitted.
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(
			w,
			"Method not allowed",
			http.StatusMethodNotAllowed,
		)
		return
	}

	// Limit authentication to 10 requests per second.
	if !s.limiter.Allow() {
		w.Header().Set("Retry-After", "1")
		http.Error(
			w,
			"Too many requests",
			http.StatusTooManyRequests,
		)
		return
	}

	var request AuthRequest

	// Read optional authentication details.
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)

		err := json.NewDecoder(r.Body).Decode(&request)

		if err != nil && !errors.Is(err, io.EOF) {
			http.Error(
				w,
				"Invalid JSON",
				http.StatusBadRequest,
			)
			return
		}
	}

	// Support usernames supplied through HTTP Basic Auth.
	if request.Username == "" {
		if username, _, ok := r.BasicAuth(); ok {
			request.Username = username
		}
	}

	// Preserve expired-key functionality.
	_, expired := r.URL.Query()["expired"]

	// Retrieve and decrypt the selected RSA private key.
	selectedKey, err := getKey(s.db, expired)

	if err != nil {
		http.Error(
			w,
			"Key not found",
			http.StatusInternalServerError,
		)
		return
	}

	now := time.Now()
	expiration := now.Add(time.Hour)

	if expired {
		expiration = now.Add(-time.Hour)
	}

	// Preserve the original JWT subject.
	claims := jwt.MapClaims{
		"sub": "fake-user",
		"iat": now.Unix(),
		"exp": expiration.Unix(),
	}

	// Create the JWT using RS256.
	token := jwt.NewWithClaims(
		jwt.SigningMethodRS256,
		claims,
	)

	token.Header["kid"] = selectedKey.Kid

	// Sign the JWT using the decrypted private key.
	signedToken, err := token.SignedString(
		selectedKey.PrivateKey,
	)

	if err != nil {
		http.Error(
			w,
			"Failed to sign token",
			http.StatusInternalServerError,
		)
		return
	}

	// Log only successfully generated authentication requests.
	if err := s.logAuthRequest(
		r,
		request.Username,
	); err != nil {
		http.Error(
			w,
			"Failed to log request",
			http.StatusInternalServerError,
		)
		return
	}

	// Return the signed JWT.
	w.Header().Set("Content-Type", "application/jwt")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)

	_, _ = w.Write([]byte(signedToken))
}

// routes registers all server endpoints.
func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc(
		"/.well-known/jwks.json",
		s.jwksHandler,
	)

	mux.HandleFunc(
		"/auth",
		s.authHandler,
	)

	mux.HandleFunc(
		"/register",
		s.registerHandler,
	)

	return mux
}
