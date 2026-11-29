# JWKS Server - Project 3

## Author
Ariane Doris Umuhire

## Course
CSCE 3550 - Foundations of Computer Security
University of North Texas

## Project Overview

This project extends the Project 2 JWKS server by
implementing encrypted RSA private key storage,
user registration, authentication logging, and
request rate limiting.

## Features

- RSA 2048-bit key generation
- JWT signing using RS256
- SQLite database persistence
- AES-256-GCM private key encryption
- Environment-based encryption key management
- UUIDv4 password generation
- Argon2id password hashing with random salts
- User registration
- Authentication request logging
- Rate limiting of 10 requests per second
- HTTP 429 responses for excessive requests
- Thread-safe rate limiting
- SQLite concurrency management
- Automated unit and integration tests

## Technologies

- Go
- SQLite
- AES-256-GCM
- Argon2id
- RSA
- JWT
- UUIDv4

## Installation

Install the project dependencies:

    go mod download

## Environment Configuration

Before starting the server for the first time,
configure the encryption key:

    export NOT_MY_KEY="$(openssl rand -hex 32)"

Keep this key secure and reuse the same key when
restarting the server with an existing database.

The encryption secret must never be committed
to version control.

## Running the Server

    go run .

The server runs on port 8080.

## API Endpoints

### GET /.well-known/jwks.json

Returns all unexpired RSA public keys in JWKS format.

    curl http://localhost:8080/.well-known/jwks.json

### POST /register

Registers a user, generates a UUIDv4 password,
and stores its Argon2id hash in SQLite.

    curl -X POST http://localhost:8080/register \
    -H "Content-Type: application/json" \
    -d '{"username":"alice","email":"alice@example.com"}'

Returns HTTP 201 and a JSON object containing
the generated password.

### POST /auth

Returns a signed JWT and records the request IP,
timestamp, and associated user ID when available.

    curl -X POST http://localhost:8080/auth \
    -H "Content-Type: application/json" \
    -d '{"username":"alice"}'

### POST /auth?expired=true

Returns a JWT signed using an expired RSA key.

    curl -X POST "http://localhost:8080/auth?expired=true"

## Database

Database filename:

    totally_not_my_privateKeys.db

Tables:

- keys: Encrypted RSA private keys and expiration times.
- users: User information and Argon2id password hashes.
- auth_logs: Authentication IP addresses, timestamps,
  and associated user IDs.

## Security

Private keys are encrypted using AES-256-GCM before
being stored in SQLite. Random nonces are generated
for encryption operations.

Passwords are hashed using Argon2id with:

- Memory: 65536 KiB
- Iterations: 3
- Parallelism: 2
- Salt length: 16 bytes
- Hash length: 32 bytes

The server limits authentication requests to 10
requests per second using a thread-safe sliding
time window.

Rate-limited requests are not recorded as successful
authentication requests.

The authentication endpoint preserves the original
assignment's JWT issuance behavior. It does not
perform password verification and is not intended
for production authentication.

## Testing

Run all automated tests:

    go test -v ./...

Generate a coverage report:

    go test -coverprofile=coverage.out ./...

Display function-level coverage:

    go tool cover -func=coverage.out

## Test Results

- All automated tests passed.
- Statement coverage: 87.9%.
- Concurrent rate-limiting test:
  - 10 successful requests (HTTP 200)
  - 5 rejected requests (HTTP 429)
  - 0 internal server errors

