package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"fmt"
	"strconv"
	"time"

	_ "modernc.org/sqlite"
)

const dbFile = "totally_not_my_privateKeys.db"

func initDB() (*sql.DB, error) {
	db, err := sql.Open("sqlite", dbFile)
	if err != nil {
		return nil, err
	}

	// Prevent concurrent SQLite write conflicts.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	// Allow SQLite to wait when the database is busy.
	_, err = db.Exec("PRAGMA busy_timeout = 5000")
	if err != nil {
		db.Close()
		return nil, err
	}

	// Enable Write-Ahead Logging.
	_, err = db.Exec("PRAGMA journal_mode = WAL")
	if err != nil {
		db.Close()
		return nil, err
	}

	if err := createTables(db); err != nil {
		db.Close()
		return nil, err
	}

	return db, nil
}

// Create all required database tables.
func createTables(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS keys (
			kid INTEGER PRIMARY KEY AUTOINCREMENT,
			key BLOB NOT NULL,
			exp INTEGER NOT NULL
		);

		CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			email TEXT UNIQUE,
			date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			last_login TIMESTAMP
		);

		CREATE TABLE IF NOT EXISTS auth_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			request_ip TEXT NOT NULL,
			request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			user_id INTEGER,
			FOREIGN KEY(user_id) REFERENCES users(id)
		);
	`)

	return err
}

// Generate and encrypt a new RSA private key.
func saveNewKey(db *sql.DB, expiration time.Time) error {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}

	keyBytes := x509.MarshalPKCS1PrivateKey(privateKey)

	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: keyBytes,
	})

	encryptedKey, err := encryptPrivateKey(pemBytes)
	if err != nil {
		return err
	}

	_, err = db.Exec(
		"INSERT INTO keys (key, exp) VALUES (?, ?)",
		encryptedKey,
		expiration.Unix(),
	)

	return err
}

// Decrypt and load a stored RSA private key.
func loadKey(kid int64, keyBytes []byte, exp int64) (Key, error) {
	decryptedKey, err := decryptPrivateKey(keyBytes)
	if err != nil {
		return Key{}, err
	}

	block, _ := pem.Decode(decryptedKey)
	if block == nil {
		return Key{}, fmt.Errorf("invalid PEM data")
	}

	privateKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return Key{}, err
	}

	return Key{
		PrivateKey: privateKey,
		Kid:        strconv.FormatInt(kid, 10),
		ExpiresAt:  time.Unix(exp, 0),
	}, nil
}

// Retrieve a valid or expired RSA key.
func getKey(db *sql.DB, expired bool) (Key, error) {
	query := "SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY exp DESC LIMIT 1"

	if expired {
		query = "SELECT kid, key, exp FROM keys WHERE exp <= ? ORDER BY exp DESC LIMIT 1"
	}

	var kid int64
	var keyBytes []byte
	var exp int64

	err := db.QueryRow(query, time.Now().Unix()).Scan(
		&kid, &keyBytes, &exp,
	)

	if err != nil {
		return Key{}, err
	}

	return loadKey(kid, keyBytes, exp)
}

// Retrieve all unexpired RSA keys.
func getValidKeys(db *sql.DB) ([]Key, error) {
	rows, err := db.Query(
		"SELECT kid, key, exp FROM keys WHERE exp > ?",
		time.Now().Unix(),
	)

	if err != nil {
		return nil, err
	}

	defer rows.Close()

	var keys []Key

	for rows.Next() {
		var kid int64
		var keyBytes []byte
		var exp int64

		if err := rows.Scan(&kid, &keyBytes, &exp); err != nil {
			return nil, err
		}

		key, err := loadKey(kid, keyBytes, exp)
		if err != nil {
			return nil, err
		}

		keys = append(keys, key)
	}

	return keys, rows.Err()
}
