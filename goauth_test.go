package goauth

import (
	"testing"
	"time"
)

type testPayload struct {
	Role     string `json:"role"`
	TenantID string `json:"tenant_id"`
}

var testSecret = []byte("super-secret-key-that-is-32-bytes!")

func mustNew[T any](t testing.TB, secret []byte, accessTTL, refreshTTL time.Duration) *Auth[T] {
	t.Helper()
	a, err := New[T](secret, accessTTL, refreshTTL)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return a
}

func TestNewRejectsShortSecret(t *testing.T) {
	_, err := New[testPayload]([]byte("short"), 15*time.Minute, 7*24*time.Hour)
	if err == nil {
		t.Fatal("expected error for short secret")
	}
}

func TestHashAndCompare(t *testing.T) {
	auth := mustNew[testPayload](t, testSecret, 15*time.Minute, 7*24*time.Hour)
	hash, err := auth.HashPassword("password123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !auth.ComparePassword(hash, "password123") {
		t.Fatal("ComparePassword: expected true")
	}
	if auth.ComparePassword(hash, "wrongpassword") {
		t.Fatal("ComparePassword: expected false for wrong password")
	}
}

func TestHashAndCompareCustomParams(t *testing.T) {
	auth, err := New[testPayload](testSecret, 15*time.Minute, 7*24*time.Hour, Config{
		Hasher: NewArgon2id(Argon2idParams{Time: 2, Memory: 32 * 1024, Threads: 2, KeyLen: 32}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	hash, err := auth.HashPassword("password123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !auth.ComparePassword(hash, "password123") {
		t.Fatal("ComparePassword: expected true")
	}
}

func TestGenerateAndVerifyAccessToken(t *testing.T) {
	auth := mustNew[testPayload](t, testSecret, 15*time.Minute, 7*24*time.Hour)
	payload := testPayload{Role: "admin", TenantID: "t-123"}
	token, err := auth.GenerateAccessToken("user-1", payload)
	if err != nil {
		t.Fatalf("GenerateAccessToken: %v", err)
	}

	claims, err := auth.VerifyToken(token)
	if err != nil {
		t.Fatalf("VerifyToken: %v", err)
	}

	if claims.ID == "" {
		t.Error("expected non-empty token ID (jti)")
	}
	if claims.Subject != "user-1" {
		t.Errorf("Subject = %q, want %q", claims.Subject, "user-1")
	}
	if claims.Payload.Role != "admin" {
		t.Errorf("Payload.Role = %q, want %q", claims.Payload.Role, "admin")
	}
	if claims.Payload.TenantID != "t-123" {
		t.Errorf("Payload.TenantID = %q, want %q", claims.Payload.TenantID, "t-123")
	}
	if claims.ExpiresAt.Before(time.Now()) {
		t.Error("token already expired")
	}
	if claims.NotBefore.After(time.Now()) {
		t.Error("token not yet valid")
	}
}

func TestGenerateTokenPair(t *testing.T) {
	auth := mustNew[testPayload](t, testSecret, 15*time.Minute, 7*24*time.Hour)
	payload := testPayload{Role: "user", TenantID: "t-456"}
	access, refresh, err := auth.GenerateTokenPair("user-2", payload)
	if err != nil {
		t.Fatalf("GenerateTokenPair: %v", err)
	}

	accessClaims, err := auth.VerifyToken(access)
	if err != nil {
		t.Fatalf("VerifyToken(access): %v", err)
	}
	if accessClaims.Subject != "user-2" {
		t.Errorf("access Subject = %q, want %q", accessClaims.Subject, "user-2")
	}
	if accessClaims.Payload.Role != "user" {
		t.Errorf("access Payload.Role = %q, want %q", accessClaims.Payload.Role, "user")
	}

	refreshAuth := mustNew[testPayload](t, testSecret, 15*time.Minute, 7*24*time.Hour)
	refreshClaims, err := refreshAuth.VerifyToken(refresh)
	if err != nil {
		t.Fatalf("VerifyToken(refresh): %v", err)
	}
	if refreshClaims.Subject != "user-2" {
		t.Errorf("refresh Subject = %q, want %q", refreshClaims.Subject, "user-2")
	}
}

func TestTokensHaveUniqueIDs(t *testing.T) {
	auth := mustNew[testPayload](t, testSecret, 15*time.Minute, 7*24*time.Hour)
	payload := testPayload{Role: "admin", TenantID: "t-123"}

	token1, _ := auth.GenerateAccessToken("user-1", payload)
	token2, _ := auth.GenerateAccessToken("user-1", payload)

	claims1, _ := auth.VerifyToken(token1)
	claims2, _ := auth.VerifyToken(token2)

	if claims1.ID == claims2.ID {
		t.Error("expected unique token IDs, got duplicates")
	}
}

func TestVerifyTokenInvalidSignature(t *testing.T) {
	auth := mustNew[testPayload](t, testSecret, 15*time.Minute, 7*24*time.Hour)
	payload := testPayload{Role: "admin", TenantID: "t-123"}
	token, _ := auth.GenerateAccessToken("user-1", payload)

	wrongAuth := mustNew[testPayload](t, []byte("wrong-secret-key-that-is-32-byte!"), 15*time.Minute, 7*24*time.Hour)
	_, err := wrongAuth.VerifyToken(token)
	if err == nil {
		t.Fatal("expected error for invalid signature")
	}
}

func TestVerifyTokenExpired(t *testing.T) {
	auth := mustNew[testPayload](t, testSecret, -1*time.Hour, 7*24*time.Hour)
	token, _ := auth.GenerateAccessToken("user-1", testPayload{})
	_, err := auth.VerifyToken(token)
	if err == nil {
		t.Fatal("expected error for expired token")
	}
}

// Benchmarks

func BenchmarkHashPassword(b *testing.B) {
	auth := mustNew[testPayload](b, testSecret, 15*time.Minute, 7*24*time.Hour)
	for b.Loop() {
		_, _ = auth.HashPassword("benchmark-password")
	}
}

func BenchmarkComparePassword(b *testing.B) {
	auth := mustNew[testPayload](b, testSecret, 15*time.Minute, 7*24*time.Hour)
	hash, _ := auth.HashPassword("benchmark-password")
	b.ResetTimer()
	for b.Loop() {
		auth.ComparePassword(hash, "benchmark-password")
	}
}

func BenchmarkGenerateAccessToken(b *testing.B) {
	auth := mustNew[testPayload](b, testSecret, 15*time.Minute, 7*24*time.Hour)
	payload := testPayload{Role: "admin", TenantID: "t-bench"}
	b.ResetTimer()
	for b.Loop() {
		_, _ = auth.GenerateAccessToken("user-bench", payload)
	}
}

func BenchmarkVerifyToken(b *testing.B) {
	auth := mustNew[testPayload](b, testSecret, 15*time.Minute, 7*24*time.Hour)
	payload := testPayload{Role: "admin", TenantID: "t-bench"}
	token, _ := auth.GenerateAccessToken("user-bench", payload)
	b.ResetTimer()
	for b.Loop() {
		_, _ = auth.VerifyToken(token)
	}
}

func BenchmarkGenerateTokenPair(b *testing.B) {
	auth := mustNew[testPayload](b, testSecret, 15*time.Minute, 7*24*time.Hour)
	payload := testPayload{Role: "admin", TenantID: "t-bench"}
	b.ResetTimer()
	for b.Loop() {
		_, _, _ = auth.GenerateTokenPair("user-bench", payload)
	}
}
