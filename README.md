# goauth

A lightweight, generic Go authentication library providing JWT token management (HS256) and Argon2id password hashing.

## Install

```bash
go get github.com/qzakwani/goauth
```

## Usage

```go
package main

import (
	"fmt"
	"time"

	"github.com/qzakwani/goauth"
)

type UserPayload struct {
	Role     string `json:"role"`
	TenantID string `json:"tenant_id"`
}

const (
	// How long an access token remains valid
	accessTTL = 15 * time.Minute
	// How long a refresh token remains valid
	refreshTTL = 7 * 24 * time.Hour
)

func main() {
	secret := []byte("your-secret-key-at-least-32-bytes!")

	auth, err := goauth.New[UserPayload](secret, accessTTL, refreshTTL)
	if err != nil {
		panic(err)
	}

	// Hash a password
	hash, _ := auth.HashPassword("my-password")
	fmt.Println(auth.ComparePassword(hash, "my-password")) // true

	// Generate a token pair
	access, refresh, _ := auth.GenerateTokenPair("user-123", UserPayload{
		Role:     "admin",
		TenantID: "t-456",
	})
	fmt.Println(access)
	fmt.Println(refresh)

	// Verify a token
	claims, err := auth.VerifyToken(access)
	if err != nil {
		panic(err)
	}
	fmt.Println(claims.Subject)        // user-123
	fmt.Println(claims.Payload.Role)   // admin
	fmt.Println(claims.ID)             // unique token ID (jti)
}
```

## API

| Method                                             | Description                                             |
| -------------------------------------------------- | ------------------------------------------------------- |
| `New[T](secret, accessTTL, refreshTTL, ...Config)` | Create a new Auth instance (secret must be >= 32 bytes) |
| `HashPassword(password)`                           | Hash a password using Argon2id                          |
| `ComparePassword(hash, password)`                  | Verify a password against a hash                        |
| `GenerateAccessToken(subject, payload)`            | Generate a signed JWT with custom payload               |
| `GenerateRefreshToken(subject)`                    | Generate a signed JWT without payload                   |
| `GenerateTokenPair(subject, payload)`              | Generate both access and refresh tokens                 |
| `VerifyToken(token)`                               | Verify and parse a JWT, returning claims                |

## License

MIT
