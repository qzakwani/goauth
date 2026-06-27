package token

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const jtiLen = 16

type Claims[T any] struct {
	ID        string
	Subject   string
	IssuedAt  time.Time
	NotBefore time.Time
	ExpiresAt time.Time
	Payload   T
}

type jwtClaims[T any] struct {
	ID        string `json:"jti"`
	Subject   string `json:"sub"`
	IssuedAt  int64  `json:"iat"`
	NotBefore int64  `json:"nbf"`
	ExpiresAt int64  `json:"exp"`
	Payload   T      `json:"-"`
}

func (c jwtClaims[T]) GetExpirationTime() (*jwt.NumericDate, error) {
	return jwt.NewNumericDate(time.Unix(c.ExpiresAt, 0)), nil
}

func (c jwtClaims[T]) GetIssuedAt() (*jwt.NumericDate, error) {
	return jwt.NewNumericDate(time.Unix(c.IssuedAt, 0)), nil
}

func (c jwtClaims[T]) GetNotBefore() (*jwt.NumericDate, error) {
	return jwt.NewNumericDate(time.Unix(c.NotBefore, 0)), nil
}

func (c jwtClaims[T]) GetIssuer() (string, error) {
	return "", nil
}

func (c jwtClaims[T]) GetSubject() (string, error) {
	return c.Subject, nil
}

func (c jwtClaims[T]) GetAudience() (jwt.ClaimStrings, error) {
	return nil, nil
}

func (c jwtClaims[T]) MarshalJSON() ([]byte, error) {
	payload, err := json.Marshal(c.Payload)
	if err != nil {
		return nil, err
	}

	if len(payload) <= 2 || payload[0] != '{' {
		return json.Marshal(struct {
			ID        string `json:"jti"`
			Subject   string `json:"sub"`
			IssuedAt  int64  `json:"iat"`
			NotBefore int64  `json:"nbf"`
			ExpiresAt int64  `json:"exp"`
		}{c.ID, c.Subject, c.IssuedAt, c.NotBefore, c.ExpiresAt})
	}

	base := fmt.Appendf(nil, `{"jti":%q,"sub":%q,"iat":%d,"nbf":%d,"exp":%d,`, c.ID, c.Subject, c.IssuedAt, c.NotBefore, c.ExpiresAt)
	base = append(base, payload[1:]...)
	return base, nil
}

func (c *jwtClaims[T]) UnmarshalJSON(data []byte) error {
	var base struct {
		ID        string `json:"jti"`
		Subject   string `json:"sub"`
		IssuedAt  int64  `json:"iat"`
		NotBefore int64  `json:"nbf"`
		ExpiresAt int64  `json:"exp"`
	}
	if err := json.Unmarshal(data, &base); err != nil {
		return err
	}
	c.ID = base.ID
	c.Subject = base.Subject
	c.IssuedAt = base.IssuedAt
	c.NotBefore = base.NotBefore
	c.ExpiresAt = base.ExpiresAt

	return json.Unmarshal(data, &c.Payload)
}

var signingMethod = jwt.SigningMethodHS256

func generateJTI() (string, error) {
	b := make([]byte, jtiLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func Sign[T any](secret []byte, subject string, payload T, ttl time.Duration) (string, error) {
	jti, err := generateJTI()
	if err != nil {
		return "", fmt.Errorf("goauth: %w", err)
	}

	now := time.Now()
	claims := jwtClaims[T]{
		ID:        jti,
		Subject:   subject,
		IssuedAt:  now.Unix(),
		NotBefore: now.Unix(),
		ExpiresAt: now.Add(ttl).Unix(),
		Payload:   payload,
	}

	t := jwt.NewWithClaims(signingMethod, claims)
	return t.SignedString(secret)
}

func Verify[T any](secret []byte, tokenString string) (*Claims[T], error) {
	var tc jwtClaims[T]

	_, err := jwt.ParseWithClaims(tokenString, &tc, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("goauth: unexpected signing method %s", t.Method.Alg())
		}
		return secret, nil
	})
	if err != nil {
		return nil, fmt.Errorf("goauth: %w", err)
	}

	return &Claims[T]{
		ID:        tc.ID,
		Subject:   tc.Subject,
		IssuedAt:  time.Unix(tc.IssuedAt, 0),
		NotBefore: time.Unix(tc.NotBefore, 0),
		ExpiresAt: time.Unix(tc.ExpiresAt, 0),
		Payload:   tc.Payload,
	}, nil
}
