package goauth

import (
	"errors"
	"time"

	"github.com/qzakwani/goauth/internal/hasher"
	"github.com/qzakwani/goauth/internal/token"
)

const minSecretLen = 32

type Hasher interface {
	Hash(password string) (string, error)
	Compare(hash, password string) bool
}

type Auth[T any] struct {
	secret     []byte
	accessTTL  time.Duration
	refreshTTL time.Duration
	hasher     Hasher
}

type Claims[T any] = token.Claims[T]

type Argon2idParams = hasher.Params

var NewArgon2id = hasher.NewArgon2id

type Config struct {
	Hasher Hasher
}

func New[T any](secret []byte, accessTTL, refreshTTL time.Duration, cfg ...Config) (*Auth[T], error) {
	if len(secret) < minSecretLen {
		return nil, errors.New("goauth: secret must be at least 32 bytes")
	}

	h := Hasher(hasher.DefaultArgon2id())
	if len(cfg) > 0 && cfg[0].Hasher != nil {
		h = cfg[0].Hasher
	}

	return &Auth[T]{
		secret:     secret,
		accessTTL:  accessTTL,
		refreshTTL: refreshTTL,
		hasher:     h,
	}, nil
}

func (a *Auth[T]) HashPassword(password string) (string, error) {
	return a.hasher.Hash(password)
}

func (a *Auth[T]) ComparePassword(hash, password string) bool {
	return a.hasher.Compare(hash, password)
}

func (a *Auth[T]) GenerateAccessToken(subject string, payload T) (string, error) {
	return token.Sign(a.secret, subject, payload, a.accessTTL)
}

func (a *Auth[T]) GenerateRefreshToken(subject string) (string, error) {
	return token.Sign[any](a.secret, subject, nil, a.refreshTTL)
}

func (a *Auth[T]) GenerateTokenPair(subject string, payload T) (access, refresh string, err error) {
	access, err = token.Sign(a.secret, subject, payload, a.accessTTL)
	if err != nil {
		return "", "", err
	}
	refresh, err = token.Sign[any](a.secret, subject, nil, a.refreshTTL)
	if err != nil {
		return "", "", err
	}
	return access, refresh, nil
}

func (a *Auth[T]) VerifyToken(t string) (*Claims[T], error) {
	return token.Verify[T](a.secret, t)
}
