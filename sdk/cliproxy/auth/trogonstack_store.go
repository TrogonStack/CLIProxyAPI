package auth

import (
	"errors"
)

// ErrStoreConflict is matched by the error a store returns when a write lost to
// a concurrent change made by another replica sharing the backend.
var ErrStoreConflict = errors.New("store revision conflict")
