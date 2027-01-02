package cache

import (
	"errors"
	"time"
)

// NewRedisCache fails: the redis client is not linked, and the wrapper rejects
// a redis cache backend before scanning.
func NewRedisCache(_, _, _, _ string, _ bool, _ time.Duration) (Cache, error) {
	return nil, errors.New("the redis cache backend is not supported by trivy-cdxgen")
}
