package oidc

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// jwksLifetime bounds how long a key set can be reused from the start of
// the request. We fetch a fresh set instead of revalidating a cached one
// when required by Cache-Control or when a lifetime is ambiguous (RFC 9111
// sections 4.2 and 5.2.2).
func jwksLifetime(headers http.Header) time.Duration {
	var maxAge uint64
	var hasMaxAge bool
	for _, line := range headers.Values("Cache-Control") {
		for directive := range strings.SplitSeq(line, ",") {
			name, value, _ := strings.Cut(directive, "=")
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "no-store", "no-cache":
				return 0
			case "max-age":
				value = strings.TrimSpace(value)
				if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
					value = value[1 : len(value)-1]
				}
				seconds, err := strconv.ParseUint(value, 10, 64)
				if err != nil || hasMaxAge {
					return 0
				}
				maxAge, hasMaxAge = seconds, true
			}
		}
	}
	if !hasMaxAge {
		return discoveryTTL
	}
	if ages := headers.Values("Age"); len(ages) > 0 {
		age, err := strconv.ParseUint(strings.TrimSpace(ages[0]), 10, 64)
		if err != nil || len(ages) != 1 || age >= maxAge {
			return 0
		}
		maxAge -= age
	}
	// Cap before converting seconds to nanoseconds to avoid overflow.
	return time.Duration(min(maxAge, uint64(discoveryTTL/time.Second))) * time.Second
}
