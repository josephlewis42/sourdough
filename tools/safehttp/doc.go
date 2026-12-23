// Package safehttp is makes HTTP requests from the server safer.
//
//   - It stops requests to private IP addresses by default.
//   - It sets sensible timeouts.
//   - It prevents infinite redirects.
//   - It can filter URLs.
package safehttp
