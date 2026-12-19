package butler

import "errors"

// APIErrorInfo reports the HTTP status and raw JSON body for errors returned
// by Client methods that came from the control-plane API. It lets other
// surfaces reusing Client (such as the MCP server) preserve the machine-readable
// error envelope instead of flattening it to a string.
func APIErrorInfo(err error) (status int, body []byte, ok bool) {
	var apiErr *apiError
	if errors.As(err, &apiErr) && apiErr != nil {
		return apiErr.Status, append([]byte(nil), apiErr.Body...), true
	}
	return 0, nil, false
}

// IsNetworkError reports whether err is a transport-level client failure
// rather than an API or local validation error.
func IsNetworkError(err error) bool {
	var networkErr *networkError
	return errors.As(err, &networkErr)
}
