package aps

// ConnectionError preserves only a safe reason for a lost push connection.
type ConnectionError struct{ kind string }

func (*ConnectionError) Error() string                  { return "aps: push connection ended" }
func (e *ConnectionError) TransportFailureKind() string { return e.kind }
