// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// detachableMethods start a connection that the interface may ask to outlive
// its own request.
var detachableMethods = map[string]map[string]bool{
	"wireguard": {"connect": true, "connectStealth": true, "connectAmneziaWG": true, "reconnect": true},
	"openvpn":   {"connect": true, "importAndConnect": true, "reconnect": true},
}

type detachArgs struct {
	Detach bool `json:"detach"`
}

// operationContext returns the context a request runs on. The server cancels
// the request context as soon as the client closes its socket, which is what
// lets Ctrl+C in the fuzevpn command cancel a connection. The interface sends
// "detach": true instead: quitting the window then leaves the connection the
// service already received to complete, as the Windows service does, rather
// than abandoning it with the protection lowered to its prepared phase. A
// detached operation still ends with an explicit disconnect, cancelOperation
// (which beginOperation wires to the context it derives) and Shutdown, which
// also cancels the operations still waiting for the engine lock (closing).
func operationContext(ctx context.Context, req ipc.Request) context.Context {
	if !detachableMethods[req.Channel][req.Method] {
		return ctx
	}
	var args detachArgs
	if decode(req.Args, &args) && args.Detach {
		return context.WithoutCancel(ctx)
	}
	return ctx
}
