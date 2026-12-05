// SPDX-License-Identifier: MPL-2.0

package stealth

import (
	"context"
	"log/slog"

	applog "github.com/xtls/xray-core/app/log"
	clog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/serial"
)

// slogHandler receives the "console" error log of Xray (warnings and
// errors, config.go) and writes it to the log of the running engine.
type slogHandler struct{}

func (slogHandler) Handle(msg clog.Message) {
	m, ok := msg.(*clog.GeneralMessage)
	if !ok {
		return // access and DNS messages name destinations: never logged
	}
	level := slog.LevelInfo
	switch m.Severity {
	case clog.Severity_Error:
		level = slog.LevelError
	case clog.Severity_Warning:
		level = slog.LevelWarn
	case clog.Severity_Debug:
		level = slog.LevelDebug
	}
	logger := slog.Default()
	if e := current.Load(); e != nil {
		logger = e.logger
	}
	logger.Log(context.Background(), level, "xray: "+serial.ToString(m.Content))
}

func init() {
	// Xray writes its console log to stdout; the service log is slog.
	if err := applog.RegisterHandlerCreator(applog.LogType_Console,
		func(applog.LogType, applog.HandlerCreatorOptions) (clog.Handler, error) { return slogHandler{}, nil }); err != nil {
		panic(err)
	}
}
