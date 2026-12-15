// MIT License
//
// Copyright (c) 2026 Slawomir Koszewski
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

//go:build windows

package main

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

// ---- the Windows service ----------------------------------------------------

// stopWaitHint is the time in milliseconds the service manager gives serve to stop: more than the
// 60 seconds serve waits for its requests.
const stopWaitHint = 70_000

// serviceHandler runs serve for the service control manager: it starts run with args, and stops it
// when the manager stops the service or shuts the system down.
type serviceHandler struct {
	args []string
	run  func(context.Context, []string) error
	log  *eventlog.Log
}

// Execute implements svc.Handler.
func (h *serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, stop := context.WithCancelCause(context.Background())
	defer stop(nil)
	done := make(chan error, 1)
	go func() { done <- h.run(ctx, h.args) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	var err error
	for finished := false; !finished; {
		select {
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				status <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: stopWaitHint}
				stop(errors.New("stopped by the service control manager"))
				err, finished = <-done, true
			}
		case err = <-done:
			status <- svc.Status{State: svc.StopPending, WaitHint: stopWaitHint}
			finished = true
		}
	}
	if err == nil {
		return false, 0
	}
	if h.log != nil {
		h.log.Error(1, "serve failed: "+err.Error())
	}
	return false, uint32(windows.ERROR_EXCEPTION_IN_SERVICE)
}

// runAsService runs run with args as the service windowsServiceName when the service control
// manager started the program, logging to the Windows Event Log unless --log-file is given, and
// reports whether it did; it returns the result of the service.
func runAsService(args []string, run func(context.Context, []string) error) (bool, error) {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return err != nil, err
	}
	handler := &serviceHandler{args: args, run: run}
	if handler.log, err = eventlog.Open(windowsServiceName); err == nil {
		defer handler.log.Close()
		serviceStream = func(line string, _ [][2]string, level slog.Level) error {
			switch {
			case level >= slog.LevelError:
				return handler.log.Error(1, line)
			case level >= slog.LevelWarn:
				return handler.log.Warning(1, line)
			}
			return handler.log.Info(1, line)
		}
	}
	return true, svc.Run(windowsServiceName, handler)
}

// ---- service windows install and uninstall -----------------------------------

// crlTaskXML is the definition of the scheduled task of the daily CRLs, run daily at 03:15, on
// the next start of the computer when it is off then.
const crlTaskXML = `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>The CRLs of the root CA of simple-ca and of all its issuing CAs; written by simple-ca service windows install.</Description>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>2026-01-01T03:15:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay>
        <DaysInterval>1</DaysInterval>
      </ScheduleByDay>
    </CalendarTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%s</Command>
      <Arguments>%s</Arguments>
    </Exec>
  </Actions>
</Task>
`

// xmlEscape escapes s for the text of an XML element.
func xmlEscape(s string) string {
	var b strings.Builder
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

// installWindowsService registers the service of serve with the control manager, its event
// source, and the scheduled task of the daily CRLs.
func installWindowsService(s windowsService) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("could not connect to the service control manager; run it as an administrator: %w", err)
	}
	defer m.Disconnect()
	if existing, err := m.OpenService(windowsServiceName); err == nil {
		existing.Close()
		return fmt.Errorf("the service %s exists; remove it with simple-ca service windows uninstall first", windowsServiceName)
	}
	service, err := m.CreateService(windowsServiceName, s.Executable, mgr.Config{
		DisplayName:      "simple-ca",
		Description:      "Serves the certificates and CRLs, the signing API, ACME and the web pages of simple-ca.",
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
		ErrorControl:     mgr.ErrorNormal,
		ServiceStartName: s.Account,
		Password:         s.AccountPassword,
	}, append([]string{"serve"}, s.ServeArguments...)...)
	if err != nil {
		return err
	}
	defer service.Close()
	remove := func(cause error) error {
		if s.EventLog {
			eventlog.Remove(windowsServiceName)
		}
		return errors.Join(cause, service.Delete())
	}
	if err := service.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}}, 24*60*60); err != nil {
		return remove(err)
	}
	if s.EventLog {
		eventlog.Remove(windowsServiceName)
		if err := eventlog.InstallAsEventCreate(windowsServiceName, eventlog.Error|eventlog.Warning|eventlog.Info); err != nil {
			return remove(err)
		}
	}

	// The task runs as SYSTEM, which needs no password; its definition is UTF-16 with a byte order mark.
	file, err := os.CreateTemp("", "simple-ca-crl-*.xml")
	if err != nil {
		return remove(err)
	}
	defer os.Remove(file.Name())
	definition := fmt.Sprintf(crlTaskXML, xmlEscape(s.Executable), xmlEscape(windows.ComposeCommandLine(append([]string{"crl", "create"}, s.CRLArguments...))))
	encoded := []byte{0xff, 0xfe}
	for _, unit := range utf16.Encode([]rune(definition)) {
		encoded = append(encoded, byte(unit), byte(unit>>8))
	}
	_, err = file.Write(encoded)
	if err = errors.Join(err, file.Close()); err != nil {
		return remove(err)
	}
	if out, err := exec.Command("schtasks", "/create", "/tn", windowsTaskName, "/xml", file.Name(), "/ru", "system", "/f").CombinedOutput(); err != nil {
		return remove(fmt.Errorf("schtasks /create: %w: %s", err, strings.TrimSpace(string(out))))
	}
	fmt.Printf("registered the service %s and the task %s\n", windowsServiceName, windowsTaskName)
	return nil
}

// uninstallWindowsService removes the service of serve, its event source and the scheduled task
// of the daily CRLs, whichever of them exist.
func uninstallWindowsService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("could not connect to the service control manager; run it as an administrator: %w", err)
	}
	defer m.Disconnect()
	var errs []error
	switch service, err := m.OpenService(windowsServiceName); {
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		fmt.Printf("the service %s is not registered\n", windowsServiceName)
	case err != nil:
		errs = append(errs, err)
	default:
		if status, err := service.Query(); err == nil && status.State != svc.Stopped {
			fmt.Printf("the service %s is running; it is removed when it stops\n", windowsServiceName)
		}
		if err := service.Delete(); err != nil {
			errs = append(errs, err)
		} else {
			fmt.Printf("removed the service %s\n", windowsServiceName)
		}
		service.Close()
	}
	if err := eventlog.Remove(windowsServiceName); err != nil {
		fmt.Printf("the event source %s is not registered\n", windowsServiceName)
	}
	if err := exec.Command("schtasks", "/query", "/tn", windowsTaskName).Run(); err != nil {
		fmt.Printf("the task %s is not registered\n", windowsTaskName)
	} else if out, err := exec.Command("schtasks", "/delete", "/tn", windowsTaskName, "/f").CombinedOutput(); err != nil {
		errs = append(errs, fmt.Errorf("schtasks /delete: %w: %s", err, strings.TrimSpace(string(out))))
	} else {
		fmt.Printf("removed the task %s\n", windowsTaskName)
	}
	return errors.Join(errs...)
}
