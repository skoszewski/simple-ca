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

package main

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cli"
)

// ---- service ----------------------------------------------------------------

// serviceGroup is the group service, whose commands install simple-ca serve, with the daily CRLs,
// as the launch agents of macOS or as a service of Windows.
var serviceGroup = cli.Command{
	Name:    "service",
	Summary: "Install serve and the daily CRLs as launch agents of macOS or as a service of Windows.",
	Sub: []cli.Command{
		{Name: "macos", Summary: "Manage the launch agents of serve and of the daily CRLs of the current user.", Sub: []cli.Command{
			{Name: "install", Summary: "Write the launch agents.", Run: runServiceMacOSInstall},
			{Name: "uninstall", Summary: "Unload the launch agents and remove their files.", Run: runServiceMacOSUninstall},
			{Name: "load", Summary: "Load the launch agents, an agent loaded already is loaded again.",
				Run: func(args []string) error { return runServiceMacOSLoad("load", true, args) }},
			{Name: "unload", Summary: "Unload the launch agents.",
				Run: func(args []string) error { return runServiceMacOSLoad("unload", false, args) }},
		}},
		{Name: "windows", Summary: "Manage the service of serve and the scheduled task of the daily CRLs.", Sub: []cli.Command{
			{Name: "install", Summary: "Register the service and the task.", Run: runServiceWindowsInstall},
			{Name: "uninstall", Summary: "Remove the service and the task.", Run: runServiceWindowsUninstall},
		}},
	},
}

// The names of the Windows service, of its event source and of the task of the daily CRLs.
const (
	windowsServiceName = "simple-ca"
	windowsTaskName    = "simple-ca-crl"
)

// onWindows is whether the system is Windows, where the commands of service windows run.
var onWindows = runtime.GOOS == "windows"

// windowsService is what service windows install registers.
type windowsService struct {
	// Executable is the simple-ca executable the service and the task run.
	Executable string
	// ServeArguments are the arguments of the service, those of serve after the word serve.
	ServeArguments []string
	// CRLArguments are the arguments of crl create in the task.
	CRLArguments []string
	// Account and AccountPassword are the account the service runs as, and its password.
	Account, AccountPassword string
	// EventLog is whether serve logs to the Windows Event Log, else to a file named in ServeArguments.
	EventLog bool
}

// localServiceAccount is the account the Windows service runs as unless --account names another.
const localServiceAccount = `NT AUTHORITY\LocalService`

// parseWindowsInstall parses the command line of service windows install, and returns what it
// registers.
func parseWindowsInstall(args []string) (windowsService, error) {
	var s windowsService
	fs := cli.NewFlagSet("service windows install", "[-- SERVE_ARG ...]",
		"Registers simple-ca serve as the Windows service "+windowsServiceName+", started automatically after the\n"+
			"other services, restarted 5 seconds after it fails, and the scheduled task "+windowsTaskName+" of the\n"+
			"daily CRLs at 03:15, run as SYSTEM. The service is started with net start "+windowsServiceName+" or\n"+
			"Start-Service. The arguments after -- are the arguments of simple-ca serve; without them:\n"+
			strings.Join(defaultServeArguments, " ")+". The CA directory is $SIMPLE_CA_DIR, %ProgramData%\\simple-ca\n"+
			"when it is not set.")
	executable := fs.String("executable", "", "the simple-ca `executable` the service runs (default: this program)")
	caDirFlag := fs.String("ca-dir", "", "the CA `directory` of the service (default: $SIMPLE_CA_DIR, else %ProgramData%\\simple-ca)")
	account := fs.String("account", localServiceAccount, "the `account` the service runs as")
	passwordFile := fs.String("account-password-file", "", "the `file` of the password of --account, which is needed for an account of a user")
	logMode := fs.String("log", "eventlog", "where serve logs: `eventlog` for the Windows Event Log, or file for serve.log in --log-dir")
	logDir := fs.String("log-dir", "", "the `directory` of serve.log with --log file (default: %ProgramData%\\simple-ca\\logs)")
	keyPasswordFile := fs.String("key-password-file", "", "the `file` of the password of encrypted CA keys")
	serveArguments, _, err := cli.ParseArgs(fs, args, 0, -1)
	if err != nil {
		return s, err
	}
	if !onWindows {
		return s, errors.New("service windows runs on Windows only")
	}
	if *logMode != "eventlog" && *logMode != "file" {
		return s, fmt.Errorf("--log must be eventlog or file, not %q", *logMode)
	}
	if *logDir != "" && *logMode != "file" {
		return s, errors.New("--log-dir is for --log file")
	}
	if err := checkServeArguments(serveArguments); err != nil {
		return s, err
	}
	program := *executable
	if program != "" {
		if program, err = exec.LookPath(program); err != nil {
			return s, fmt.Errorf("%s: no such executable", *executable)
		}
	} else if program, err = os.Executable(); err != nil {
		return s, err
	}
	if s.Executable, err = filepath.Abs(program); err != nil {
		return s, err
	}
	programData := cmp.Or(os.Getenv("ProgramData"), `C:\ProgramData`)
	caDir := simpleca.RealDir(cmp.Or(*caDirFlag, os.Getenv("SIMPLE_CA_DIR"), filepath.Join(programData, "simple-ca")))
	if !simpleca.FileExists(filepath.Join(caDir, "ca_cert.pem")) {
		return s, fmt.Errorf("%s: no CA; create it with simple-ca ca create first", caDir)
	}
	if len(serveArguments) == 0 {
		serveArguments = defaultServeArguments
	}
	s.ServeArguments = []string{"--ca-dir", caDir}
	s.CRLArguments = []string{"--all", "--ca-dir", caDir}
	if *keyPasswordFile != "" {
		file := simpleca.RealDir(*keyPasswordFile)
		if info, err := os.Stat(file); err != nil || !info.Mode().IsRegular() {
			return s, fmt.Errorf("%s: no such file", file)
		}
		s.ServeArguments = append(s.ServeArguments, "--key-password-file", file)
		s.CRLArguments = append(s.CRLArguments, "--key-password-file", file)
	}
	if s.EventLog = *logMode == "eventlog"; !s.EventLog {
		dir := simpleca.RealDir(cmp.Or(*logDir, filepath.Join(programData, "simple-ca", "logs")))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return s, err
		}
		s.ServeArguments = append(s.ServeArguments, "--log-file", filepath.Join(dir, "serve.log"))
	}
	s.ServeArguments = append(s.ServeArguments, serveArguments...)
	s.Account = *account
	if *passwordFile != "" {
		b, err := os.ReadFile(*passwordFile)
		if err != nil {
			return s, err
		}
		if s.AccountPassword = strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r"); s.AccountPassword == "" {
			return s, fmt.Errorf("the password in %q is empty", *passwordFile)
		}
	}
	return s, nil
}

// checkServeArguments returns an error when args, the arguments of serve after --, name a CA
// directory: serve would take it in place of that of the service, while the daily CRLs are made for
// the latter alone.
func checkServeArguments(args []string) error {
	for _, arg := range args {
		if name, _, _ := strings.Cut(strings.TrimLeft(arg, "-"), "="); strings.HasPrefix(arg, "-") && name == "ca-dir" {
			return fmt.Errorf("%q after --: give the CA directory with --ca-dir before --, so that its CRLs are made daily", arg)
		}
	}
	return nil
}

// runServiceWindowsInstall registers the service of serve and the task of the daily CRLs.
func runServiceWindowsInstall(args []string) error {
	s, err := parseWindowsInstall(args)
	if err != nil {
		return err
	}
	return installWindowsService(s)
}

// runServiceWindowsUninstall removes the service of serve and the task of the daily CRLs.
func runServiceWindowsUninstall(args []string) error {
	fs := cli.NewFlagSet("service windows uninstall", "",
		"Removes the Windows service "+windowsServiceName+", its event source and the scheduled task "+windowsTaskName+". A\n"+
			"running service is removed when it stops; stop it first with net stop "+windowsServiceName+" or Stop-Service.\n"+
			"The CA, the logs and the files of the program stay.")
	if _, _, err := cli.ParseArgs(fs, args, 0, 0); err != nil {
		return err
	}
	if !onWindows {
		return errors.New("service windows runs on Windows only")
	}
	return uninstallWindowsService()
}
