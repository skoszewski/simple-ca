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
	"slices"
	"strings"
	"text/template"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cli"
)

// ---- service macos ----------------------------------------------------------

// A launch agent of simple-ca: its name on the command line, its label, and its plist.
type launchAgent struct {
	name, label string
	plist       *template.Template
}

// xmlText escapes s for the text of an XML element.
var xmlText = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace

// launchAgentValues are the values the plists of the launch agents are filled with.
type launchAgentValues struct {
	Executable, LogDir string
	Arguments          []string
	Environment        [][2]string
}

// newPlist returns the plist template named name, of the text of its source.
func newPlist(name, text string) *template.Template {
	return template.Must(template.New(name).Funcs(template.FuncMap{"xml": xmlText}).Parse(text))
}

// launchAgents are the launch agents, the serve agent first.
var launchAgents = []launchAgent{
	{"serve", "pl.waw.koszewscy.simple-ca", newPlist("serve", `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!--
  The launch agent of simple-ca serve on macOS, run as the user who loads it while that user is
  logged in, with the arguments given to simple-ca service macos install after --. It is restarted 5
  seconds after it fails, and has 70 seconds to finish its requests when it is stopped. Written by
  simple-ca service macos install, see docs/launchd.md.
-->
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>pl.waw.koszewscy.simple-ca</string>
  <key>ProgramArguments</key>
  <array>
    <string>{{xml .Executable}}</string>
    <string>serve</string>
{{range .Arguments}}    <string>{{xml .}}</string>
{{end}}  </array>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>ExitTimeOut</key>
  <integer>70</integer>
  <key>StandardOutPath</key>
  <string>{{xml .LogDir}}/serve.log</string>
  <key>StandardErrorPath</key>
  <string>{{xml .LogDir}}/serve.log</string>
  <key>EnvironmentVariables</key>
  <dict>
{{range .Environment}}    <key>{{xml (index . 0)}}</key>
    <string>{{xml (index . 1)}}</string>
{{end}}  </dict>
</dict>
</plist>
`)},
	{"crl", "pl.waw.koszewscy.simple-ca-crl", newPlist("crl", `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!--
  The daily launch agent of simple-ca crl create on macOS, run as the user who loads it: the CRLs
  of the root CA and of all its issuing CAs, at 03:15, on the next wake when the Mac sleeps then,
  and at every login. Written by simple-ca service macos install, see docs/launchd.md.
-->
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>pl.waw.koszewscy.simple-ca-crl</string>
  <key>ProgramArguments</key>
  <array>
    <string>{{xml .Executable}}</string>
    <string>crl</string>
    <string>create</string>
    <string>--all</string>
  </array>
  <key>StartCalendarInterval</key>
  <dict>
    <key>Hour</key>
    <integer>3</integer>
    <key>Minute</key>
    <integer>15</integer>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>StandardOutPath</key>
  <string>{{xml .LogDir}}/crl.log</string>
  <key>StandardErrorPath</key>
  <string>{{xml .LogDir}}/crl.log</string>
  <key>EnvironmentVariables</key>
  <dict>
{{range .Environment}}    <key>{{xml (index . 0)}}</key>
    <string>{{xml (index . 1)}}</string>
{{end}}  </dict>
</dict>
</plist>
`)},
}

// defaultServeArguments are the arguments of serve in its launch agent when none are given.
var defaultServeArguments = []string{"--address", "127.0.0.1", "--port", "8080"}

// onMacOS is whether the system is macOS, where the commands of service macos run.
var onMacOS = runtime.GOOS == "darwin"

// launchctl runs launchctl with args and returns its exit status; the output goes to the output
// of this program, unless quiet. It returns an error when launchctl could not be run.
var launchctl = func(quiet bool, args ...string) (int, error) {
	cmd := exec.Command("launchctl", args...)
	if !quiet {
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	}
	err := cmd.Run()
	if exit := (*exec.ExitError)(nil); errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	if err != nil {
		return -1, err
	}
	return 0, nil
}

// requireMacOS returns an error on any other system than macOS.
func requireMacOS() error {
	if !onMacOS {
		return errors.New("service macos runs on macOS only")
	}
	return nil
}

// launchDir returns the absolute directory of an option such as --dest, with its variables
// expanded and its symbolic links followed.
func launchDir(value string) string {
	return simpleca.RealDir(os.ExpandEnv(value))
}

// runServiceMacOSInstall writes the launch agents of serve and of the daily CRLs.
func runServiceMacOSInstall(args []string) error {
	fs := cli.NewFlagSet("service macos install", "[-- SERVE_ARG ...]",
		"Writes the launch agents of simple-ca serve and of the daily CRLs for the current user. The\n"+
			"arguments after -- are the arguments of simple-ca serve; without them: "+strings.Join(defaultServeArguments, " ")+".\n"+
			"The CA directory is $SIMPLE_CA_DIR, $HOME/Library/Application Support/simple-ca when it is not set.")
	executable := fs.String("executable", "", "the simple-ca `executable` the agents run (default: this program)")
	caDirFlag := fs.String("ca-dir", "", "the CA `directory` of the agents (default: $SIMPLE_CA_DIR, else\n"+
		"$HOME/Library/Application Support/simple-ca)")
	logDir := fs.String("log-dir", "$HOME/Library/Logs/simple-ca", "the `directory` of serve.log and crl.log")
	keyPasswordFile := fs.String("key-password-file", "", "the `file` of the password of encrypted keys, set as SIMPLE_CA_KEY_PASSWORD_FILE")
	dest := fs.String("dest", "$HOME/Library/LaunchAgents", "the `directory` the agents are written to")
	serveArguments, _, err := cli.ParseArgs(fs, args, 0, -1)
	if err != nil {
		return err
	}
	if err := requireMacOS(); err != nil {
		return err
	}
	if err := checkServeArguments(serveArguments); err != nil {
		return err
	}
	var program string
	if *executable != "" {
		if program, err = exec.LookPath(os.ExpandEnv(*executable)); err != nil {
			return fmt.Errorf("%s: no such executable", *executable)
		}
	} else if program, err = os.Executable(); err != nil {
		return err
	}
	if program, err = filepath.Abs(program); err != nil {
		return err
	}
	caDir := launchDir(cmp.Or(*caDirFlag, os.Getenv("SIMPLE_CA_DIR"), "$HOME/Library/Application Support/simple-ca"))
	if !simpleca.FileExists(filepath.Join(caDir, "ca_cert.pem")) {
		return fmt.Errorf("%s: no CA; create it with simple-ca ca create first", caDir)
	}
	if len(serveArguments) == 0 {
		serveArguments = defaultServeArguments
	}
	values := launchAgentValues{
		Executable:  program,
		Arguments:   serveArguments,
		Environment: [][2]string{{"SIMPLE_CA_DIR", caDir}},
	}
	if *keyPasswordFile != "" {
		file := launchDir(*keyPasswordFile)
		if info, err := os.Stat(file); err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("%s: no such file", file)
		}
		values.Environment = append(values.Environment, [2]string{"SIMPLE_CA_KEY_PASSWORD_FILE", file})
	}
	for _, dir := range []string{*logDir, *dest} {
		if err := os.MkdirAll(os.ExpandEnv(dir), 0o755); err != nil {
			return err
		}
	}
	agentDir := launchDir(*dest)
	values.LogDir = launchDir(*logDir)
	for _, agent := range launchAgents {
		var text strings.Builder
		if err := agent.plist.Execute(&text, values); err != nil {
			return err
		}
		path := filepath.Join(agentDir, agent.label+".plist")
		if err := os.WriteFile(path, []byte(text.String()), 0o644); err != nil {
			return err
		}
		if err := os.Chmod(path, 0o644); err != nil {
			return err
		}
		fmt.Println("wrote", path)
	}
	return nil
}

// launchdUnload unloads the agent of target, gui/UID/LABEL, when it is loaded.
func launchdUnload(target string) error {
	status, err := launchctl(true, "print", target)
	if err != nil {
		return err
	}
	if status != 0 {
		return nil
	}
	if status, err = launchctl(false, "bootout", target); err != nil {
		return err
	} else if status != 0 {
		return fmt.Errorf("launchctl bootout %s: exit status %d", target, status)
	}
	fmt.Println("unloaded", target)
	return nil
}

// launchdAgents returns the launch agents that the names of args select, both without names.
func launchdAgents(command string, names []string) ([]launchAgent, error) {
	if len(names) == 0 {
		return launchAgents, nil
	}
	var selected []launchAgent
	for _, name := range names {
		i := slices.IndexFunc(launchAgents, func(a launchAgent) bool { return a.name == name })
		if i < 0 {
			return nil, fmt.Errorf("%s: %q is not serve or crl", command, name)
		}
		if !slices.Contains(selected, launchAgents[i]) {
			selected = append(selected, launchAgents[i])
		}
	}
	return selected, nil
}

// runServiceMacOSLoad loads the launch agents, an agent loaded already is loaded again, or with
// load false unloads them.
func runServiceMacOSLoad(name string, load bool, args []string) error {
	description := "Unloads the launch agents of simple-ca serve and of the daily CRLs written by service macos install,\n" +
		"the agents named, serve or crl, else both. An agent stays unloaded until it is loaded or its user logs in."
	if load {
		description = "Loads the launch agents of simple-ca serve and of the daily CRLs written by service macos install,\n" +
			"the agents named, serve or crl, else both; an agent loaded already is loaded again."
	}
	fs := cli.NewFlagSet("service macos "+name, "[serve] [crl]", description)
	dest := fs.String("dest", "$HOME/Library/LaunchAgents", "the `directory` of the agents")
	names, _, err := cli.ParseArgs(fs, args, 0, 2)
	if err != nil {
		return err
	}
	if err := requireMacOS(); err != nil {
		return err
	}
	selected, err := launchdAgents(fs.Name(), names)
	if err != nil {
		return err
	}
	agentDir := launchDir(*dest)
	domain := fmt.Sprintf("gui/%d", os.Getuid())
	for _, agent := range selected {
		target := domain + "/" + agent.label
		path := filepath.Join(agentDir, agent.label+".plist")
		if load && !simpleca.FileExists(path) {
			return fmt.Errorf("%s: no such file; run simple-ca service macos install first", path)
		}
		if err := launchdUnload(target); err != nil {
			return err
		}
		if !load {
			continue
		}
		if status, err := launchctl(false, "bootstrap", domain, path); err != nil {
			return err
		} else if status != 0 {
			return fmt.Errorf("launchctl bootstrap %s %s: exit status %d", domain, path, status)
		}
		fmt.Println("loaded", target)
	}
	return nil
}

// runServiceMacOSUninstall unloads the launch agents and removes their plists.
func runServiceMacOSUninstall(args []string) error {
	fs := cli.NewFlagSet("service macos uninstall", "",
		"Unloads the launch agents of simple-ca serve and of the daily CRLs and removes their files.\n"+
			"The logs and the CA stay.")
	dest := fs.String("dest", "$HOME/Library/LaunchAgents", "the `directory` of the agents")
	if _, _, err := cli.ParseArgs(fs, args, 0, 0); err != nil {
		return err
	}
	if err := requireMacOS(); err != nil {
		return err
	}
	agentDir := launchDir(*dest)
	for _, agent := range launchAgents {
		if err := launchdUnload(fmt.Sprintf("gui/%d/%s", os.Getuid(), agent.label)); err != nil {
			return err
		}
		path := filepath.Join(agentDir, agent.label+".plist")
		if err := os.Remove(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		fmt.Println("removed", path)
	}
	return nil
}
