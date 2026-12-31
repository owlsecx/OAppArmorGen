// ============================================================
//
//	              OAppArmorGen — AppArmor Profile Studio
//	  Templates | From Binary | Lint | Explain | Presets
//	     Capabilities | Modes | systemd hardening
//
//	Author  : khaled.s.haddad
//	Website : owlsec.org
//	Version : 2.0.0  — Professional Edition
//	License : GPL-3.0
//	Go      : 1.21+  (standard library only)
//
//	Changelog v1.0.0
//	─────────────────────────────────────────────────────────
//	[NEW]  OWL Professional UI: cyan/magenta palette, ANSI
//	       Shadow banner, ◈ headers, ┌─ sections, help screen
//	[NEW]  Profile builder with correct AppArmor 3.x syntax:
//	       abi, includes, capabilities, network, path rules with
//	       owner, deny rules, signal/ptrace/unix, rlimits
//	[NEW]  Templates: minimal, cli, network-service, python,
//	       systemd-daemon, container, strict
//	[NEW]  From-binary generation via debug/elf: interpreter,
//	       NEEDED libraries → the right abstraction includes
//	[NEW]  Linter with a hardening grade: dangerous capabilities,
//	       complain mode, broad globs (/** w), missing deny of
//	       sensitive paths, unconfined transitions, Ux/ix risks
//	[NEW]  Capability encyclopedia and attach/exec-mode reference
//	[NEW]  systemd unit hardening snippet alongside the profile
//	[NEW]  Reports: TXT/JSON/Markdown/CSV/SARIF, clipboard,
//	       history, settings; full CLI mode
//	[FIX]  v1 ELF reader mis-resolved DT_STRTAB (library list
//	       was often empty / wrong); now uses debug/elf
//
// ============================================================
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
)

// ═══════════════════════════════════════════════════════════════
// CLI MODE
// ═══════════════════════════════════════════════════════════════

func cliUsage() {
	u := cliUsageWriter{}
	u.Title()
	u.P("Usage: OAppArmorGen [ACTION] [OPTIONS]        (no arguments = interactive menu)")
	u.H("Actions")
	u.F("--template NAME", "Build from a template ("+strings.Join(templates, ", ")+")")
	u.F("--binary PATH", "Build from an ELF executable")
	u.F("--lint PATH|-", "Lint a profile (exit 3 on HIGH/CRITICAL)")
	u.F("--caps", "List high-risk capabilities")
	u.H("Options")
	u.F("--attach PATH", "Executable the profile attaches to")
	u.F("--name NAME", "Profile name")
	u.F("--complain", "Complain mode (default: enforce)")
	u.F("--systemd", "Also print a systemd hardening snippet")
	u.F("-o, --out FILE", "Write the profile to a file")
	u.H("Output")
	u.F("--json", "Print the report as JSON")
	u.F("--save FILE", "Save as .txt .json .md .csv .sarif .html")
	u.F("--no-color", "Disable ANSI colours")
	u.F("--version", "Show version")
}

func cliMain(args []string) int {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		tmpl, binPath, lint, attach, name, out, saveFile   string
		caps, complain, systemd, jsonOut, noCol, ver, help bool
	)
	fs.StringVar(&tmpl, "template", "", "")
	fs.StringVar(&binPath, "binary", "", "")
	fs.StringVar(&lint, "lint", "", "")
	fs.BoolVar(&caps, "caps", false, "")
	fs.StringVar(&attach, "attach", "", "")
	fs.StringVar(&name, "name", "", "")
	fs.StringVar(&out, "out", "", "")
	fs.StringVar(&out, "o", "", "")
	fs.BoolVar(&complain, "complain", false, "")
	fs.BoolVar(&systemd, "systemd", false, "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.StringVar(&saveFile, "save", "", "")
	fs.BoolVar(&noCol, "no-color", false, "")
	fs.BoolVar(&ver, "version", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			cliUsage()
			return 0
		}
		return cliFail(err.Error())
	}
	if noCol || jsonOut {
		noColor = true
	}
	if help {
		cliUsage()
		return 0
	}
	if ver {
		fmt.Println(appName, appVersion)
		return 0
	}
	mode := "enforce"
	if complain {
		mode = "complain"
	}
	emitProfile := func(p *profile, src string) int {
		text := p.render()
		if out != "" {
			if err := os.WriteFile(cleanPath(out), []byte(text), 0o644); err != nil {
				return cliFinish(nil, err, jsonOut, "")
			}
		}
		r := newReport("AppArmor Profile", src)
		r.Add("Profile", p.Name)
		r.Add("Attachment", p.Attach)
		r.Add("Mode", p.Mode)
		r.Body = text
		for _, f := range lintProfile(text).Findings {
			if f.Severity != SevInfo {
				r.AddFinding(f)
			}
		}
		if systemd {
			r.Body += "\n" + p.systemdSnippet()
		}
		if out == "" && !jsonOut && saveFile == "" {
			fmt.Print(text)
			if systemd {
				fmt.Println("\n" + p.systemdSnippet())
			}
			return 0
		}
		return cliFinish(r, nil, jsonOut, saveFile)
	}
	switch {
	case caps:
		var rows [][]string
		ks := make([]string, 0, len(dangerousCaps))
		for k := range dangerousCaps {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			rows = append(rows, []string{"CAP_" + strings.ToUpper(k), dangerousCaps[k]})
		}
		table([]string{"Capability", "Risk"}, rows, []string{cOrange, cWhite})
		return 0
	case tmpl != "":
		if name == "" && attach == "" {
			attach = "/usr/local/bin/myapp"
		}
		p, err := buildNamed(tmpl, firstNonEmpty(attach, "/usr/local/bin/"+name), name, mode)
		if err != nil {
			return cliFail(err.Error())
		}
		return emitProfile(p, "template:"+tmpl)
	case binPath != "":
		bi, err := inspectBinary(cleanPath(binPath))
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		return emitProfile(profileFromBinary(bi, mode), binPath)
	case lint != "":
		var text string
		if lint == "-" {
			b, _ := io.ReadAll(os.Stdin)
			text = string(b)
		} else {
			b, err := os.ReadFile(cleanPath(lint))
			if err != nil {
				return cliFinish(nil, err, jsonOut, "")
			}
			text = string(b)
		}
		r := lintProfile(text)
		if r == nil {
			return cliFinish(nil, errors.New("not graded: "+lint+" holds no AppArmor profile"), jsonOut, "")
		}
		r.Target = lint
		code := cliFinish(r, nil, jsonOut, saveFile)
		if code == 0 {
			for _, f := range r.Findings {
				if sevRank(f.Severity) >= 4 {
					return 3
				}
			}
		}
		return code
	default:
		if len(pos) > 0 {
			bi, err := inspectBinary(cleanPath(pos[0]))
			if err != nil {
				return cliFail("no action selected (try --template, --binary or --lint)")
			}
			return emitProfile(profileFromBinary(bi, mode), pos[0])
		}
		return cliFail("no action selected (try --template, --binary or --lint)")
	}
}

// ── CLI helpers ─────────────────────────────────────────────────

// parseArgs parses flags placed anywhere on the command line (Go's flag
// package stops at the first positional value) and returns the positionals.
// Everything after a literal "--" is positional.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var tail []string
	for i, a := range args {
		if a == "--" {
			args, tail = args[:i], args[i+1:]
			break
		}
	}
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
	return append(pos, tail...), nil
}

func cliFail(msg string) int {
	fmt.Fprintln(os.Stderr, color("[✘] ", cRed+cBold)+msg)
	fmt.Fprintln(os.Stderr, color("    Run '"+appName+" --help' for usage.", cDim))
	return 2
}

// cliFinish prints a report (text or JSON), logs it and optionally saves it.
func cliFinish(r *Report, err error, jsonOut bool, saveFile string) int {
	restoreTerminal()
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, color("\n[!] Cancelled.", cOrange))
			return 130
		}
		fmt.Fprintln(os.Stderr, color("[✘] ", cRed+cBold)+err.Error())
		return 1
	}
	if r == nil {
		return 0
	}
	if jsonOut {
		fmt.Println(r.JSON())
	} else if !r.SkipPrint {
		r.Print()
		fmt.Println()
	}
	logResult(r.Test, r.Target, r.Summary())
	if saveFile != "" {
		content := r.export(formatFromExt(saveFile))
		target := cleanPath(saveFile)
		err := os.MkdirAll(filepath.Dir(target), 0o755)
		if err == nil {
			err = os.WriteFile(target, []byte(content), 0o644)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, color("[✘] ", cRed+cBold)+"save failed: "+err.Error())
			return 1
		}
		if !jsonOut {
			okMsg("Saved → " + color(target, cCyan))
		}
	}
	if r.exitCode != 0 {
		return r.exitCode
	}
	return 0
}

type cliUsageWriter struct{}

func (cliUsageWriter) Title() {
	fmt.Println(color(fmt.Sprintf("%s v%s — %s", appName, appVersion, appTagline), cCyan+cBold))
	fmt.Println(color(appAuthor+"  │  "+appWebsite, cDim))
	fmt.Println()
}

func (cliUsageWriter) H(s string) { fmt.Println(); fmt.Println(color(s, cYellow+cBold)) }

func (cliUsageWriter) F(flag, desc string) {
	fmt.Printf("  %s %s\n", color(padRight(flag, 30), cGreen), color(desc, cWhite))
}

func (cliUsageWriter) E(s string) { fmt.Println("  " + color(s, cDim)) }

func (cliUsageWriter) P(s string) { fmt.Println(s) }

func main() {
	loadConfig()
	if len(os.Args) > 1 {
		os.Exit(cliMain(os.Args[1:]))
	}
	installSignals()
	defer restoreTerminal()
	defer func() {
		if rec := recover(); rec != nil {
			if _, ok := rec.(eofSignal); ok {
				fmt.Println(color("\n\n  [✔] Goodbye! — "+appWebsite+"\n", cGreen))
				return
			}
			restoreTerminal()
			fmt.Println(color(fmt.Sprintf("\n  [✘] Fatal error: %v", rec), cRed))
			fmt.Println(string(debug.Stack()))
			os.Exit(1)
		}
	}()
	mainMenu()
}
