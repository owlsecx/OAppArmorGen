package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ═══════════════════════════════════════════════════════════════
// INTERACTIVE MODULES
// ═══════════════════════════════════════════════════════════════

var lastProfile *profile

var lastText string

func askMode() string {
	if askYN("Enforce mode (no = complain, logs only)?", CFG.DefaultMode == "enforce") {
		return "enforce"
	}
	return "complain"
}

func finishProfile(p *profile, src string) {
	lastProfile, lastText = p, p.render()
	r := newReport("AppArmor Profile", src)
	r.Add("Profile", p.Name)
	r.Add("Attachment", p.Attach)
	r.Add("Mode", p.Mode)
	r.Add("Includes", strconv.Itoa(len(p.Includes)))
	r.Add("Capabilities", firstNonEmpty(strings.Join(p.Caps, ", "), "none"))
	r.Add("Path rules", strconv.Itoa(len(p.Paths)))
	r.Add("Deny rules", strconv.Itoa(len(p.Deny)))
	r.Body = lastText
	// lint our own output for a grade
	for _, f := range lintProfile(lastText).Findings {
		if f.Severity != SevInfo {
			r.AddFinding(f)
		}
	}
	r.Copy = lastText
	r.Print()
	r.SkipPrint = true
	fmt.Println()
	if askYN("Save the profile (.aa) and a systemd hardening snippet?", true) {
		name := "usr.local.bin." + p.Name
		if path := saveToLocation([]byte(lastText), name); path != "" {
			sd := strings.TrimSuffix(path, filepath.Ext(path)) + ".service.conf"
			if err := os.WriteFile(sd, []byte(p.systemdSnippet()), 0o644); err == nil {
				okMsg("systemd snippet → " + sd)
			}
			hintMsg("Install:  sudo cp " + filepath.Base(path) + " /etc/apparmor.d/" + p.Name + " && sudo apparmor_parser -r /etc/apparmor.d/" + p.Name)
		}
	}
	logResult(r.Test, src, "grade "+postureGrade(r.Findings))
	offerClipboard(lastText)
}

func moduleTemplate(ctx context.Context) {
	printHeader("Generate from a Template")
	section("Template")
	opts := make([][2]string, len(templates))
	for i, t := range templates {
		opts[i] = [2]string{strconv.Itoa(i + 1), t}
	}
	ch := menuChoice(opts, "Choose")
	i, _ := strconv.Atoi(ch)
	tmpl := templates[i-1]
	section("Options")
	attach := askDefault("Executable path it confines", "/usr/local/bin/myapp")
	mode := askMode()
	p, err := buildTemplate(tmpl, attach, mode)
	if handleErr(err) {
		finishProfile(p, "template:"+tmpl)
	}
}

func moduleFromBinary(ctx context.Context) {
	printHeader("Generate from a Binary")
	hintMsg("Reads an ELF executable's interpreter and libraries to pick abstractions.")
	section("Input")
	path := askFile("ELF executable path")
	bi, err := inspectBinary(path)
	if !handleErr(err) {
		return
	}
	section("Binary")
	kv("Arch", bi.Machine)
	kv("Type", map[bool]string{true: "PIE / dynamic", false: "executable"}[bi.PIE])
	if bi.Static {
		kv("Linking", "static")
	} else {
		kv("Interpreter", bi.Interp)
		kv("Libraries", fmt.Sprintf("%d: %s", len(bi.Libs), trunc(strings.Join(bi.Libs, ", "), 100)))
	}
	mode := askMode()
	finishProfile(profileFromBinary(bi, mode), path)
}

func moduleLint(ctx context.Context) {
	printHeader("Lint an AppArmor Profile")
	section("Input")
	var text string
	if menuChoice([][2]string{{"1", "Load a profile file"}, {"2", "Paste the profile"}}, "Source") == "1" {
		b, err := os.ReadFile(askFile("Profile path"))
		if !handleErr(err) {
			return
		}
		text = string(b)
	} else {
		text = askMultiline("Paste the profile")
	}
	rep := lintProfile(text)
	if rep == nil {
		errMsg("Not graded: there is no AppArmor profile in it.")
		return
	}
	finishReport(rep)
}

func moduleShow(ctx context.Context) {
	printHeader("Show / Re-lint the Last Profile")
	if lastProfile == nil {
		warnMsg("No profile generated yet — use a template or a binary first.")
		return
	}
	section("Profile")
	for _, l := range strings.Split(lastText, "\n") {
		fmt.Println(color("  │  ", cDim) + color(l, cWhite))
	}
	fmt.Println()
	if askYN("Re-save it?", false) {
		saveToLocation([]byte(lastText), "usr.local.bin."+lastProfile.Name)
	}
}

func modulePresets(ctx context.Context) {
	printHeader("Path-Rule Presets")
	var rows [][]string
	keys := make([]string, 0, len(pathPresets))
	for k := range pathPresets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, r := range pathPresets[k] {
			o := ""
			if r.Owner {
				o = "owner "
			}
			rows = append(rows, []string{k, o + r.Path, r.Perms})
		}
	}
	table([]string{"Preset", "Path", "Perms"}, rows, []string{cCyan, cWhite, cYellow})
	hintMsg("NAME stands for the name of the profile.")
	section("Always-denied sensitive paths")
	for _, r := range denyDangerous {
		kv(r.Perms, r.Path)
	}
}

func moduleCaps(ctx context.Context) {
	printHeader("Capability Encyclopedia")
	section("High-risk capabilities (flagged by the linter)")
	var rows [][]string
	keys := make([]string, 0, len(dangerousCaps))
	for k := range dangerousCaps {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		rows = append(rows, []string{"CAP_" + strings.ToUpper(k), dangerousCaps[k]})
	}
	table([]string{"Capability", "Why it is dangerous"}, rows, []string{cOrange, cWhite})
	hintMsg("Grant the fewest capabilities possible; CAP_NET_BIND_SERVICE for ports < 1024 is usually all a server needs.")
}

func moduleModes(ctx context.Context) {
	printHeader("Exec Transitions & Permissions")
	section("Execute transition modes")
	var rows [][]string
	for _, m := range execModes {
		rows = append(rows, []string{m[0], m[1], m[2]})
	}
	table([]string{"Mode", "Kind", "Meaning"}, rows, []string{cGreen, cCyan, cWhite})
	section("File permission letters")
	var pr [][]string
	for _, p := range permLetters {
		pr = append(pr, []string{p[0], p[1]})
	}
	table([]string{"Letter", "Meaning"}, pr, []string{cGreen, cWhite})
	section("Profile modes")
	kv("enforce", "rules are enforced; denials are blocked and logged")
	kv("complain", "nothing is blocked; denials are logged (use to learn, then enforce)")
	hintMsg("aa-complain /path/to/profile  ·  aa-enforce /path/to/profile  ·  aa-logprof to tune from logs")
}

var menuItems []menuItem

func init() {
	menuItems = []menuItem{
		{"1", cGreen, "From Template", "minimal, cli, network, python, daemon…", moduleTemplate},
		{"2", cGreen, "From Binary", "Analyse an ELF and pick abstractions", moduleFromBinary},
		{"3", cGreen, "Lint a Profile", "Hardening grade + findings", moduleLint},
		{"4", cCyan, "Show Last Profile", "Re-display / re-save the last one", moduleShow},
		{"5", cMagenta, "Path Presets", "Reusable path-rule groups", modulePresets},
		{"6", cMagenta, "Capabilities", "What each capability allows", moduleCaps},
		{"7", cMagenta, "Modes & Permissions", "ix/Px/Cx, rwmklx, enforce/complain", moduleModes},
		{"S", cYellow, "Settings", "Default mode, ABI", moduleSettings},
		{"H", cYellow, "History", "View & search past operations", showHistory},
		{"?", cBlue, "Help", "Usage guide", showHelp},
		{"X", cRed, "Exit", "", nil},
	}
}

func toolHelp(h helpBox) {
	h.Hdr("WHAT IT DOES")
	h.Rows("Generates and audits AppArmor 3.x profiles. It never loads them —",
		"review, then:  sudo cp profile /etc/apparmor.d/NAME",
		"               sudo apparmor_parser -r /etc/apparmor.d/NAME",
		"Start in complain mode, tune with aa-logprof, then aa-enforce.")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OAppArmorGen --help",
		"OAppArmorGen --template network --attach /usr/sbin/myd -o myd.aa",
		"OAppArmorGen --template python --complain",
		"OAppArmorGen --binary /usr/bin/curl --json",
		"OAppArmorGen --lint /etc/apparmor.d/usr.bin.foo   (exit 3 on HIGH)",
		"OAppArmorGen --caps                 OAppArmorGen --template cli --systemd")
	h.End()
}

// ═══════════════════════════════════════════════════════════════
// HELP BOX
// ═══════════════════════════════════════════════════════════════

type helpBox struct{ inner int }

func (h helpBox) Line(content string) {
	if visLen(content) > h.inner {
		content = trunc(stripANSI(content), h.inner)
	}
	fmt.Println(color("║", cCyan) + padRight(content, h.inner) + color("║", cCyan))
}

func (h helpBox) Sep() { fmt.Println(color("╠"+strings.Repeat("═", h.inner)+"╣", cCyan)) }

func (h helpBox) Hdr(t string) { h.Line(color(" ◈  "+t, cBold+cWhite)); h.Line("") }

func (h helpBox) Row(t string) { h.Line(color("  "+t, cDim)) }

func (h helpBox) End() { h.Line(""); h.Sep() }

func (h helpBox) Rows(t ...string) {
	for _, s := range t {
		h.Row(s)
	}
}

func showHelp(ctx context.Context) {
	w := min(terminalWidth(), 78)
	h := helpBox{inner: w - 2}
	fmt.Println()
	fmt.Println(color("╔"+strings.Repeat("═", h.inner)+"╗", cCyan))
	h.Line(color(fmt.Sprintf("  %s v%s  ─  %s", appName, appVersion, appTagline), cBold+cCyan))
	h.Line(color(fmt.Sprintf("  %s   │   %s", appAuthor, appWebsite), cDim))
	h.Sep()
	h.Hdr("MODULES")
	for _, m := range menuItems {
		if m.fn == nil {
			continue
		}
		d := ""
		if m.desc != "" {
			d = color("─ "+m.desc, cDim)
		}
		h.Line(fmt.Sprintf("  %s  %s %s", color("["+m.key+"]", m.clr), color(m.label, cWhite+cBold), d))
	}
	h.End()
	toolHelp(h)
	h.Hdr("SAVE RESULTS")
	h.Rows("After each operation you can save the report as TXT or JSON to:",
		"  [1] Default save directory (see Settings)",
		"  [2] Current working directory",
		"  [3] Home directory",
		"  [4] Any custom path you type",
		"You can also copy the result to the clipboard.",
		"Ctrl+C cancels a running operation and returns to the menu.")
	h.End()
	h.Hdr("FILES")
	h.Rows("History : "+historyFile, "Config  : "+configFile)
	h.Line("")
	fmt.Println(color("╚"+strings.Repeat("═", h.inner)+"╝", cCyan))
	fmt.Println()
}

// ═══════════════════════════════════════════════════════════════
// MAIN MENU & ENTRY POINT
// ═══════════════════════════════════════════════════════════════

type menuItem struct {
	key, clr, label, desc string
	fn                    func(context.Context)
}

func runModule(fn func(context.Context)) {
	ctx := beginOp()
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				restoreTerminal()
				switch rec.(type) {
				case cancelSignal:
					fmt.Println()
					warnMsg("Operation cancelled.")
				case eofSignal:
					panic(rec)
				default:
					fmt.Println()
					errMsg(fmt.Sprintf("Unexpected error: %v", rec))
					fmt.Println(color(string(debug.Stack()), cDim))
				}
			}
		}()
		fn(ctx)
	}()
	endOp()
	pause()
}

func mainMenu() {
	for {
		clearScreen()
		banner()
		lw := 0
		for _, m := range menuItems {
			lw = max(lw, visLen(m.label))
		}
		for _, m := range menuItems {
			d := ""
			if m.desc != "" {
				d = color("─ "+m.desc, cDim)
			}
			fmt.Printf("  %s  %s %s\n", color("["+m.key+"]", m.clr), color(padRight(m.label, lw), cWhite), d)
		}
		fmt.Println()
		fmt.Println(color(strings.Repeat("─", lineWidth()), cCyan))
		fmt.Print(color("[»] Select option: ", cYellow))
		choice := strings.ToUpper(strings.TrimSpace(readLine(context.Background())))
		if choice == "X" || choice == "Q" || choice == "EXIT" {
			fmt.Println(color("\n  [✔] Goodbye! — "+appWebsite+"\n", cGreen))
			return
		}
		var fn func(context.Context)
		for _, m := range menuItems {
			if m.key == choice {
				fn = m.fn
			}
		}
		if fn == nil {
			if choice != "" {
				errMsg(fmt.Sprintf("Unknown option '%s'. Type ? for help.", choice))
				time.Sleep(time.Second)
			}
			continue
		}
		clearScreen()
		runModule(fn)
	}
}
