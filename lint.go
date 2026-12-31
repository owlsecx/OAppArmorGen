package main

import (
	"fmt"
	"regexp"
	"strings"
)

// ═══════════════════════════════════════════════════════════════
// LINTER
// ═══════════════════════════════════════════════════════════════

var dangerousCaps = map[string]string{
	"sys_admin": "near-root: mount, namespaces, many subsystems", "sys_module": "load kernel modules → full compromise",
	"sys_rawio": "raw I/O port and /dev/mem access", "sys_ptrace": "trace/inject into other processes",
	"dac_override": "bypass all file permission checks", "dac_read_search": "bypass read/search permission checks",
	"setuid": "become any UID", "setgid": "become any GID", "setpcap": "grant capabilities to others",
	"mac_admin": "configure MAC (AppArmor/SELinux)", "mac_override": "bypass MAC", "sys_chroot": "chroot",
	"net_admin": "reconfigure networking", "net_raw": "raw sockets / packet spoofing", "sys_boot": "reboot the host",
	"sys_time": "change the system clock", "audit_control": "disable the audit subsystem", "bpf": "load BPF programs",
	"perfmon": "performance monitoring / kernel introspection",
}

// attachRe finds a profile that starts with its path instead of a name.
var attachRe = regexp.MustCompile(`(?m)^\s*(?:/|@\{|\^)\S+.*\{`)

// lintProfile returns nil if there is no profile in the text.
func lintProfile(text string) *Report {
	r := newReport("AppArmor Lint", "")
	lines := strings.Split(text, "\n")
	brace, profiles := 0, 0
	complain, hasBase := false, false
	denied := map[string]bool{}
	hasAbi := false
	for i, raw := range lines {
		ln := strings.TrimSpace(raw)
		at := fmt.Sprintf("line %d", i+1)
		if strings.HasPrefix(ln, "abi ") {
			hasAbi = true
		}
		if ci := strings.Index(ln, "#"); ci >= 0 {
			ln = strings.TrimSpace(ln[:ci])
		}
		if ln == "" {
			continue
		}
		brace += strings.Count(ln, "{") - strings.Count(ln, "}")
		if strings.HasPrefix(ln, "profile ") || regexp.MustCompile(`^\S+ +/.*\{`).MatchString(ln) && !strings.Contains(ln, " ") == false && strings.Contains(ln, "{") && !strings.HasPrefix(ln, "include") {
			if strings.HasPrefix(ln, "profile ") {
				profiles++
				if strings.Contains(ln, "complain") {
					complain = true
				}
			}
		}
		if strings.Contains(ln, "abstractions/base") {
			hasBase = true
		}
		if strings.HasPrefix(ln, "capability") {
			c := strings.TrimRight(strings.TrimSpace(strings.TrimPrefix(ln, "capability")), ",")
			if c == "" {
				r.AddFinding(Finding{ID: "AA-CAPALL", Severity: SevHigh, Title: "Bare 'capability' grants ALL capabilities",
					Subject: at, CWE: "CWE-250", ATTCK: []string{"T1548"}, Remediation: "List only the specific capabilities needed."})
			} else if desc, bad := dangerousCaps[c]; bad {
				sev := SevHigh
				if c == "sys_module" || c == "sys_admin" || c == "sys_rawio" || c == "mac_admin" {
					sev = SevCritical
				}
				r.AddFinding(Finding{ID: "AA-CAP", Severity: sev, Title: "Dangerous capability: " + c, Subject: at,
					Description: desc, CWE: "CWE-250", ATTCK: []string{"T1548"}, Remediation: "Drop CAP_" + strings.ToUpper(c) + " unless strictly required."})
			}
		}
		// permissions on a path rule
		if m := regexp.MustCompile(`^(owner\s+|deny\s+)?(/\S+|@\{\S+\}\S*)\s+([rwmklxaicdenu]+)\s*,`).FindStringSubmatch(ln); m != nil {
			path, perms := m[2], m[3]
			if strings.HasPrefix(ln, "deny") {
				denied[path] = true
			} else {
				if (path == "/**" || path == "/" || path == "/**/") && strings.ContainsAny(perms, "w") {
					r.AddFinding(Finding{ID: "AA-WIDEW", Severity: SevHigh, Title: "Write access to the whole filesystem (" + path + " " + perms + ")",
						Subject: at, CWE: "CWE-732", Remediation: "Restrict writes to the specific directories the program needs."})
				}
				if strings.Contains(perms, "x") && !strings.ContainsAny(perms, "ipcnu") && (path == "/**" || strings.HasSuffix(path, "/**")) {
					r.AddFinding(Finding{ID: "AA-WIDEX", Severity: SevHigh, Title: "Unconstrained execute over " + path,
						Subject: at, CWE: "CWE-732", ATTCK: []string{"T1059"}, Remediation: "Use ix/Px/Cx transitions on specific binaries, not a broad x glob."})
				}
				if strings.Contains(perms, "a") && strings.Contains(perms, "w") {
					r.AddFinding(Finding{ID: "AA-AW", Severity: SevLow, Title: "Both append (a) and write (w) on " + path, Subject: at,
						Description: "'a' is redundant with 'w' and the combination is rejected by newer parsers."})
				}
			}
		}
		// Ux / ux unconfined transitions
		if m := regexp.MustCompile(`\s(u|U)x\s*,`).FindString(ln); m != "" {
			r.AddFinding(Finding{ID: "AA-UX", Severity: SevHigh, Title: "Unconfined exec transition (Ux/ux)", Subject: at,
				CWE: "CWE-653", ATTCK: []string{"T1548"}, Description: "Child runs with NO AppArmor confinement.",
				Remediation: "Prefer Px (named profile) or Cx (child profile) so the executed program stays confined."})
		}
	}
	if profiles == 0 && !attachRe.MatchString(text) {
		return nil
	}
	if profiles == 0 {
		r.AddFinding(Finding{ID: "AA-NOPROFILE", Severity: SevMedium, Title: "No 'profile' block found", Subject: "file",
			Description: "The profile starts with a path only; the form with a name is clearer."})
	}
	if brace != 0 {
		r.AddFinding(Finding{ID: "AA-BRACE", Severity: SevHigh, Title: fmt.Sprintf("Unbalanced braces (%+d)", brace), Subject: "file",
			Remediation: "Every profile and sub-block must be closed with }."})
	}
	if complain {
		r.AddFinding(Finding{ID: "AA-COMPLAIN", Severity: SevMedium, Title: "Profile is in complain mode (logs, does not enforce)",
			Subject: "file", ATTCK: []string{"T1562.001"}, Remediation: "Switch to enforce mode once the profile is tuned: aa-enforce."})
	}
	if !hasBase && profiles > 0 {
		r.AddFinding(Finding{ID: "AA-NOBASE", Severity: SevLow, Title: "No abstractions/base include", Subject: "file",
			Description: "Most programs need it for libc, locale and basic /proc access."})
	}
	if !hasAbi && profiles > 0 {
		r.AddFinding(Finding{ID: "AA-NOABI", Severity: SevInfo, Title: "No 'abi <abi/3.0>,' tag", Subject: "file",
			Description: "Pin the ABI so the profile parses consistently across AppArmor versions."})
	}
	for _, s := range []string{"/etc/shadow", "/proc/*/mem"} {
		if !denied[s] {
			r.AddFinding(Finding{ID: "AA-NODENY", Severity: SevLow, Title: "No explicit deny for sensitive path " + s, Subject: "file",
				Description: "An explicit deny is defence in depth even when no allow rule matches."})
		}
	}
	if len(r.Findings) == 0 {
		r.AddFinding(Finding{Severity: SevInfo, Title: "No issues found by the linter", Subject: "file"})
	}
	return r
}

// ═══════════════════════════════════════════════════════════════
// REFERENCE DATA
// ═══════════════════════════════════════════════════════════════

var execModes = [][3]string{
	{"ix", "inherit", "run under the SAME profile (safe default for helpers)"},
	{"px / Px", "profile", "switch to the named profile <name> (Px scrubs the environment)"},
	{"cx / Cx", "child", "switch to a child profile defined inside this one"},
	{"pix / cix", "fallback", "try profile/child, fall back to inherit"},
	{"ux / Ux", "unconfined", "run with NO confinement — avoid; Ux scrubs the environment"},
	{"m", "mmap", "allow PROT_EXEC mmap (needed to load shared libraries)"},
}

var permLetters = [][2]string{
	{"r", "read"}, {"w", "write"}, {"a", "append (no w)"}, {"m", "memory map executable (mmap PROT_EXEC)"},
	{"k", "file locking"}, {"l", "create hard link"}, {"x", "execute (needs a transition mode)"},
}
