package main

import (
	"debug/elf"
	"fmt"
	"path/filepath"
	"strings"
)

// ═══════════════════════════════════════════════════════════════
// FROM BINARY (debug/elf)
// ═══════════════════════════════════════════════════════════════

type binInfo struct {
	Path, Machine, Interp string
	Static, PIE           bool
	Libs                  []string
	RPath                 []string
}

func inspectBinary(path string) (*binInfo, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, fmt.Errorf("not an ELF binary: %v", err)
	}
	defer f.Close()
	bi := &binInfo{Path: path, Machine: strings.TrimPrefix(f.Machine.String(), "EM_"), PIE: f.Type == elf.ET_DYN}
	if interp := f.Section(".interp"); interp != nil {
		if d, err := interp.Data(); err == nil {
			bi.Interp = strings.TrimRight(string(d), "\x00")
		}
	}
	libs, _ := f.ImportedLibraries()
	bi.Libs = libs
	bi.Static = bi.Interp == "" && len(libs) == 0
	if rp, err := f.DynString(elf.DT_RUNPATH); err == nil {
		bi.RPath = append(bi.RPath, rp...)
	}
	if rp, err := f.DynString(elf.DT_RPATH); err == nil {
		bi.RPath = append(bi.RPath, rp...)
	}
	return bi, nil
}

// libraryIncludes maps well-known sonames to AppArmor abstractions.
var libAbstractions = []struct {
	match   string
	include string
}{
	{"libssl", "abstractions/openssl"}, {"libcrypto", "abstractions/openssl"},
	{"libcurl", "abstractions/openssl"}, {"libgnutls", "abstractions/openssl"},
	{"libnghttp", "abstractions/nameservice"}, {"libldap", "abstractions/nameservice"},
	{"libnss", "abstractions/nameservice"}, {"libresolv", "abstractions/nameservice"},
	{"libpython", "abstractions/python"}, {"libperl", "abstractions/perl"},
	{"libX11", "abstractions/X"}, {"libdbus", "abstractions/dbus-session-strict"},
	{"libpam", "abstractions/authentication"}, {"libpcre", "abstractions/base"},
	{"libsystemd", "abstractions/dbus-strict"}, {"libcups", "abstractions/cups-client"},
	{"libasound", "abstractions/audio"}, {"libpulse", "abstractions/audio"},
}

func profileFromBinary(bi *binInfo, mode string) *profile {
	p := newProfile(filepath.Base(bi.Path), bi.Path, mode)
	p.Comment = "generated from " + bi.Path
	p.addInclude("abstractions/base")
	p.addPath(bi.Path, "mr", false)
	if bi.Interp != "" {
		p.addPath(bi.Interp, "mr", false)
		p.addPath("/etc/ld.so.cache", "r", false)
		p.addPath("/etc/ld.so.preload", "r", false)
	}
	net := false
	for _, lib := range bi.Libs {
		for _, m := range libAbstractions {
			if strings.HasPrefix(lib, m.match) {
				p.addInclude(m.include)
				if m.include == "abstractions/nameservice" || m.include == "abstractions/openssl" {
					net = true
				}
			}
		}
		p.addPath("/usr/lib/**/"+lib+"*", "mr", false)
		p.addPath("/lib/**/"+lib+"*", "mr", false)
	}
	for _, rp := range bi.RPath {
		p.addPath(strings.ReplaceAll(rp, "$ORIGIN", filepath.Dir(bi.Path))+"/**", "mr", false)
	}
	if net {
		p.addInclude("abstractions/nameservice")
		p.addNet("inet", "stream", "")
		p.addNet("inet6", "stream", "")
		p.addNet("inet", "dgram", "")
	}
	for _, r := range denyDangerous {
		p.Deny = append(p.Deny, r)
	}
	return p
}
