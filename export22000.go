package main

// export22000.go — write the hashcat -m 22000 (WPA-PBKDF2-PMKID+EAPOL) lines
// for every usable handshake in the last analysis to a file, for an offline
// PSK audit against your own wordlist. Authorized testing only.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// flag22000 holds the --export-22000 output path.
var flag22000 string

// exportHashcatToFile writes all usable 22000 lines from the last analysis
// (hsState) to path. Returns a process exit code.
func exportHashcatToFile(path string) int {
	if hsState == nil {
		errMsg("no analysis available for 22000 export (use --input FILE)")
		return 1
	}
	var sb strings.Builder
	n := 0
	for _, c := range hsSortedConvs(hsState) {
		if l := hs22000(c); l != "" {
			sb.WriteString(l + "\n")
			n++
		}
	}
	if n == 0 {
		warnMsg("No usable handshakes to export (need M1+M2 or M2+M3, with ESSID).")
		return 0
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0644); err != nil {
		errMsg(err.Error())
		return 1
	}
	abs, _ := filepath.Abs(path)
	okMsg(fmt.Sprintf("%d hashcat 22000 line(s) written: %s", n, abs))
	info("Audit offline with:  hashcat -m 22000 " + filepath.Base(path) + " wordlist.txt")
	return 0
}
