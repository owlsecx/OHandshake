package main

import (
	"fmt"
	"strconv"
	"strings"
)

// standardInteractive drives the menu-based cyan TUI loop.
func standardInteractive() {
	for {
		acts := hookActions()
		sel := strings.TrimSpace(menu(TAGLINE, acts))
		if sel == "00" || sel == "0" || strings.EqualFold(sel, "q") || strings.EqualFold(sel, "exit") {
			clear()
			banner()
			okMsg("Session closed. Authorized testing only — stay ethical.")
			return
		}
		if strings.EqualFold(sel, "h") || strings.EqualFold(sel, "help") || sel == "?" {
			tuiHelp()
			continue
		}
		n, err := strconv.Atoi(sel)
		if err != nil {
			continue
		}
		if n >= 1 && n <= len(acts) {
			clear()
			banner()
			acts[n-1].run()
			pause()
			continue
		}
	}
}

// ---------------------------------------------------------------------------
//  Interactive helpers shared by tools
// ---------------------------------------------------------------------------

// promptExistingPath asks for a file path and validates it exists.
func promptExistingPath(label string) (string, bool) {
	p := prompt(label)
	p = strings.TrimSpace(p)
	if p == "" {
		warnMsg("No path entered.")
		return "", false
	}
	if !fileExists(p) {
		errMsg("File not found: " + p)
		return "", false
	}
	return p, true
}

// interactiveExport writes lastReport in a chosen format.
func interactiveExport() {
	if lastReport == nil {
		warnMsg("No report yet. Run an analysis or the demo first.")
		return
	}
	sectionHeader("Export Report")
	f := chooseFormat(prompt("format txt|md|json|csv|sarif"))
	out := prompt("output file (blank = screen)")
	writeOrShow(lastReport, f, strings.TrimSpace(out))
}

// showLastReport renders the last report to the TUI.
func showLastReport() {
	if lastReport == nil {
		warnMsg("No report yet. Run an analysis or the demo first.")
		return
	}
	sectionHeader("Last Report — " + lastReport.Target)
	for _, k := range summaryKeys(lastReport.Summary) {
		kvRow(k, lastReport.Summary[k])
	}
	fmt.Println()
	printFindingsTable(lastReport)
	gradeBanner(lastReport)
}

// runDemoInteractive runs the synthetic demo inside the TUI.
func runDemoInteractive() {
	sectionHeader("Synthetic Demo")
	info("Generating self-contained sample data...")
	rep := hookDemo()
	rep.computeGrade()
	rep.sortFindings()
	lastReport = rep
	okMsg("Demo analysis complete.")
	fmt.Println()
	for _, k := range summaryKeys(rep.Summary) {
		kvRow(k, rep.Summary[k])
	}
	fmt.Println()
	printFindingsTable(rep)
	gradeBanner(rep)
}

// analyzeInteractive prompts for a file and runs the tool's analyzer.
func analyzeInteractive() {
	sectionHeader("Analyze Input File")
	p, ok := promptExistingPath("path to capture/log file")
	if !ok {
		return
	}
	info("Analyzing " + p + " ...")
	rep, err := hookAnalyze(p)
	if err != nil {
		errMsg(err.Error())
		return
	}
	rep.computeGrade()
	rep.sortFindings()
	lastReport = rep
	okMsg("Analysis complete.")
	fmt.Println()
	for _, k := range summaryKeys(rep.Summary) {
		kvRow(k, rep.Summary[k])
	}
	fmt.Println()
	printFindingsTable(rep)
	gradeBanner(rep)
}

func hsHowto() []howSection {
	return []howSection{
		{"LEGAL & ETHICAL WARNING", legalWarningLines()},
		{"HOW TO USE", []string{
			"OHandshake detects and validates WPA/WPA2 4-way handshakes offline.",
			"",
			"1. Capture EAPOL frames (deauth-assisted reauth is a separate step",
			"   and must be authorized).",
			"2. Run:  OHandshake --input handshake.pcap",
			"3. Review completeness grade per AP↔STA conversation.",
			"4. Export hashcat 22000 lines:  menu → 'Export hashcat 22000'.",
			"5. Crack OFFLINE with your own wordlist (authorized engagements).",
			"6. Demo:  OHandshake --demo  (synthetic M1-M4).",
		}},
		{"REQUIREMENTS", []string{
			"- A pcap/pcapng containing EAPOL-Key frames and a beacon for ESSID.",
			"- Offline only; no deauth is transmitted by this build.",
		}},
		{"PROTOCOL NOTES", []string{
			"- 4-way handshake: M1(ANonce), M2(SNonce+MIC), M3(install), M4(ack).",
			"- Crackable minimum is M1+M2 or M2+M3 with a known ESSID.",
			"- hashcat -m 22000 unifies PMKID + EAPOL (WPA*02*).",
			"- WPA3-SAE is immune to offline dictionary attacks on the PMK.",
		}},
	}
}

func hsActions() []menuAction {
	return []menuAction{
		{"Analyze capture", "pcap/pcapng: handshakes, PMKID, grade", analyzeInteractive},
		{"Run synthetic demo", "built-in M1-M4 sample, no file needed", runDemoInteractive},
		{"View conversations", "AP/client table: messages & grade", hsViewConvs},
		{"Export hashcat 22000", "22000 lines for complete handshakes", hsExportHashcat},
		{"Show last report", "re-display the most recent analysis", showLastReport},
		{"Export report", "txt/md/json/csv/sarif to a file", interactiveExport},
	}
}

func init() {
	hookHowto = hsHowto
	hookDemo = hsDemoReport
	hookAnalyze = hsAnalyzePath
	hookActions = hsActions
}
