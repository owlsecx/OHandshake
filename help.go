package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"OHandshake reads Wi-Fi capture files offline and rebuilds WPA / WPA2 authentication exchanges. For each access point and client it shows which of the four handshake messages were captured, whether a PMKID is present, and whether the exchange is complete enough for an offline PSK audit. It groups everything by conversation, grades completeness and exports in the hashcat 22000 format so the data can be checked against your own wordlist.",
	"It only reads files you supply and does not transmit, inject or connect to anything.",
}

var owlHelpFlow = []string{
	"Type the number of an option and press Enter. Start with [1] and give it a capture, or try [2] to see a full example. Options [3] to [6] then work on that last result. [H] opens this help, [0] or q quits.",
	"The capture must contain EAPOL frames (the 4-way handshake) or a PMKID. Record in monitor mode and, if needed, reconnect a client you control so the handshake is captured.",
}

var owlHelpMenu = []owlHelpItem{
	{"01", "Analyze capture: enter the path of a .pcap / .pcapng. Shows every AP/client conversation, the messages captured (1-4), PMKID, completeness grade and findings."},
	{"02", "Run synthetic demo: analyzes a built-in sample capture so you can see a full result without a file."},
	{"03", "View conversations: the AP/client table again, with ESSID, which messages are present and the completeness grade."},
	{"04", "Export hashcat 22000: prints the 22000 hash lines for the complete handshakes in the last result."},
	{"05", "Show last report: prints the most recent analysis again."},
	{"06", "Export report: choose txt, md, json, csv or sarif and an output file (blank = print to screen)."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "M1+M2 of one session, or a PMKID alone, is enough for an offline PSK audit. A full 1-4 handshake is best."},
	{"*", "Save the 22000 lines to a file and audit them against your own wordlist with your usual tool (hashcat -m 22000)."},
	{"*", "A strong, unique passphrase defeats this entirely. The point of the audit is to prove weak PSKs before an attacker does."},
	{"*", "Use only on networks you own or are authorised to test. The legal notes are on page 3."},
}

func owlHelpCLI() {
	printUsage()
	pause()
	renderHowto(hookHowto())
}
