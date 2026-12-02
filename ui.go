package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"
)

const BANNER = `
 ██████╗ ██╗  ██╗ █████╗ ███╗   ██╗██████╗ ███████╗██╗  ██╗ █████╗ ██╗  ██╗███████╗
██╔═══██╗██║  ██║██╔══██╗████╗  ██║██╔══██╗██╔════╝██║  ██║██╔══██╗██║ ██╔╝██╔════╝
██║   ██║███████║███████║██╔██╗ ██║██║  ██║███████╗███████║███████║█████╔╝ █████╗
██║   ██║██╔══██║██╔══██║██║╚██╗██║██║  ██║╚════██║██╔══██║██╔══██║██╔═██╗ ██╔══╝
╚██████╔╝██║  ██║██║  ██║██║ ╚████║██████╔╝███████║██║  ██║██║  ██║██║  ██╗███████╗
 ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝
`

// ---- OWL UI KIT (cyan "owl" house style) — stdlib only. Shared across the suite ----
// CYAN is the primary brand/frame colour; red is reserved for errors and
// CRITICAL/HIGH severities.
const (
	R   = "\033[91m"       // red     — errors / critical
	GRN = "\033[92m"       // green   — success / low
	YLW = "\033[93m"       // yellow  — prompts / warning text
	CY  = "\033[96m"       // cyan    — primary brand & frames
	W   = "\033[97m"       // white   — body text
	B   = "\033[1m"        // bold
	X   = "\033[0m"        // reset
	MG  = "\033[95m"       // magenta — suite name / accents
	DIM = "\033[2m"        // dim     — secondary text
	OR  = "\033[38;5;208m" // orange  — warning markers
	GY  = "\033[90m"       // gray    — muted
	DR  = CY               // legacy alias (was dark-red frame) → cyan
)

var noColor = os.Getenv("NO_COLOR") != "" || !isatty()

func isatty() bool { fi, _ := os.Stdout.Stat(); return (fi.Mode() & os.ModeCharDevice) != 0 }

func col(s string, c ...string) string {
	if noColor {
		return s
	}
	return strings.Join(c, "") + s + X
}

func clear() { fmt.Print("\033[H\033[2J") }

func line(w int) { fmt.Println(col(strings.Repeat("─", w), DR)) }

func okMsg(s string) { fmt.Println("  " + col("[✔] ", GRN+B) + col(s, W)) }

func errMsg(s string) { fmt.Println("  " + col("[✘] ", R+B) + col(s, R)) }

func warnMsg(s string) { fmt.Println("  " + col("[!] ", OR+B) + col(s, YLW)) }

func info(s string) { fmt.Println("  " + col("[*] ", CY) + col(s, DIM+W)) }

func rule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

// BANNER = pyfiglet.figlet_format(APPNAME, font="small"), each backtick->apostrophe, 2-space indent
func banner() {
	fmt.Println(col(BANNER, CY))
	fmt.Println("  " + col(SUITE+"  ", B+MG) + col("v"+VERSION, YLW))
	fmt.Println("  " + col(SUBLINE, W))
	fmt.Println()
	fmt.Println("  " + col("Developer : ", DIM) + col(AUTHOR, CY) +
		col("   |   Website : ", DIM) + col(WEBSITE, CY))
	rule()
	fmt.Println()
}

func prompt(label string) string {
	fmt.Print("  " + col("[»] ", YLW) + col(label+": ", W))
	s, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && s == "" {
		fmt.Println()
		os.Exit(0) // stdin closed (Ctrl-D / end of piped input)
	}
	return strings.TrimSpace(s)
}

func pause() {
	fmt.Print(col("\n  [↩] Press Enter to continue...", YLW))
	bufio.NewReader(os.Stdin).ReadString('\n')
}

func menu(title string, items []menuAction) string {
	clear()
	banner()
	fmt.Println("  " + col("⬡  "+title, B+CY))
	fmt.Println()
	for i, it := range items {
		fmt.Println("  " + col(pad(fmt.Sprintf("[%02d]", i+1), 5), CY+B) + "  " +
			col(pad(it.label, 24), W) + col("─ "+it.desc, DIM))
	}
	fmt.Println()
	fmt.Println("  " + col(pad("[H]", 5), YLW+B) + "  " + col(pad("Help & Usage", 24), W) + col("─ How to use, every option, CLI flags & examples", DIM))
	fmt.Println("  " + col(pad("[0]", 5), R+B) + "  " + col(pad("Exit", 24), W) + col("─ Quit "+APPNAME, DIM))
	fmt.Println()
	rule()
	return prompt("Select option")
}

func pad(s string, n int) string {
	if len(s) >= n {
		return s
	}
	return s + strings.Repeat(" ", n-len(s))
}

func table(headers []string, rows [][]string) {
	w := make([]int, len(headers))
	for i, h := range headers {
		w[i] = len(h)
	}
	for _, r := range rows {
		for i, c := range r {
			if i < len(w) && len(c) > w[i] {
				w[i] = len(c)
			}
		}
	}
	var hb strings.Builder
	for i, h := range headers {
		hb.WriteString(col(pad(h, w[i]), CY+B))
		if i < len(headers)-1 {
			hb.WriteString(col(" │ ", DR))
		}
	}
	fmt.Println("  " + hb.String())
	seg := make([]string, len(w))
	for i := range w {
		seg[i] = strings.Repeat("─", w[i])
	}
	fmt.Println("  " + col(strings.Join(seg, "─┼─"), DR))
	for _, r := range rows {
		var rb strings.Builder
		for i := range headers {
			v := ""
			if i < len(r) {
				v = r[i]
			}
			rb.WriteString(col(pad(v, w[i]), W))
			if i < len(headers)-1 {
				rb.WriteString(col(" │ ", DR))
			}
		}
		fmt.Println("  " + rb.String())
	}
}

// ============================================================================
//  OWL shared core — formatting, grading, numeric + byte helpers
// ============================================================================

var startedAt = time.Now()

func appVersion() string { return VERSION }

// sectionHeader prints a colored section heading used by help/howto/report views.
func sectionHeader(s string) {
	fmt.Println()
	rule()
	fmt.Println("  " + col("⬡  "+s, B+CY))
	rule()
}

func subHeader(s string) { fmt.Println("  " + col("» "+s, CY+B)) }

func kvRow(k, v string) {
	fmt.Println("  " + col(pad(k, 22), GY) + col(v, W))
}

func bullet(s string) { fmt.Println("   " + col("•", CY) + " " + col(s, W)) }

func numbered(i int, s string) {
	fmt.Println("   " + col(fmt.Sprintf("%2d.", i), CY+B) + " " + col(s, W))
}

// hr draws a plain separator (no ANSI) for exported text reports.
func hr(w int) string { return strings.Repeat("-", w) }
