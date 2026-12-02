package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// ============================================================================
//  OHandshake — WPA/WPA2 4-way handshake detector, validator & hashcat export
// ============================================================================

type hsMsg struct {
	Num      int
	Replay   uint64
	Nonce    []byte
	MIC      []byte
	MICSet   bool
	Idx      int
	EAPOLRaw []byte
}

type hsConv struct {
	AP    string
	STA   string
	ESSID string
	Msgs  map[int]*hsMsg
}

func (c *hsConv) has(n int) bool { _, ok := c.Msgs[n]; return ok }

func (c *hsConv) completeness() (int, string, string) {
	score := 0
	for i := 1; i <= 4; i++ {
		if c.has(i) {
			score++
		}
	}
	// crackable needs ANONCE (M1 or M3) + SNONCE+MIC (M2 or M4)
	crack := "no"
	grade := "F"
	switch {
	case c.has(1) && c.has(2) && c.has(3) && c.has(4):
		crack, grade = "full", "A"
	case c.has(1) && c.has(2):
		crack, grade = "M1+M2", "B"
	case c.has(2) && c.has(3):
		crack, grade = "M2+M3", "B"
	case c.has(3) && c.has(4):
		crack, grade = "M3+M4", "C"
	case score >= 1:
		crack, grade = "partial", "D"
	}
	return score, crack, grade
}

type hsResult struct {
	Target string
	Convs  map[string]*hsConv
	SSIDs  map[string]string // bssid -> ssid
	Frames int
	EAPOL  int
}

var hsState *hsResult

func hsKey(ap, sta string) string { return ap + "|" + sta }

func hsAnalyzeCap(cf *capFile, target string) *hsResult {
	res := &hsResult{Target: target, Convs: map[string]*hsConv{}, SSIDs: map[string]string{}}
	for _, pkt := range cf.Packets {
		res.Frames++
		data := pkt.Data
		if pkt.LinkType == DLT_RADIOTAP {
			_, data = parseRadiotap(data)
		} else if pkt.LinkType == DLT_PPI && len(data) >= 8 {
			l := int(binary.LittleEndian.Uint16(data[2:4]))
			if l > 0 && l <= len(data) {
				data = data[l:]
			}
		}
		f, err := parseDot11(data)
		if err != nil {
			continue
		}
		if f.Type == TypeMgmt && (f.Subtype == MgmtBeacon || f.Subtype == MgmtProbeResp) {
			if len(f.Body) >= 12 {
				ssid := ieSSID(parseIEs(f.Body[12:]))
				if ssid != "" && ssid != "<hidden>" {
					res.SSIDs[macStr(f.Addr3)] = ssid
				}
			}
			continue
		}
		if f.Type != TypeData {
			continue
		}
		eap := findEAPOLInPayload(f.Body)
		if eap == nil {
			continue
		}
		k := parseEAPOL(eap)
		if !k.Valid || k.MsgNum == 0 {
			continue
		}
		res.EAPOL++
		var ap, sta string
		if f.FromDS {
			ap = macStr(f.Addr2)
			sta = macStr(f.Addr1)
		} else {
			ap = macStr(f.Addr1)
			sta = macStr(f.Addr2)
		}
		key := hsKey(ap, sta)
		conv := res.Convs[key]
		if conv == nil {
			conv = &hsConv{AP: ap, STA: sta, Msgs: map[int]*hsMsg{}}
			res.Convs[key] = conv
		}
		conv.Msgs[k.MsgNum] = &hsMsg{
			Num: k.MsgNum, Replay: k.ReplayCtr, Nonce: k.Nonce, MIC: k.MIC,
			MICSet: k.MICSet, Idx: pkt.Index, EAPOLRaw: eap,
		}
	}
	for _, c := range res.Convs {
		if s, ok := res.SSIDs[c.AP]; ok {
			c.ESSID = s
		}
	}
	hsState = res
	return res
}

// hs22000 builds a hashcat -m 22000 (WPA-PBKDF2-PMKID+EAPOL) handshake line.
func hs22000(c *hsConv) string {
	m2 := c.Msgs[2]
	m1 := c.Msgs[1]
	if m2 == nil || (m1 == nil && c.Msgs[3] == nil) {
		return ""
	}
	anonce := []byte{}
	if m1 != nil {
		anonce = m1.Nonce
	} else if c.Msgs[3] != nil {
		anonce = c.Msgs[3].Nonce
	}
	mic := m2.MIC
	eapol := m2.EAPOLRaw
	apMac := strings.ReplaceAll(c.AP, ":", "")
	staMac := strings.ReplaceAll(c.STA, ":", "")
	essidHex := hex.EncodeToString([]byte(c.ESSID))
	return fmt.Sprintf("WPA*02*%s*%s*%s*%s*%s*%s*02",
		hex.EncodeToString(mic), apMac, staMac, essidHex,
		hex.EncodeToString(anonce), hex.EncodeToString(eapol))
}

func hsBuildReport(res *hsResult) *Report {
	rep := newReport(res.Target)
	rep.Summary["Frames"] = strconv.Itoa(res.Frames)
	rep.Summary["EAPOL Key Frames"] = strconv.Itoa(res.EAPOL)
	rep.Summary["Conversations"] = strconv.Itoa(len(res.Convs))
	usable := 0
	for _, c := range hsSortedConvs(res) {
		_, crack, grade := c.completeness()
		ent := fmt.Sprintf("%s↔%s (%s)", c.AP, c.STA, c.ESSID)
		if crack != "no" && crack != "partial" {
			usable++
			rep.add(Finding{
				ID: "OHANDSHAKE-CAPTURE", Title: "Crackable WPA handshake captured", Severity: SevHigh, Score: 7.5,
				Entity: ent, Detail: fmt.Sprintf("Handshake completeness %s (grade %s) is sufficient for offline PSK recovery (hashcat -m 22000).", crack, grade),
				Remediation: "Use a long, high-entropy passphrase or WPA3-SAE (resistant to offline dictionary attacks).",
				MITRE:       []string{"T1040", "T1110.002"},
			})
		} else if crack == "partial" {
			rep.add(Finding{
				ID: "OHANDSHAKE-PARTIAL", Title: "Partial handshake", Severity: SevLow, Score: 2.0,
				Entity: ent, Detail: "Incomplete handshake (insufficient messages for cracking).",
				Remediation: "N/A — informational.", MITRE: []string{"T1040"},
			})
		}
		if c.ESSID == "" {
			rep.add(Finding{
				ID: "OHANDSHAKE-NOESSID", Title: "Handshake without observed ESSID", Severity: SevInfo, Score: 0,
				Entity: ent, Detail: "No beacon/probe-response seen for this BSSID; ESSID required for hash export.",
				Remediation: "Capture a beacon for the BSSID to complete the 22000 hashline.", MITRE: nil,
			})
		}
	}
	rep.Summary["Usable Handshakes"] = strconv.Itoa(usable)
	rep.TextBody = hsTextBody(res)
	return rep
}

func hsTextBody(res *hsResult) string {
	var sb strings.Builder
	sb.WriteString("HANDSHAKE CONVERSATIONS\n")
	sb.WriteString(fmt.Sprintf("%-18s %-18s %-16s %-8s %-8s %s\n", "AP(BSSID)", "STA", "ESSID", "MSGS", "CRACK", "GRADE"))
	for _, c := range hsSortedConvs(res) {
		sc, crack, grade := c.completeness()
		msgs := ""
		for i := 1; i <= 4; i++ {
			if c.has(i) {
				msgs += strconv.Itoa(i)
			} else {
				msgs += "-"
			}
		}
		sb.WriteString(fmt.Sprintf("%-18s %-18s %-16s %-8s %-8s %s(%d/4)\n", c.AP, c.STA, truncStr(c.ESSID, 16), msgs, crack, grade, sc))
	}
	sb.WriteString("\nHASHCAT 22000 LINES (usable handshakes)\n")
	for _, c := range hsSortedConvs(res) {
		if l := hs22000(c); l != "" {
			sb.WriteString("  " + truncStr(l, 160) + "\n")
		}
	}
	return sb.String()
}

func hsSortedConvs(res *hsResult) []*hsConv {
	out := []*hsConv{}
	for _, c := range res.Convs {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AP != out[j].AP {
			return out[i].AP < out[j].AP
		}
		return out[i].STA < out[j].STA
	})
	return out
}

// ---- hooks ----------------------------------------------------------------

func hsExportHashcat() {
	if hsState == nil {
		warnMsg("Run an analysis or demo first.")
		return
	}
	sectionHeader("Hashcat 22000 Export")
	n := 0
	for _, c := range hsSortedConvs(hsState) {
		if l := hs22000(c); l != "" {
			fmt.Println("  " + col(l, GRN))
			n++
		}
	}
	if n == 0 {
		warnMsg("No usable handshakes to export.")
	} else {
		okMsg(fmt.Sprintf("%d hashline(s) ready for: hashcat -m 22000", n))
	}
}

func hsViewConvs() {
	if hsState == nil {
		warnMsg("Run an analysis or demo first.")
		return
	}
	sectionHeader("Handshake Conversations")
	rows := [][]string{}
	for _, c := range hsSortedConvs(hsState) {
		sc, crack, grade := c.completeness()
		msgs := ""
		for i := 1; i <= 4; i++ {
			if c.has(i) {
				msgs += strconv.Itoa(i)
			} else {
				msgs += "-"
			}
		}
		rows = append(rows, []string{c.AP, c.STA, truncStr(c.ESSID, 14), msgs, crack, fmt.Sprintf("%s(%d/4)", grade, sc)})
	}
	table([]string{"AP", "STA", "ESSID", "MSGS", "CRACK", "GRADE"}, rows)
}

func hsAnalyzePath(path string) (*Report, error) {
	cf, err := loadCapture(path)
	if err != nil {
		return nil, err
	}
	return hsBuildReport(hsAnalyzeCap(cf, filepath.Base(path))), nil
}

func hsDemoReport() *Report {
	cf, err := parseCaptureBytes(hsSynthCapture())
	if err != nil {
		r := newReport("synthetic-demo")
		r.add(Finding{Title: "demo error", Detail: err.Error(), Severity: SevInfo})
		return r
	}
	return hsBuildReport(hsAnalyzeCap(cf, "synthetic-demo"))
}
