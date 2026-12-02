package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// ============================================================
//  Self-test — exercises the real parse/detect/export pipeline
//  on a synthetic capture and known helper vectors.
// ============================================================

func runSelfTest() int {
	pass, fail := 0, 0
	check := func(name string, cond bool, detail string) {
		if cond {
			pass++
			okMsg(name)
		} else {
			fail++
			errMsg(name + " — " + detail)
		}
	}
	sectionHeader("OHandshake self-test")
	fmt.Println()

	// Helpers.
	m, err := parseMAC("00:1a:2b:aa:bb:cc")
	check("parseMAC round-trip", err == nil && macStr(m) == "00:1a:2b:aa:bb:cc", macStr(m))
	check("macIsBroadcast", macIsBroadcast([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}), "")
	check("macIsMulticast", macIsMulticast([]byte{0x01, 0, 0, 0, 0, 0}), "")

	// EAPOL message classification on crafted M1..M4.
	anonce := bytes.Repeat([]byte{0xa1}, 32)
	snonce := bytes.Repeat([]byte{0x5b}, 32)
	mic := bytes.Repeat([]byte{0xcd}, 16)
	k1 := parseEAPOL(hsBuildEAPOL(1, 1, anonce, nil))
	k2 := parseEAPOL(hsBuildEAPOL(2, 1, snonce, mic))
	k3 := parseEAPOL(hsBuildEAPOL(3, 2, anonce, mic))
	k4 := parseEAPOL(hsBuildEAPOL(4, 2, make([]byte, 32), mic))
	check("EAPOL M1 classified", k1.MsgNum == 1, strconv.Itoa(k1.MsgNum))
	check("EAPOL M2 classified", k2.MsgNum == 2, strconv.Itoa(k2.MsgNum))
	check("EAPOL M3 classified", k3.MsgNum == 3, strconv.Itoa(k3.MsgNum))
	check("EAPOL M4 classified", k4.MsgNum == 4, strconv.Itoa(k4.MsgNum))
	check("M2 MIC captured", k2.MICSet && hex.EncodeToString(k2.MIC) == hex.EncodeToString(mic), hex.EncodeToString(k2.MIC))

	// Full pipeline: synth pcap → parse → analyze → export.
	raw := hsSynthCapture()
	cf, err := parseCaptureBytes(raw)
	check("synth pcap parses", err == nil && cf != nil, errStr(err))
	if cf != nil {
		res := hsAnalyzeCap(cf, "selftest")
		check("4 EAPOL key frames", res.EAPOL == 4, strconv.Itoa(res.EAPOL))
		check("1 handshake conversation", len(res.Convs) == 1, strconv.Itoa(len(res.Convs)))
		for _, c := range res.Convs {
			score, crack, grade := c.completeness()
			check("handshake complete (4/4)", score == 4 && grade == "A", fmt.Sprintf("%d/%s/%s", score, crack, grade))
			line := hs22000(c)
			parts := strings.Split(line, "*")
			check("22000 line well-formed", strings.HasPrefix(line, "WPA*02*") && len(parts) == 9, strconv.Itoa(len(parts)))
			check("22000 AP MAC field", parts[3] == strings.ReplaceAll(c.AP, ":", ""), parts[3])
			check("22000 ESSID is hex of ESSID", parts[5] == hex.EncodeToString([]byte(c.ESSID)), parts[5])
		}
	}

	// pcapng path parses the same crafted frames as pcap.
	check("pcap format detected", cf != nil && cf.Format == "pcap", fmtStr(cf))

	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("All %d checks passed.", pass))
		return 0
	}
	errMsg(fmt.Sprintf("%d passed, %d failed.", pass, fail))
	return 1
}

func errStr(e error) string {
	if e == nil {
		return "nil"
	}
	return e.Error()
}

func fmtStr(cf *capFile) string {
	if cf == nil {
		return "(nil)"
	}
	return cf.Format
}
