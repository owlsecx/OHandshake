package main

import (
	"bytes"
	"encoding/binary"
	"time"
)

// ---- synthetic handshake crafting -----------------------------------------

func hsBuildEAPOL(msgNum int, replay uint64, nonce, mic []byte) []byte {
	var ki uint16
	switch msgNum {
	case 1:
		ki = 0x008a
	case 2:
		ki = 0x010a
	case 3:
		ki = 0x03ca
	case 4:
		ki = 0x030a
	}
	body := make([]byte, 0, 99)
	body = append(body, 0x02) // desc type RSN
	k := make([]byte, 2)
	binary.BigEndian.PutUint16(k, ki)
	body = append(body, k...)
	body = append(body, 0x00, 0x10) // key length 16
	r := make([]byte, 8)
	binary.BigEndian.PutUint64(r, replay)
	body = append(body, r...)
	n := make([]byte, 32)
	copy(n, nonce)
	body = append(body, n...)
	body = append(body, make([]byte, 16)...) // key IV
	body = append(body, make([]byte, 8)...)  // key RSC
	body = append(body, make([]byte, 8)...)  // reserved
	m := make([]byte, 16)
	copy(m, mic)
	body = append(body, m...)       // MIC
	body = append(body, 0x00, 0x00) // key data length 0
	// EAPOL header
	out := []byte{0x02, 0x03}
	l := make([]byte, 2)
	binary.BigEndian.PutUint16(l, uint16(len(body)))
	out = append(out, l...)
	out = append(out, body...)
	return out
}

func hsWrapData(fromDS bool, ap, sta []byte, eapol []byte) []byte {
	var f []byte
	if fromDS {
		f = append(f, 0x08, 0x02, 0x00, 0x00) // FC(data,fromDS) + duration
		f = append(f, sta...)                 // addr1 DA=STA
		f = append(f, ap...)                  // addr2 BSSID
		f = append(f, sta...)                 // addr3 SA
	} else {
		f = append(f, 0x08, 0x01, 0x00, 0x00) // FC(data,toDS) + duration
		f = append(f, ap...)                  // addr1 BSSID
		f = append(f, sta...)                 // addr2 STA
		f = append(f, ap...)                  // addr3 BSSID
	}
	f = append(f, 0x00, 0x00) // seq ctrl
	f = append(f, 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e)
	f = append(f, eapol...)
	return f
}

func hsSynthCapture() []byte {
	ap := []byte{0x00, 0x1a, 0x2b, 0xaa, 0xbb, 0xcc}
	sta := []byte{0x3c, 0x07, 0x54, 0x11, 0x22, 0x33}
	anonce := bytes.Repeat([]byte{0xa1}, 32)
	snonce := bytes.Repeat([]byte{0x5b}, 32)
	mic := bytes.Repeat([]byte{0xcd}, 16)
	var frames [][]byte
	// beacon for ESSID
	frames = append(frames, wmBeaconForHS(ap, "SecureCorp", 6))
	frames = append(frames, hsWrapData(true, ap, sta, hsBuildEAPOL(1, 1, anonce, nil)))
	frames = append(frames, hsWrapData(false, ap, sta, hsBuildEAPOL(2, 1, snonce, mic)))
	frames = append(frames, hsWrapData(true, ap, sta, hsBuildEAPOL(3, 2, anonce, mic)))
	frames = append(frames, hsWrapData(false, ap, sta, hsBuildEAPOL(4, 2, make([]byte, 32), mic)))
	return hsWrapPcap(frames)
}

func wmBeaconForHS(bssid []byte, ssid string, ch int) []byte {
	var f []byte
	f = append(f, 0x80, 0x00, 0x00, 0x00)
	f = append(f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	f = append(f, bssid...)
	f = append(f, bssid...)
	f = append(f, 0x00, 0x00)
	f = append(f, 0, 0, 0, 0, 0, 0, 0, 0, 0x64, 0x00, 0x11, 0x00)
	f = append(f, eidSSID, byte(len(ssid)))
	f = append(f, []byte(ssid)...)
	f = append(f, eidDSParam, 0x01, byte(ch))
	return f
}

func hsWrapPcap(frames [][]byte) []byte {
	var b []byte
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:6], 2)
	binary.LittleEndian.PutUint16(hdr[6:8], 4)
	binary.LittleEndian.PutUint32(hdr[16:20], 262144)
	binary.LittleEndian.PutUint32(hdr[20:24], uint32(DLT_IEEE802_11))
	b = append(b, hdr...)
	ts := uint32(time.Now().Unix())
	for i, fr := range frames {
		rec := make([]byte, 16)
		binary.LittleEndian.PutUint32(rec[0:4], ts)
		binary.LittleEndian.PutUint32(rec[4:8], uint32(i*5000))
		binary.LittleEndian.PutUint32(rec[8:12], uint32(len(fr)))
		binary.LittleEndian.PutUint32(rec[12:16], uint32(len(fr)))
		b = append(b, rec...)
		b = append(b, fr...)
	}
	return b
}
