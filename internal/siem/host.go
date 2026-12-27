package siem

import "os"

func defaultOSHostname() string {
	h, err := os.Hostname()
	if err != nil {
		return ""
	}
	return h
}
