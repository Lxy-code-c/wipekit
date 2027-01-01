package main

import (
	"regexp"
	"testing"
	"time"
)

// 版本号必须是三段语义化数字，避免发版后常量停在上一个版本。
func TestAppVersionFormat(t *testing.T) {
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(appVersion) {
		t.Fatalf("appVersion %q 不是语义化三段版本号", appVersion)
	}
}

// 证书里记录的版本必须取自当前 appVersion，不能写成旧版本。
func TestCertVersionTracksAppVersion(t *testing.T) {
	d := Device{Path: "/dev/fake", Name: "fake", Kind: "disk", Size: 100, Serial: "SN-1"}
	key := make([]byte, 32)
	specs, _ := AlgoPasses("zero", 0, key)
	res := &Result{Passes: specs, Written: 100, StartedAt: time.Now(), FinishedAt: time.Now(), PatternSum: "abcd"}
	c := NewCert(d, "zero", specs, res, "full", key, "版本对齐测试")
	if c.Version != appVersion {
		t.Fatalf("证书 Version=%q，期望 appVersion=%q", c.Version, appVersion)
	}
}
