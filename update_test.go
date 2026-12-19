package main

import (
	"crypto/sha256"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdate(t *testing.T) {
	if !stable.MatchString(currentVersion) || !newer("v1.10.0", "v1.9.9") || newer("v1.0.0", "v1.0.0") || newer("v1.0.0", "v2.0.0") || newer("v3.0.0-rc1", "v1.0.0") {
		t.Fatal("version")
	}
	r := httptest.NewRequest("POST", "/api/v1/update/apply", strings.NewReader("{}"))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	serve(w, r)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	prev, dir := sessions, updates
	defer func() { sessions, updates = prev, dir }()
	updates = t.TempDir()
	sessions = map[string]string{"test": "admin"}
	r.Header.Set("Cookie", "superlink=test")
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("ok")))
	if stage(strings.NewReader("bad"), digest, r) == nil {
		t.Fatal("invalid digest")
	}
	path := filepath.Join(updates, "pending")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("invalid update staged")
	}
	if err := stage(strings.NewReader("ok"), digest, r); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "ok" {
		t.Fatal("update missing")
	}
}
