package main

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"go/version"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

//go:embed VERSION
var versionFile string
var currentVersion = strings.TrimSpace(versionFile)
var updates = os.Getenv("SUPERLINK_UPDATES")
var updateLock sync.Mutex
var stable = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

const repo = "wangxvwei/SuperLink"
const releases = "https://api.github.com/repos/" + repo + "/releases/"
const asset = "superlink-linux-amd64"

type release struct {
	Tag    string `json:"tag_name"`
	Assets []struct {
		ID           int64
		Name, Digest string
	} `json:"assets"`
}

func newer(tag, installed string) bool {
	return stable.MatchString(tag) && stable.MatchString(installed) && version.Compare("go"+tag[1:], "go"+installed[1:]) > 0
}

func fetch(ctx context.Context, id int64) (io.ReadCloser, error) {
	url := releases + "latest"
	if id > 0 {
		url = fmt.Sprintf("%sassets/%d", releases, id)
	}
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	if id > 0 {
		req.Header.Set("Accept", "application/octet-stream")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != 200 {
		res.Body.Close()
		return nil, fmt.Errorf("GitHub %d", res.StatusCode)
	}
	return res.Body, nil
}

func stage(body io.Reader, digest string, r *http.Request) error {
	f, err := os.CreateTemp(updates, "download-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	h := sha256.New()
	const limit = 64 << 20
	n, err := io.Copy(io.MultiWriter(h, f), io.LimitReader(body, limit+1))
	closeErr := f.Close()
	if err != nil || closeErr != nil || n == 0 || n > limit || digest != fmt.Sprintf("sha256:%x", h.Sum(nil)) {
		return errors.New("下载文件校验失败")
	}
	if err = os.Chmod(f.Name(), 0700); err != nil {
		return err
	}
	lock.Lock()
	defer lock.Unlock()
	if sessionName(r) != "admin" {
		return errors.New("需要管理员权限")
	}
	return os.Rename(f.Name(), filepath.Join(updates, "pending"))
}

func updateAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || !isJSON(r) {
		http.NotFound(w, r)
		return
	}
	lock.Lock()
	ok := requireAdmin(w, r)
	lock.Unlock()
	if !ok {
		return
	}
	if !updateLock.TryLock() {
		http.Error(w, "正在检查更新", 409)
		return
	}
	defer updateLock.Unlock()
	timeout := 24 * time.Second
	if r.URL.Path == "/api/v1/update/apply" {
		timeout = 5 * time.Minute
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(timeout + 5*time.Second)); err != nil {
			http.Error(w, "当前连接无法延长更新时限", 500)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	var rel release
	body, err := fetch(ctx, 0)
	if err == nil {
		err = json.NewDecoder(io.LimitReader(body, 1<<20)).Decode(&rel)
		body.Close()
	}
	if err != nil || !stable.MatchString(rel.Tag) {
		http.Error(w, "无法获取 GitHub 正式版", 502)
		return
	}
	available := newer(rel.Tag, currentVersion)
	if r.URL.Path == "/api/v1/update/check" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"current": currentVersion, "latest": rel.Tag, "available": available})
		return
	}
	var q struct{ Tag string }
	if decodeJSON(w, r, 256, &q) != nil || !available || q.Tag != rel.Tag {
		http.Error(w, "版本已变化，请重新检查", 409)
		return
	}
	if updates == "" || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		http.Error(w, "请使用部署文档中的容器更新方式", 409)
		return
	}
	for _, a := range rel.Assets {
		if a.ID <= 0 || a.Name != asset || a.Digest == "" {
			continue
		}
		body, err = fetch(ctx, a.ID)
		if err != nil {
			break
		}
		defer body.Close()
		if stage(body, a.Digest, r) != nil {
			break
		}
		fmt.Fprint(w, "正在重启，请稍后刷新")
		http.NewResponseController(w).Flush()
		time.AfterFunc(time.Second, func() { os.Exit(0) })
		return
	}
	http.Error(w, "更新包下载或校验失败，当前版本保留", 502)
}
