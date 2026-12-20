package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"
)

const subscriptionLogPath = "subscription-log.json"

type subscriptionEvent struct {
	At, ElapsedMS                    int64
	Status, Nodes, Slots, Limit      int
	Account, Client, Version, Reason string
}

var subLog struct {
	sync.Mutex
	rows  []subscriptionEvent
	dirty bool
}

func (e *subscriptionEvent) finish(start time.Time, r *http.Request) {
	if e.Status == 0 {
		return
	}
	now := time.Now()
	e.At = now.Unix()
	if e.Nodes == 0 {
		e.ElapsedMS = now.Sub(start).Milliseconds()
	}
	e.Client, e.Version, _ = clientDetails(r.UserAgent())
	subLog.Lock()
	defer subLog.Unlock()
	subLog.rows = append(subLog.rows, *e)
	if len(subLog.rows) > historyLimit {
		subLog.rows = subLog.rows[len(subLog.rows)-historyLimit:]
	}
	subLog.dirty = true
}

func subscriptionEvents(d DB) []subscriptionEvent {
	names := map[string]string{}
	for name, u := range d.Users {
		names[u.syncID()] = name
	}
	subLog.Lock()
	rows := slices.Clone(subLog.rows)
	subLog.Unlock()
	cutoff := time.Now().Unix() - historyAge
	rows = slices.DeleteFunc(rows, func(e subscriptionEvent) bool { return e.At <= cutoff })
	for i := range rows {
		rows[i].Account = names[rows[i].Account]
	}
	slices.Reverse(rows)
	return rows
}

// Batch writes independently of account state so invalid links cannot force a DB save.
func startSubscriptionLog() {
	data, err := os.ReadFile(subscriptionLogPath)
	if err == nil {
		var rows []subscriptionEvent
		if json.Unmarshal(data, &rows) == nil {
			subLog.rows = rows[max(0, len(rows)-historyLimit):]
		} else {
			log.Print("订阅日志格式错误")
		}
	} else if !os.IsNotExist(err) {
		log.Print("无法读取订阅日志")
	}
	go func() {
		for now := range time.Tick(3 * time.Second) {
			subLog.Lock()
			n := len(subLog.rows)
			subLog.rows = slices.DeleteFunc(subLog.rows, func(e subscriptionEvent) bool { return e.At <= now.Unix()-historyAge })
			if !subLog.dirty && len(subLog.rows) == n {
				subLog.Unlock()
				continue
			}
			rows := slices.Clone(subLog.rows)
			subLog.dirty = false
			subLog.Unlock()
			if writeCDNFile(subscriptionLogPath, rows) != nil {
				log.Print("无法保存订阅日志")
				subLog.Lock()
				subLog.dirty = true
				subLog.Unlock()
			}
		}
	}()
}
